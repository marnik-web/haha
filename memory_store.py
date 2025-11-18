import os
import json
import threading
from datetime import datetime, timezone
from weakref import WeakValueDictionary


class MemoryStore:
    """Thread-safe file-backed per-session memory store.

    Each session's history is kept in a JSON file under the base directory. The file contains
    a list of messages of the form {"role": "user"|"assistant", "text": str, "ts": iso8601}.
    
    Thread-Safety:
    - Per-session locks prevent concurrent modifications to the same session file
    - WeakValueDictionary automatically cleans up old locks to prevent unbounded memory growth
    - Global lock protects the lock dictionary itself during concurrent access
    """

    def __init__(self, base_dir: str = None):
        self.base_dir = base_dir or os.path.join(os.path.dirname(__file__), 'memory')
        os.makedirs(self.base_dir, exist_ok=True)
        # Use WeakValueDictionary for locks to allow cleanup of unused session locks
        # This prevents unbounded memory growth when handling many concurrent sessions
        self._locks = WeakValueDictionary()
        self._global_lock = threading.Lock()
        self._sessions_cache = None  # Simple cache for list_sessions with TTL approach
        self._sessions_cache_time = None

    def _file_path(self, session_id: str) -> str:
        safe = ''.join(c for c in session_id if c.isalnum() or c in '-_.') or 'anon'
        return os.path.join(self.base_dir, f"{safe}.json")

    def _acquire(self, session_id: str):
        """Get or create a lock for this session_id in a thread-safe manner.
        
        Uses WeakValueDictionary so locks can be garbage collected when no longer
        referenced, preventing unbounded memory growth.
        """
        with self._global_lock:
            if session_id not in self._locks:
                # Create a new lock for this session
                # Use a wrapper to keep strong reference while the lock is needed
                lock = threading.Lock()
                self._locks[session_id] = lock
            else:
                lock = self._locks[session_id]
        lock.acquire()
        return lock

    def append_message(self, session_id: str, role: str, text: str):
        if not session_id:
            return
        p = self._file_path(session_id)
        lock = self._acquire(session_id)
        try:
            data = []
            if os.path.exists(p):
                try:
                    with open(p, 'r', encoding='utf-8') as f:
                        data = json.load(f)
                except Exception:
                    # if file corrupted, start fresh
                    data = []
            data.append({
                'role': role,
                'text': text,
                # use timezone-aware UTC timestamps
                'ts': datetime.now(timezone.utc).isoformat()
            })
            with open(p, 'w', encoding='utf-8') as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
        finally:
            lock.release()

    def get_history(self, session_id: str):
        if not session_id:
            return []
        p = self._file_path(session_id)
        if not os.path.exists(p):
            return []
        lock = self._acquire(session_id)
        try:
            try:
                with open(p, 'r', encoding='utf-8') as f:
                    return json.load(f)
            except Exception:
                return []
        finally:
            lock.release()

    def get_recent(self, session_id: str, n: int = 6):
        hist = self.get_history(session_id)
        if not hist:
            return []
        return hist[-n:]

    def clear_history(self, session_id: str):
        if not session_id:
            return
        p = self._file_path(session_id)
        lock = self._acquire(session_id)
        try:
            if os.path.exists(p):
                try:
                    os.remove(p)
                except Exception:
                    # ignore removal errors
                    pass
        finally:
            lock.release()

    def list_sessions(self):
        """Return a list of known sessions with metadata.

        Each item is a dict: {session_id, created_at, updated_at, size_bytes}.
        Sessions are sorted by updated_at descending.
        
        Implements simple caching (1 second TTL) to avoid excessive file system scans
        when multiple concurrent requests poll for sessions.
        """
        # Check if cache is still valid (within 1 second)
        now = datetime.now(timezone.utc).timestamp()
        if self._sessions_cache is not None and self._sessions_cache_time is not None:
            if now - self._sessions_cache_time < 1.0:
                return self._sessions_cache
        
        out = []
        try:
            for fn in os.listdir(self.base_dir):
                if not fn.endswith('.json'):
                    continue
                session_id = fn[:-5]
                p = os.path.join(self.base_dir, fn)
                try:
                    stat = os.stat(p)
                    created = datetime.fromtimestamp(stat.st_ctime, timezone.utc).isoformat()
                    updated = datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat()
                    size = stat.st_size
                    out.append({
                        'session_id': session_id,
                        'created_at': created,
                        'updated_at': updated,
                        'size_bytes': size,
                    })
                except Exception:
                    # skip files we can't stat
                    continue
        except Exception:
            # if listing fails, return empty list
            return []
        # sort by updated_at descending
        out.sort(key=lambda x: x.get('updated_at', ''), reverse=True)
        
        # Update cache
        self._sessions_cache = out
        self._sessions_cache_time = now
        
        return out

    def create_empty_session(self, session_id: str):
        """Create an empty session file for `session_id` if it does not exist."""
        if not session_id:
            return
        p = self._file_path(session_id)
        lock = self._acquire(session_id)
        try:
            if not os.path.exists(p):
                try:
                    with open(p, 'w', encoding='utf-8') as f:
                        json.dump([], f, ensure_ascii=False, indent=2)
                except Exception:
                    # best-effort; ignore failures
                    pass
        finally:
            lock.release()
