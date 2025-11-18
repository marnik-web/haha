import os
import json
import re
from typing import List, Dict


class KnowledgeBase:
    """Simple local KB backed by a JSON file.

    Offers lightweight keyword matching and simple formatting utilities.
    """

    def __init__(self, path: str = None):
        self.path = path or os.path.join(os.path.dirname(__file__), 'kb.json')
        self._items = []
        self._load()

    def _load(self):
        try:
            with open(self.path, 'r', encoding='utf-8') as f:
                self._items = json.load(f)
        except Exception:
            self._items = []

    def all(self) -> List[Dict]:
        return list(self._items)

    def find_by_name(self, name: str) -> List[Dict]:
        if not name:
            return []
        n = name.lower()
        return [it for it in self._items if it.get('name','').lower() == n]

    def retrieve(self, query: str, top_k: int = 3) -> List[Dict]:
        """Retrieve relevant KB items for a free-text query using token overlap.

        Simple heuristic: score items by number of shared tokens between query and name+content.
        """
        if not query:
            return []
        q_tokens = set(re.findall(r"\w+", query.lower()))
        scored = []
        for it in self._items:
            text = (it.get('name','') + ' ' + it.get('content','')).lower()
            tokens = set(re.findall(r"\w+", text))
            score = len(q_tokens & tokens)
            if score > 0:
                scored.append((score, it))
        scored.sort(key=lambda x: x[0], reverse=True)
        return [it for _, it in scored[:top_k]]

    def format_entries(self, entries: List[Dict]) -> str:
        lines = []
        for it in entries:
            lines.append(f"{it.get('name')}: {it.get('content')}")
        return "\n\n".join(lines)


_KB = KnowledgeBase()

def retrieve_for(query: str, top_k: int = 3):
    return _KB.retrieve(query, top_k=top_k)

def format_for(entries):
    return _KB.format_entries(entries)
