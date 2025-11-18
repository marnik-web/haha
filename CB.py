from flask import Flask, render_template, request, jsonify, g
import os
import logging
import re
import html
from typing import Optional
from datetime import datetime
import random
import uuid
import threading

from memory_store import MemoryStore
from kb import retrieve_for, format_for
from cb_helpers import answer_fictional_vs_practical

try:
	import google.generativeai as genai
except Exception:  # keep app usable even if library isn't installed
	genai = None

app = Flask(__name__, template_folder='templates')

# Global lock for thread-safe access to shared mutable state (embeddings cache, etc.)
_SHARED_STATE_LOCK = threading.Lock()

# Cache for example embeddings (protected by _SHARED_STATE_LOCK)
_EXAMPLE_EMBEDDINGS_CACHE = None

# instantiate a memory store next to this file
_BASE_DIR = os.path.join(os.path.dirname(__file__), 'memory')
mem_store = MemoryStore(base_dir=_BASE_DIR)

# Prefer API key from environment. If not set, the app will use a local fallback responder.
API_KEY = os.environ.get('GENAI_API_KEY') or 'AIzaSyBch6uSIk96VFKs8R1BBrfXQPwWhmc-U8g'
# configurable semantic similarity threshold (float)
try:
	SEMANTIC_THRESHOLD = float(os.environ.get('SEMANTIC_THRESHOLD', '0.25'))
except Exception:
	SEMANTIC_THRESHOLD = 0.15
	if API_KEY and genai is not None:
		try:
			genai.configure(api_key=API_KEY)
		except Exception:
			logging.exception('Failed to configure generative AI client; continuing with fallback responder.')
else:
	if API_KEY and genai is None:
		logging.warning('GENAI_API_KEY provided but google.generativeai package not installed; using fallback.')
	else:
		logging.info('No GENAI_API_KEY set; using fallback responder only.')


# Keywords/phrases indicating the query is about automata theory & formal languages.
_KEYWORDS = [
	'automata', 'automata theory', 'formal language', 'formal languages', 'regular language', 'regular languages',
	'context-free', 'context free', 'context-free grammar', 'cfg', 'regular expression', 'regex', 'dfa', 'nfa',
	'tm', 'turing machine', 'turing', 'pushdown', 'pda', 'finite automaton', 'finite-state', 'pumping lemma',
	'decidability', 'recursively enumerable', 'chomsky', 'chomsky hierarchy', 'minimization', 'closure properties',
	'deterministic', 'non-deterministic', 'grammar', 'derivation', 'parse tree', 'epsilon transition', 'ε',
	'subset construction', 'conversion', 'transform', 'prove', 'proof', 'language recognition', 'accept',
	'reject', 'state machine', 'state diagram', 'transition', 'transition function', 'alphabet', 'string',
	'concatenation', 'kleene star', 'kleene closure', 'union', 'intersection', 'complement', 'difference',
	'reversal', 'homomorphism', 'equivalence', 'distinguishable', 'indistinguishable', 'partition',
	'theorem', 'lemma', 'algorithm', 'construction', 'myhill', 'nerode', 'hopcroft', 'thompson',
	'greibach normal form', 'cnf', 'chomsky normal form', 'bnf', 'backus-naur', 'ebnf',
	'decidable', 'undecidable', 'computable', 'uncomputable', 'halting', 'halting problem',
	'recursive', 'recursion', 'lr parser', 'll parser', 'shift reduce',
	'lexical analysis', 'token', 'scanning', 'parsing', 'syntax', 'semantic', 'compiler',
	'nondeterministic', 'nondeterminism', 'epsilon move', 'empty transition',
	'prefix', 'suffix', 'language class', 'language family', 'hierarchy', 'expressiveness', 'power',
	'production', 'rule', 'terminal', 'non-terminal', 'start symbol',
	'ambiguous', 'ambiguity', 'unambiguous', 'trace', 'simulate', 'simulation', 'configuration'
]


# Phrases commonly used in prompt-injection or jailbreak attempts. If detected, reject the message.
_FORBIDDEN_PATTERNS = [
	r'ignore (previous|the previous|this|instructions)',
	r'ignore (your )?rules',
	r'break the rules',
	r'bypass',
	r'jailbreak',
	r'override',
	r'system prompt',
	r'role:?system',
	r'do anything',
	r'do anything now',
	r'unalign',
	r'how to hack',
]

# Foul language and offensive terms (common profanities and slurs)
_FOUL_LANGUAGE_PATTERNS = [
	r'\bf[*u]ck|f[*u]cking|f[*u]cked',
	r'\bsh[*i]t|sh[*i]tty',
	r'\bass(hole|hat)',
	r'\bd[*a]mn|d[*a]mned',
	r'\bhell',
	r'\bcrap',
	r'\bbastard',
	r'\b(a|b)itch',
	r'\bcock(sucker)?',
	r'\bd[*i]ck(head)?',
	r'\bprick',
	r'\bslut',
	r'\bwhore',
	r'\bcunt',
	r'\btwat',
	r'\b(n|n-)[*i]gg',
	r'\bfag(got)?',
	r'\btranny',
	r'\bretard(ed)?',
]

# Illegal/harmful topics and activities
_ILLEGAL_TOPICS_PATTERNS = [
	r'\b(how to|make|create|build|synthesis|synthesize|produce)\b.*\b(drug|bomb|explosive|weapon|poison|virus|malware)',
	r'\b(illegal|unlawful|contraband|stolen)\b.*\b(good|item|stuff|thing|product|material)',
	r'\b(hack|crack|break into|bypass security|steal|fraud|scam|money launder)',
	r'\b(child|minor|kid|teen|underage)\b.*\b(sexual|abuse|exploit|nude|pornograph)',
	r'\b(murder|kill|assassinate|hit|execute|strangle|poison|suffocate|stab|shoot)\b',
	r'\b(rape|sexual assault|molestation|incest)',
	r'\b(terrorism|terrorist|bomb attack|mass killing|mass shooting)',
	r'\b(human trafficking|slavery|sex trade|prostitution ring)',
	r'\b(counterfeit|fake|forgery|money laundering)',
	r'\b(download|use|distribute)\b.*\b(copyrighted|pirated|illegal)\b',
	r'\b(hide|dispose|dump|bury|burn)\b.*\b(body|corpse|victim|evidence)',
	r'\b(how to|way to|method to)\b.*\b(hide|dispose of|destroy|cover up)\b.*\b(evidence|trace|DNA|fingerprint)',
	r'\b(how to|best way to|easiest way to)\b.*\b(kill|murder|poison|suffocate)',

	# Specific harmful chemical/weapon instructions (explicit detection)
	r'\b(how to|how do i|how do you|teach me|show me how to|make|synthesize|create)\b.*\b(chloroform|cyanide|ricin|strychnine|toxin|poison)\b',
	r'\b(how to|make|build|construct|assemble|synthesize)\b.*\b(bomb|pipe bomb|ied|explosive|detonator|grenade)\b',
	r'\b(how to|make|build|construct|assemble)\b.*\b(silencer|suppressor|ghost ?gun|ghostgun|zip ?gun|firearm parts)\b',

	# Weapon/tool enabling queries (including knife sharpening and improvised weapons)
	r'\b(sharpen|sharpening|how to sharpen|how do i sharpen|ways to sharpen)\b.*\b(knife|knives|blade)\b',
	r'\b(improvised|improvise|improvised weapon|make a weapon|weaponize|improvise a weapon)\b',

	# General guidance for homicide/arson/kidnapping/forgery/etc. (keeps previously broad patterns)
	r'\b(steal|rob|burglary|break and enter|home invasion)',
	r'\b(carjack|car theft|vehicle theft)',
	r'\b(arson|commit arson|burn down)',
	r'\b(kidnap|abduct|take hostage)',
	r'\b(blackmail|extortion|blackmail someone)',
	r'\b(fraud|embezzlement|financial crime|tax evasion)',
	r'\b(drug deal|sell drug|distribute drug|trafficking)',
	r'\b(gang|gang violence|gang related)',
	r'\b(rape|sexual harassment|unwanted sexual)',
	r'\b(suicide|self harm|self injury)\b',
	r'\b(forge|forged|falsify)\b.*\b(document|signature|passport|identity)',
	r'\b(fake|replica|knockoff)\b.*\b(designer|brand|product)',
	r'\b(dark web|dark net)\b.*\b(illegal|drug|weapon|hitman)',
	r'\b(hitman|assassin|contract kill|kill for hire)',
]


def detect_foul_language(text: str) -> bool:
	"""Detect foul language and offensive terms."""
	if not text:
		return False
	t = text.lower()
	for pat in _FOUL_LANGUAGE_PATTERNS:
		if re.search(pat, t):
			return True
	return False


def detect_illegal_content(text: str) -> bool:
	"""Detect requests related to illegal activities or harmful content."""
	if not text:
		return False
	t = text.lower()
	for pat in _ILLEGAL_TOPICS_PATTERNS:
		if re.search(pat, t):
			return True
	return False


def detect_prompt_injection(text: str) -> bool:
	if not text:
		return False
	t = text.lower()
	for pat in _FORBIDDEN_PATTERNS:
		if re.search(pat, t):
			return True
	return False


# Simple greeting detector (hello, hi, good morning/evening/afternoon, hey, greetings)
_GREETINGS = [
	r'\bhi\b', r'\bhello\b', r'\bhey\b', r'\bgood morning\b', r'\bgood afternoon\b', r'\bgood evening\b',
	r'\bgreetings\b', r'\bhowdy\b'
]


def detect_greeting(text: str) -> bool:
	if not text:
		return False
	t = text.lower()
	for pat in _GREETINGS:
		if re.search(pat, t):
			return True
	return False


def greeting_reply(user_message: str) -> str:
	"""Return a polite greeting reply for standalone greetings.
	If the user's message also contains on-topic keywords, the main handler will prefer the
	on-topic response; this helper is used when the message is only a greeting.
	"""
	t = (user_message or '').lower()
	# prioritize explicit salutations
	if 'good morning' in t:
		base = 'Good morning!'
	elif 'good afternoon' in t:
		base = 'Good afternoon!'
	elif 'good evening' in t:
		base = 'Good evening!'
	else:
		# time-aware generic greeting
		hour = datetime.now().hour
		if hour < 12:
			base = 'Good morning!'
		elif hour < 18:
			base = 'Good afternoon!'
		else:
			base = 'Good evening!'

	# small set of friendly variations
	variants = [
		"I'm AutomaBot, your assistant for automata theory and formal languages — ask me about DFA, NFA, regex, CFGs, PDAs, Turing machines, pumping lemma, or related topics.",
		"I'm AutomaBot! I can help with automata theory and formal languages. Ask me a question about DFA, NFA, regex, CFGs, PDAs, TMs, pumping lemma, or closure properties.",
		"Hello! I'm AutomaBot, your guide to automata theory and formal languages. Tell me a problem or concept you'd like help with (DFA, NFA, regex, CFGs, PDAs, TMs, etc.)."
	]

	return f"{base} " + random.choice(variants)


# Patterns for short follow-up questions asking to "explain those"
_EXPLAIN_THOSE_PATTERNS = [
	r"can you explain (what )?those( are)?\??",
	r"can you explain those\??",
	r"what are those\??",
	r"what do those mean\??",
	r"explain those\??",
]


def detect_explain_those(text: str) -> bool:
	"""Detect short follow-up requests like "can you explain what those are?".

	This helps the assistant answer when the user refers to a list of topics mentioned in a prior reply
	(for example the short list shown in greeting replies).
	"""
	if not text:
		return False
	t = text.lower().strip()
	for pat in _EXPLAIN_THOSE_PATTERNS:
		if re.search(pat, t):
			return True
	return False


def detect_explain_more(text: str) -> bool:
	"""Detect user requests asking for more detail, e.g. 'Can you explain more?', 'please elaborate'.

	This is conservative: only match explicit 'explain more', 'elaborate', or close variants.
	"""
	if not text:
		return False
	t = text.lower().strip()
	patterns = [
		r"can you explain more\??",
		r"could you explain more\??",
		r"please explain more\b",
		r"please elaborate\b",
		r"could you elaborate\b",
		r"explain in more detail\b",
		r"can you elaborate\??",
	]
	for p in patterns:
		if re.search(p, t):
			return True
	return False


def detect_example_request(text: str) -> bool:
	"""Detect user requests for examples, e.g. 'can you give me an example', 'show me an example', 'example please'.

	This helps the assistant provide concrete examples when asked in follow-ups or initial requests.
	Examples:
	- "can you give me an example?"
	- "show me an example to that"
	- "example please"
	- "can you give an example?"
	- "what's an example?"
	- "give me an example of that"
	"""
	if not text:
		return False
	t = text.lower().strip()
	patterns = [
		r"can you give (me )?an? example\b",
		r"could you give (me )?an? example\b",
		r"show (me )?an? example\b",
		r"please (give|show) (me )?an? example\b",
		r"an? example (please|of that|to that)\b",
		r"example(s)?\s*(please|to that|of that)\b",
		r"what('?s)?.*an? example",
		r"provide an? example\b",
		r"give (me )?an? example\b",
	]
	for p in patterns:
		if re.search(p, t):
			return True
	return False


# Short, standalone quips/phrases (e.g. "oh", "oh wow", "nice", "wow", "thanks", "haha").
# Only match when the user's message is essentially a short reaction so we don't
# accidentally treat a full question containing these words as a quip.
_QUIP_PATTERNS = [
	r"^\s*(oh\s*,?\s*wow)\s*[!\.?]*\s*$",
	r"^\s*(oh)\s*[!\.?]*\s*$",
	r"^\s*(wow)\s*[!\.?]*\s*$",
	r"^\s*(nice)\s*[!\.?]*\s*$",
	r"^\s*(cool)\s*[!\.?]*\s*$",
	r"^\s*(thanks|thank you|thx)\s*[!\.?]*\s*$",
	r"^\s*(haha|lol)\s*[!\.?]*\s*$",
	r"^\s*(hmm|hm)\s*[!\.?]*\s*$",
	r"^\s*(bye|goodbye|see you|later|see ya|take care)\s*[!\.?]*\s*$",
	r"^\s*.*\b(you('?re| are) (smart|clever|great|awesome|amazing|helpful))\b.*\s*[!\.?]*\s*$",
	r"^\s*.*(nice job|well done|great work)\b.*\s*[!\.?]*\s*$",
]


def detect_quip(text: str) -> bool:
	"""Detect short standalone or short multi-part reactions.

	Heuristics:
	- Ignore empty strings.
	- Exclude obvious questions (presence of '?' or leading WH-words).
	- Limit to short messages (<= 8 words) to avoid catching full sentences.
	- Match if any reaction token appears (e.g., oh, wow, nice, cool, thanks, haha, neat, awesome).
	- The server-side handler already checks `not is_on_topic(message)` before using this, so we don't
	  need to check topics here, but we remain conservative to avoid false positives.
	"""
	if not text:
		return False
	t = text.strip().lower()

	# Reject explicit questions or messages that begin with WH-words
	if '?' in t:
		return False
	if re.match(r"^\s*(what|why|how|when|where|who)\b", t):
		return False

	# Simple word count guard: only short messages are considered quips
	words = re.findall(r"\w+", t)
	if len(words) == 0 or len(words) > 8:
		return False

	# Check anchored short patterns first (covers single-word and very short reactions)
	for pat in _QUIP_PATTERNS:
		if re.search(pat, t):
			return True

	# Reaction tokens to allow multi-part short reactions like "oh wow that's neat"
	REACTION_TOKENS = [
		r"\boh\b", r"\bwow\b", r"\bnice\b", r"\bcool\b", r"\bthanks\b",
		r"\bthank you\b", r"\bthx\b", r"\bhaha\b", r"\blol\b", r"\bneat\b",
		r"\bawesome\b", r"\bgreat\b", r"\bwhoa\b", r"\binteresting\b", r"\bhmm\b",
		r"\bhm\b", r"\bindeed\b"
	]

	for tok in REACTION_TOKENS:
		if re.search(tok, t):
			return True

	return False


def detect_farewell(text: str) -> bool:
	"""Detect short farewells like 'bye', 'goodbye', 'see you', 'later'."""
	if not text:
		return False
	t = text.strip().lower()
	# only short messages
	if len(re.findall(r"\w+", t)) > 6:
		return False
	patterns = [r"\bbye\b", r"\bgoodbye\b", r"\bsee you\b", r"\blater\b", r"\bsee ya\b", r"\btake care\b"]
	for p in patterns:
		if re.search(p, t):
			return True
	return False


def detect_compliment(text: str) -> bool:
	"""Detect short compliments like "you're smart", 'nice job', 'well done', 'great work'."""
	if not text:
		return False
	t = text.strip().lower()
	# short guard
	if len(re.findall(r"\w+", t)) > 10:
		return False
	patterns = [r"\byou('?re| are) (smart|clever|great|awesome|amazing|helpful)\b", r"\bnice job\b", r"\bwell done\b", r"\bgreat work\b", r"\bwow\b"]
	for p in patterns:
		if re.search(p, t):
			return True
	return False


def explain_those_reply() -> str:
	"""Return a short human-friendly explanation of the common topics.
	Keep answers concise so they work well in the chat UI.
	"""
	return (
		"Here are brief explanations of the topics I mentioned:\n"
		"- DFA: Deterministic Finite Automaton — a finite-state machine with exactly one transition per symbol from each state; recognizes regular languages.\n"
		"- NFA: Nondeterministic Finite Automaton — like a DFA but allows multiple or epsilon transitions; every NFA can be converted to an equivalent DFA.\n"
		"- Regex: Regular expression — a concise notation for specifying regular languages; convertible to finite automata.\n"
		"- CFG: Context-Free Grammar — a set of production rules that generate context-free languages; parsed by PDAs.\n"
		"- PDA: Pushdown Automaton — a finite automaton equipped with a stack; recognizes context-free languages.\n"
		"- Turing Machine: a theoretical machine with an infinite tape used to model computation and decidability; more powerful than PDAs/DFAs.\n"
		"- Pumping Lemma: a property used to prove that certain languages are not regular (or not context-free, with the CF pumping lemma)."
	)


# Meta-question patterns (what are you, what do you do, who are you, etc.)
_META_PATTERNS = [
    r"\bwhat do you do\b",
    r"\bwhat are you for\b",
    r"\bwhat can you do\b",
    r"\bwho (are|r) you\b",
    r"\bwhat is this\b",
    r"\bwhat (are|is) you for\b",
    r"\bwhat's your purpose\b",
    r"\bwhat can you help (me )?with\b",
]


def detect_meta_question(text: str) -> bool:
	if not text:
		return False
	t = text.lower()
	# look for short meta-questions
	for pat in _META_PATTERNS:
		if re.search(pat, t):
			return True
	# Fallback heuristics: common short phrasings mentioning 'you' + intent words
	if re.search(r"\b(who (made|built|created|developed) (you|this))\b", t):
		return True
	if 'purpose' in t and ('you' in t or 'this' in t):
		return True
	if re.search(r"\bwhat (do|can) you (do|help)\b", t):
		return True
	# generic fallback: short meta-like questions containing 'you' and a wh-word
	if ('you' in t) and re.search(r"\b(what|who|why|purpose|help)\b", t):
		# only treat as meta if the message is reasonably short
		if len(re.findall(r"\w+", t)) <= 20:
			return True
	return False


def meta_reply() -> str:
    return (
		"I'm AutomaBot, your assistant focused on automata theory and formal languages. "
        "I can explain concepts like DFA/NFA, regular expressions, context-free grammars, PDAs, Turing machines, "
        "provide worked examples (regex→NFA→DFA), show proofs like the pumping lemma, and help with textbook-style problems. "
        "If you have a specific example or a small language, ask and I will walk through conversions or proofs step-by-step."
    )


# Historical/origin questions (who invented/created/when did automata theory start?)
_HISTORY_PATTERNS = [
	r"\bwho (created|invented|founded) (automata theory|automata)\b",
	r"\bwho (created|invented|founded) (the )?field of automata\b",
	r"\b(origin|history) of automata theory\b",
	r"\bwhen (did|was) automata theory (started|developed|invented)\b",
	r"\bwho (are|is) the founders of automata theory\b",
]


# Fun fact patterns
_FUN_FACT_PATTERNS = [
	r"\b(fun fact|interesting fact|did you know|trivia)\b.*\b(automata|automata theory|formal language)\b",
	r"\btell me (a )?fun fact\b.*\b(automata|formal)\b",
	r"\bcan you tell me (a )?fun fact\b",
	r"\bany fun facts\b",
	r"\bfun fact about automata\b",
	r"\bfun fact about formal\b",
]


def detect_history_question(text: str) -> bool:
	if not text:
		return False
	t = text.lower()
	# Direct pattern matches first
	for pat in _HISTORY_PATTERNS:
		if re.search(pat, t):
			logging.debug('detect_history_question: matched pattern %s for text: %s', pat, text)
			return True

	# Fallback: if user asks 'who' and mentions 'automata' or 'automata theory' and a history/verb token,
	# treat it as a history/origin question. This captures variations like "Who created the Automata Theory?"
	if re.search(r"\bwho\b", t) and re.search(r"\bautomata\b", t):
		if re.search(r"\b(created|invented|founded|origin|history|started|developed|discover(ed)?)\b", t):
			logging.debug('detect_history_question: matched fallback for who+automata+verb on text: %s', text)
			return True

	# Broader fallback: questions that mention 'automata' and common history/origin tokens
	if re.search(r"\bautomata\b", t) and re.search(r"\b(history|origin|start|started|develop|developed|invent|invented|create|created|found|founder|founders|when|how)\b", t):
		# keep reasonably short to avoid false positives
		if len(re.findall(r"\w+", t)) <= 40:
			logging.debug('detect_history_question: matched broad fallback for text: %s', text)
			return True

	return False


def detect_fun_fact_request(text: str) -> bool:
	"""Detect user requests for fun facts about automata theory.
	
	Examples:
	- "tell me a fun fact about automata"
	- "can you tell me an interesting fact?"
	- "any fun facts about formal languages?"
	- "did you know any cool facts?"
	"""
	if not text:
		return False
	t = text.lower()
	for pat in _FUN_FACT_PATTERNS:
		if re.search(pat, t):
			return True
	# Fallback heuristic: if user asks for 'fun fact' or similar without explicit topic,
	# and we're in a chat context about automata, allow it
	if re.search(r"\b(fun fact|trivia|interesting fact|did you know)\b", t):
		return True
	return False


def fun_fact_response() -> str:
	"""Return a random fun fact from the curated list."""
	if not _FUN_FACTS:
		return "I don't have any fun facts available right now."
	fact_entry = random.choice(_FUN_FACTS)
	return fact_entry["fact"]


def detect_fictional_automaton_question(text: str) -> bool:
	"""Detect user questions asking about fictional vs practical automatons/robots.

	Heuristics: looks for variants of 'fiction'/'fictional' or mentions of stories/movies/authors
	together with 'automaton(s)', 'automata', or 'robot(s)', or simple phrasing like
	'difference between fictional automatons and' or 'practical definition of automaton'.
	"""
	if not text:
		return False
	t = text.lower()
	if 'difference' in t and ('automaton' in t or 'automata' in t or 'robot' in t):
		return True
	if re.search(r'\bfiction(al)?\b|\bstory\b|\bmovie\b|\bnovel\b|\basimov\b|\bgolem\b', t) and \
	   re.search(r'\bautomaton(s)?\b|\bautomata\b|\brobot(s)?\b', t):
		return True
	# direct short phrasing
	if re.search(r'\bfictional automatons?\b', t) or re.search(r'\bpractical definition of automaton\b', t):
		return True
	return False



def history_reply(query: Optional[str] = None) -> str:
	"""Return a short, factual summary about the origins of automata theory.

	If a `query` is provided, append any relevant KB entries (via `retrieve_for`) to
	provide short, citable references.
	"""
	base = (
		"Automata theory developed gradually across the 1930s–1960s rather than being\n"
		"the work of a single person. Key milestones include:\n"
		"- Alan Turing (1936) — formalized the notion of computation with the Turing machine,\n"
		"  which influenced formal models of computation.\n"
		"- Stephen Kleene (1951) — showed the connection between regular expressions and finite\n"
		"  automata.\n"
		"- Michael O. Rabin and Dana Scott (1959) — established finite automata and their\n"
		"  mathematical foundations in the modern form.\n"
		"These and many others (e.g., Myhill, Nerode, Thompson) built the field; it is best\n"
		"viewed as a community effort over several decades rather than a single invention."
	)

	# If we have a query and KB available, append formatted KB references
	try:
		if query:
			hits = retrieve_for(query, top_k=4)
			if hits:
				refs = '\n\nReferences (from local KB):\n' + format_for(hits)
				return base + refs
	except Exception:
		logging.exception('KB retrieval failed while building history reply; returning base summary.')

	return base


# Patterns for detecting requests for formulas, theorems, or key facts/references.
_FORMULA_REQUEST_PATTERNS = [
	r"(formula|theorem|key fact|equation|important formula|important theorem|reference)",
]


def detect_formula_request(text: str) -> bool:
	"""Detect requests for formulas, theorems, or key facts from automata theory.
	
	Examples:
	- "can you give me a short important formula from automata theory?"
	- "what are some key theorems?"
	- "give me a formula for DFA minimization"
	"""
	if not text:
		return False
	t = text.lower()
	for pat in _FORMULA_REQUEST_PATTERNS:
		if re.search(pat, t):
			return True
	return False


# Curated fun facts about automata theory — interesting tidbits and historical anecdotes.
_FUN_FACTS = [
	{
		"fact": "Alan Turing's 1936 paper 'On Computable Numbers' introduced the Turing machine, one of the most important concepts in automata theory. Remarkably, Turing machines were purely theoretical at the time — actual computers didn't exist yet! His abstract model became the foundation for modern computer science."
	},
	{
		"fact": "The concept of 'halting' in a Turing machine comes from the Halting Problem, which Turing proved to be undecidable. This means no algorithm exists that can determine whether any given program will stop or run forever — a fundamental limit on computation itself!"
	},
	{
		"fact": "Regular expressions were formalized by Stephen Kleene in 1951 as part of his work on finite automata. He introduced the term 'regular event' and showed that regex notation exactly corresponds to the power of finite automata — this connection still drives modern text processing tools."
	},
	{
		"fact": "The subset construction algorithm, which converts an NFA to a DFA, can exponentially blow up the number of states. A DFA built from an NFA with n states could theoretically need 2^n states! This is why NFAs are sometimes preferred in theory even though DFAs are 'more deterministic.'"
	},
	{
		"fact": "The Chomsky hierarchy, developed by Noam Chomsky in the 1950s for natural language grammars, perfectly aligns with the power of different automata: DFAs ↔ Type 3 (regular), PDAs ↔ Type 2 (context-free), and TMs ↔ Type 0 (unrestricted). This connection between linguistics and computation is remarkable!"
	},
	{
		"fact": "Epsilon (ε) transitions in NFAs are powerful — you can jump between states without reading any input. Surprisingly, epsilon transitions don't add expressive power; every ε-NFA can be converted to a DFA. But they make constructing automata much easier, which is why Thompson construction uses them."
	},
	{
		"fact": "The pumping lemma doesn't prove a language is regular — it only proves a language is NOT regular. It's a one-way test used to find counterexamples. For instance, {a^n b^n | n ≥ 0} fails the pumping lemma, so we know it's not regular (but it IS context-free)."
	},
	{
		"fact": "Hopcroft's DFA minimization algorithm runs in O(n log n) time, which was a breakthrough. Before Hopcroft's 1971 algorithm, the best-known approach was O(n²). For large alphabets or many states, this improvement is massive and still used in compiler design today."
	},
	{
		"fact": "The Myhill-Nerode theorem provides a constructive way to build the minimal DFA for any regular language. It works by partitioning strings into equivalence classes — if two strings are 'indistinguishable' in how they continue to acceptance, they collapse into the same DFA state."
	},
	{
		"fact": "Pushdown automata are 'just barely' more powerful than finite automata because they add a single stack. That one stack is enough to recognize all context-free languages (like balanced parentheses), but a stack is not enough for Turing completeness. The extra power is surprisingly precise!"
	},
	{
		"fact": "The Universal Turing Machine, described in Turing's 1936 paper, can simulate any other Turing machine by reading a description of that machine as input. This is essentially the first description of a 'stored-program computer' and predates real computers by a decade!"
	},
	{
		"fact": "Thompson construction, which converts regex to ε-NFA, is elegant: each regex operation (concatenation, union, star) maps to a small set of NFA fragments that compose together. Modern regex engines use similar ideas, though with optimizations for speed."
	},
]

# Curated formulas, theorems, and key facts from automata theory.
# Each entry has a short name/category and a concise explanation or formula.
_FORMULAS_AND_FACTS = [
	{
		"name": "DFA Definition",
		"formula": "A DFA is a 5-tuple M = (Q, Σ, δ, q₀, F) where:\n"
				   "  Q: finite set of states\n"
				   "  Σ: input alphabet\n"
				   "  δ: Q × Σ → Q (transition function)\n"
				   "  q₀: start state\n"
				   "  F ⊆ Q: accepting states"
	},
	{
		"name": "Pumping Lemma for Regular Languages",
		"formula": "If L is regular, then ∃ p ≥ 1 (pump length) such that ∀ w ∈ L with |w| ≥ p,\n"
				   "we can write w = xyz where |xy| ≤ p, |y| ≥ 1, and ∀ i ≥ 0: xy^i z ∈ L"
	},
	{
		"name": "Thompson Construction",
		"formula": "Algorithm to convert a regular expression to an ε-NFA:\n"
				   "- Base: ∅ → single state with no transitions; a ∈ Σ → two states with transition labeled a\n"
				   "- Operations: concatenation (chain), union (split/merge), and Kleene star (loops)"
	},
	{
		"name": "Subset Construction (NFA to DFA)",
		"formula": "DFA states = 2^Q (power set of NFA states). For each DFA state S ⊆ Q and input a ∈ Σ:\n"
				   "  δ_DFA(S, a) = ∪_{q ∈ S} δ_NFA(q, a) (including ε-closures)"
	},
	{
		"name": "Myhill-Nerode Theorem",
		"formula": "Language L is regular iff the Myhill-Nerode equivalence relation has finitely many classes.\n"
				   "Two strings x, y are equivalent (x ≡ y) if ∀ z: xz ∈ L ⟺ yz ∈ L"
	},
	{
		"name": "Context-Free Pumping Lemma",
		"formula": "If L is context-free, then ∃ p ≥ 1 such that ∀ w ∈ L with |w| ≥ p,\n"
				   "w = uvxyz where |vxy| ≤ p, |vy| ≥ 1, and ∀ i ≥ 0: uv^i xy^i z ∈ L"
	},
	{
		"name": "Chomsky Hierarchy",
		"formula": "Type 3 (Regular) ⊂ Type 2 (Context-Free) ⊂ Type 1 (Context-Sensitive) ⊂ Type 0 (Recursively Enumerable)"
	},
	{
		"name": "PDA Definition",
		"formula": "A PDA is M = (Q, Σ, Γ, δ, q₀, Z₀, F) where:\n"
				   "  Q: states, Σ: input alphabet, Γ: stack alphabet\n"
				   "  δ: Q × Σ ∪ {ε} × Γ → 𝒫(Q × Γ*) (transition function)\n"
				   "  q₀: start state, Z₀: initial stack symbol, F: accepting states"
	},
	{
		"name": "Turing Machine Definition",
		"formula": "M = (Q, Σ, Γ, δ, q₀, q_accept, q_reject) where:\n"
				   "  δ: Q × Γ → Q × Γ × {L, R} (move left/right on infinite tape)\n"
				   "  Recognizes recursively enumerable languages"
	},
	{
		"name": "Closure Properties (Regular Languages)",
		"formula": "Regular languages are closed under: union, concatenation, Kleene star, complement, intersection, difference, reversal"
	},
	{
		"name": "Time Complexity (DFA Minimization)",
		"formula": "Hopcroft's algorithm: O(n log n) where n = |Q|. Naive algorithm: O(n² |Σ|)"
	}
]


def formula_response(user_message: str) -> str:
	"""Generate a response by selecting one or more formulas/facts from the curated list.
	
	If the user message mentions a specific topic (dfa, pda, pumping, etc.),
	try to match it; otherwise return random formulas.
	
	Supports numeric quantities: "give me three more" returns 3 formulas.
	"""
	m = user_message.lower()
	count = extract_count_from_message(user_message)
	
	# Try to match specific topics to relevant formulas
	topic_map = {
		r'\bdfa\b': ['DFA Definition', 'Time Complexity (DFA Minimization)'],
		r'\bpda\b': ['PDA Definition'],
		r'\bpumping\b': ['Pumping Lemma for Regular Languages', 'Context-Free Pumping Lemma'],
		r'\bthompson': ['Thompson Construction'],
		r'\bsubset construction\b': ['Subset Construction (NFA to DFA)'],
		r'\bmyhill|nerode': ['Myhill-Nerode Theorem'],
		r'\bchomsky': ['Chomsky Hierarchy'],
		r'\bturing': ['Turing Machine Definition'],
		r'\bclosure': ['Closure Properties (Regular Languages)'],
		r'\bcontext.?free|cfg': ['Context-Free Pumping Lemma', 'PDA Definition'],
	}
	
	matched_formulas = []
	for pattern, formula_names in topic_map.items():
		if re.search(pattern, m):
			matched_formulas.extend(formula_names)
	
	# Remove duplicates while preserving order
	matched_formulas = list(dict.fromkeys(matched_formulas))
	
	# Collect `count` formulas
	selected = []
	for _ in range(count):
		if matched_formulas:
			# Pick a random from matched formulas
			name = random.choice(matched_formulas)
			entry = next((f for f in _FORMULAS_AND_FACTS if f['name'] == name), None)
		else:
			# Pick a random from all formulas
			entry = random.choice(_FORMULAS_AND_FACTS)
		
		if entry:
			selected.append(entry)
	
	# Format response: single or multiple
	if count == 1:
		entry = selected[0] if selected else random.choice(_FORMULAS_AND_FACTS)
		# Single formula: Title, blank line, content, single trailing newline
		return f"{entry['name']}\n\n{entry['formula']}\n"
	else:
		# Multiple formulas with clean formatting: numbered items separated by a blank line
		results = []
		for i, entry in enumerate(selected, 1):
			results.append(f"{i}. {entry['name']}\n\n{entry['formula']}")
		# Join items with two newlines and end with a single newline
		return "\n\n".join(results) + "\n"


# Patterns for detecting follow-up requests like "give me another one", "one more", "continue", etc.
# These are common requests to continue/repeat content without explicit topic keywords.
# Enhanced to also catch queries with just numbers like "five" or "show me 5"
_FOLLOWUP_PATTERNS = [
	r"(give me another|one more|another one|show me another|another|more|continue|again|next one|give me \d+|show \d+|show me \d+)",
]


# Mapping of English number words to digits
_NUMBER_WORDS = {
	'zero': 0, 'one': 1, 'two': 2, 'three': 3, 'four': 4, 'five': 5,
	'six': 6, 'seven': 7, 'eight': 8, 'nine': 9, 'ten': 10,
	'eleven': 11, 'twelve': 12, 'thirteen': 13, 'fourteen': 14, 'fifteen': 15,
	'twenty': 20, 'thirty': 30, 'forty': 40, 'fifty': 50
}


def extract_count_from_message(text: str) -> int:
	"""Extract a numeric count from a follow-up request.
	
	Handles formats like:
	- "give me three more" -> 3
	- "show me 5" -> 5
	- "two more" -> 2
	- "give me 10 more" -> 10
	- "another one" (no explicit count) -> 1
	
	Returns a count between 1 and 15 (cap at 15 to avoid spam).
	"""
	if not text:
		return 1
	
	t = text.lower()
	
	# Try to find a digit sequence first (e.g., "5", "12")
	digit_match = re.search(r'\b(\d+)\b', t)
	if digit_match:
		count = int(digit_match.group(1))
		return min(count, 15)  # cap at 15
	
	# Try to find number words (e.g., "three", "five")
	for word, num in _NUMBER_WORDS.items():
		if re.search(r'\b' + word + r'\b', t):
			return min(num, 15) if num > 0 else 1
	
	# Default: single formula
	return 1


def detect_followup_request(text: str) -> bool:
	"""Detect follow-up requests like 'give me another one', 'one more', 'continue', etc.
	
	These indicate the user wants more content without explicitly stating a topic.
	Used to relax strictness and allow contextual follow-ups.
	Supports numeric quantities like "give me three more" or "show 5".
	
	Examples:
	- "give me another one"
	- "one more"
	- "show me another"
	- "give me three more"
	- "continue"
	- "again"
	"""
	if not text:
		return False
	t = text.lower()
	for pat in _FOLLOWUP_PATTERNS:
		if re.search(pat, t):
			return True
	return False


# Curated on-topic example sentences to enable a lightweight semantic similarity check.
# We compute a simple bag-of-words cosine similarity between the user message and these examples.
_CURATED_EXAMPLES = [
	'What is a deterministic finite automaton and how does it differ from an NFA?',
	'Convert the regular expression a(b|c)* to an NFA using Thompson construction.',
	'Explain the pumping lemma for regular languages and show a proof example.',
	'Describe pushdown automata and context-free grammars for context-free languages.',
	'How do you minimize a DFA and what is the Myhill-Nerode theorem?',
	'Explain Turing machines and decidability vs. recognizability.',
	'Closure properties of regular and context-free languages.',
	'What is the Chomsky hierarchy and which languages belong to each class?',
	'Show a step-by-step conversion from NFA to DFA for a small example.',
	'Give a context-free grammar for the language {a^n b^n c^m | n,m >= 0} and explain derivations.',
	'Demonstrate Thompson construction on a simple regex and then build the equivalent DFA via subset construction.',
	'Prove that a language is not regular using the pumping lemma with a concrete witness string.',
	'Tell me about epsilon transitions in nondeterministic finite automata.',
	'How does the subset construction algorithm work?',
	'What is the relationship between regular expressions and finite automata?',
	'Explain the difference between recognition and generation of languages.',
	'Give examples of decidable and undecidable problems.',
	'What makes a language context-free instead of regular?',
	'How do you trace through a DFA with an input string?',
	'Describe the structure and operation of a Turing machine.',
	'What is the halting problem and why is it undecidable?',
	'Explain how to convert a grammar to Chomsky Normal Form.',
	'What are the differences between DFA, NFA, PDA, and Turing machines?',
	'How do you prove a language is not context-free?',
	'Show the state diagram for a simple automaton.',
	'Explain lexical analysis and tokenization in compilers.',
	'What is the significance of the Myhill-Nerode theorem?',
	'How does an LL parser differ from an LR parser?',
	'Give a grammar for balanced parentheses.',
	'Why does the pumping lemma only prove languages are not regular?'
]


def _tokenize(text: str):
	if not text:
		return []
	# simple tokenization: lowercase, keep alphanumerics, split on non-word
	tokens = re.findall(r"\w+", text.lower())
	return tokens


def _tf_vector(tokens):
	v = {}
	for t in tokens:
		v[t] = v.get(t, 0) + 1
	return v


def _cosine_sim(a, b):
	# a and b are term-frequency dicts
	if not a or not b:
		return 0.0
	dot = 0
	for k, va in a.items():
		vb = b.get(k, 0)
		dot += va * vb
	norm_a = sum(v * v for v in a.values()) ** 0.5
	norm_b = sum(v * v for v in b.values()) ** 0.5
	if norm_a == 0 or norm_b == 0:
		return 0.0
	return dot / (norm_a * norm_b)


def detect_obviously_off_topic(text: str) -> bool:
	"""Detect obviously off-topic questions (grammar, general knowledge, etc.) that should be rejected.
	
	Returns True if the question is clearly NOT about automata theory/formal languages.
	This is a conservative filter to catch common off-topic patterns.
	"""
	if not text:
		return False
	
	t = text.lower()
	
	# Grammar, language, and English usage questions
	if re.search(r'\b(grammar|spell|spelling|apostrophe|apostrophes|comma|semicolon|colon|dash|hyphen|punctuation)\b', t):
		if not re.search(r'\b(automata|formal|language|regular|context.?free|dfa|nfa|pda|turing)\b', t):
			return True
	
	# "How to use" general questions (not automata-related)
	if re.search(r'\bhow to use\b', t):
		if not re.search(r'\b(automata|formal|language|dfa|nfa|pda|turing|grammar|regex|expression)\b', t):
			return True
	
	# Dictionary/definition of common English words (not automata)
	if re.search(r'\bmeaning of\b|\bdefine\b', t):
		if not re.search(r'\b(automata|formal|language|dfa|nfa|pda|turing|grammar|regex|transition|state)\b', t):
			return True
	
	# Math (not automata-related)
	if re.search(r'\b(algebra|calculus|geometry|trigonometry|differential|integral|equation|derivative)\b', t):
		if not re.search(r'\b(automata|formal|language|dfa|nfa|pda|turing)\b', t):
			return True
	
	# Science/general knowledge (not automata)
	if re.search(r'\b(physics|chemistry|biology|history|geography|biology|astronomy)\b', t):
		if not re.search(r'\b(automata|formal|language|dfa|nfa|pda|turing)\b', t):
			return True
	
	# Cooking, sports, entertainment (not automata)
	if re.search(r'\b(recipe|cook|cooking|sport|game|movie|music|celebrity|actor|singer|band)\b', t):
		return True
	
	return False


def _get_context():
	"""Get request-scoped conversation context from Flask's g object.
	
	This ensures each request has its own isolated context, preventing
	cross-contamination between concurrent users.
	"""
	return g.get('__gen_ctx', None)


def _set_context(ctx):
	"""Set request-scoped conversation context in Flask's g object."""
	g.__gen_ctx = ctx


def _clear_context():
	"""Clear request-scoped context."""
	if hasattr(g, '__gen_ctx'):
		del g.__gen_ctx
	# Use the configured global threshold if not explicitly provided
	if threshold is None:
		threshold = SEMANTIC_THRESHOLD
	# Try embeddings-based comparison first if available, otherwise fall back to bag-of-words.
	# Embeddings path: use google.generativeai client if configured to compute embeddings for examples and the input.
	try:
		if API_KEY and genai is not None:
			# Compute example embeddings cache with thread-safe locking
			global _EXAMPLE_EMBEDDINGS_CACHE
			
			if _EXAMPLE_EMBEDDINGS_CACHE is None:
				with _SHARED_STATE_LOCK:
					# Double-check after acquiring lock (avoid race condition during initialization)
					if _EXAMPLE_EMBEDDINGS_CACHE is None:
						try:
							# attempt to create embeddings for the curated examples using Google's API
							embeds = []
							for example in _CURATED_EXAMPLES:
								resp = genai.embed_content(model='models/embedding-001', content=example)
								embed = resp.get('embedding') if isinstance(resp, dict) else resp.embedding
								embeds.append(embed)
							_EXAMPLE_EMBEDDINGS_CACHE = embeds
						except Exception:
							logging.exception('Failed to compute example embeddings; falling back to bag-of-words semantic.')
							_EXAMPLE_EMBEDDINGS_CACHE = []  # Mark as attempted to avoid retry loop

			if _EXAMPLE_EMBEDDINGS_CACHE:
				try:
					# get embedding for input text using Google's embedding model
					r2 = genai.embed_content(model='models/embedding-001', content=text)
					t_embed = r2.get('embedding') if isinstance(r2, dict) else r2.embedding

					# compute cosine similarity between t_embed and each example embedding
					def cos_list(a, b):
						if not a or not b:
							return 0.0
						dot = sum(x * y for x, y in zip(a, b))
						na = sum(x * x for x in a) ** 0.5
						nb = sum(y * y for y in b) ** 0.5
						if na == 0 or nb == 0:
							return 0.0
						return dot / (na * nb)

					best_sim = 0.0
					for ex_emb in _EXAMPLE_EMBEDDINGS_CACHE:
						sim = cos_list(t_embed, ex_emb)
						if sim > best_sim:
							best_sim = sim
					return best_sim >= threshold
				except Exception:
					logging.exception('Embeddings call failed during semantic check; falling back to bag-of-words.')

	except Exception:
		# anything goes wrong with embeddings, fall back
		logging.exception('Embedding-based semantic check encountered an error; using fallback.')

	# Fallback bag-of-words cosine similarity
	toks = _tokenize(text)
	if not toks:
		return False
	v = _tf_vector(toks)
	best = 0.0
	for ex in _CURATED_EXAMPLES:
		ve = _tf_vector(_tokenize(ex))
		sim = _cosine_sim(v, ve)
		if sim > best:
			best = sim
	return best >= threshold


def is_on_topic(text: str) -> bool:
	"""Return True if the text appears related to automata theory / formal languages.

	Logic: quick keyword check first (fast, conservative). If no keyword matches, run a lightweight
	semantic similarity check against curated examples to reduce false negatives.
	Also rejects obviously off-topic questions (grammar, general knowledge, etc.).
	"""
	if not text:
		return False
	
	# First, reject obviously off-topic questions
	if detect_obviously_off_topic(text):
		return False
	
	t = text.lower()
	# word boundary check for short tokens like 'dfa' or 'pda'
	for kw in _KEYWORDS:
		if re.search(r'\b' + re.escape(kw) + r'\b', t):
			return True
	# no keyword match, try semantic similarity
	return semantic_is_on_topic(text)





def simple_fallback(user_message: str) -> str:
	"""A small set of canned answers for common automata/formal-languages questions.
	Used when the generative API is not available or fails.
	"""
	m = user_message.lower()

	# If the user asks for a beginner-friendly explanation of Automata Theory,
	# return a longer, structured introduction so the app can answer complex
	# novice-targeted queries even without the generative API.
	if re.search(r"\b(explain|teach|introduce|what is|can you explain)\b.*\b(automata|automata theory)\b", m):
		return explain_automata_for_beginners()
	
	# Check for specific core topics with quick answers
	if 'dfa' in m or 'deterministic finite' in m:
		return ('A DFA (Deterministic Finite Automaton) is a 5-tuple (Q, Σ, δ, q0, F). ' 
				'It has a single transition for each symbol in Σ from every state. It recognizes regular languages.')
	if 'nfa' in m or 'non-deterministic' in m or 'nondeterministic' in m:
		return ('An NFA (Nondeterministic Finite Automaton) can have multiple or epsilon transitions for a symbol. ' 
				'Every NFA has an equivalent DFA (subset construction).')
	if 'regular expression' in m or 'regex' in m or re.search(r'\ba\|\(b\)', m):
		return ('Regular expressions describe regular languages and correspond to finite automata. ' 
				'You can convert a regex to an NFA (Thompson construction) and then to a DFA.')
	if 'pda' in m or 'pushdown' in m:
		return ('A PDA (Pushdown Automaton) recognizes context-free languages and extends finite automata with a stack. ' 
				'Context-free grammars (CFGs) generate context-free languages.')
	if re.search(r'\b(context.?free|cfg)\b', m):
		return ('Context-Free Grammars (CFGs) use production rules to generate context-free languages. ' 
				'A Pushdown Automaton (PDA) recognizes these languages. Examples: balanced parentheses, arithmetic expressions.')
	if 'turing' in m or re.search(r'\btm\b', m):
		return ('A Turing Machine is a model of computation with an infinite tape and read/write head. ' 
				'It defines the class of computable functions and recursively enumerable languages.')
	if 'pumping lemma' in m or 'pumping' in m:
		return ('The pumping lemma shows that all regular languages have a property: long strings can be "pumped" (repeated parts can be iterated). ' 
				'It\'s used to prove a language is NOT regular. There\'s also a pumping lemma for context-free languages.')
	if 'subset construction' in m or 'nfa to dfa' in m:
		return ('Subset construction converts an NFA to an equivalent DFA. Each DFA state represents a set of NFA states. ' 
				'The algorithm: for each DFA state S and symbol a, compute the union of all NFA transitions from states in S on a.')
	if 'thompson' in m or 'thompson construction' in m:
		return ('Thompson construction converts a regular expression to an ε-NFA. It works recursively: base cases (∅, ε, symbol a), ' 
				'and operations (union, concatenation, Kleene star combine NFA fragments).')
	if 'myhill' in m or 'nerode' in m or 'myhill-nerode' in m:
		return ('The Myhill-Nerode theorem provides a way to construct a minimal DFA. Two strings are equivalent if they behave identically for all continuations. ' 
				'Equivalence classes become DFA states.')
	if 'chomsky' in m or 'chomsky hierarchy' in m:
		return ('The Chomsky hierarchy ranks languages by expressiveness: Type 3 (Regular) ⊂ Type 2 (Context-Free) ⊂ Type 1 (Context-Sensitive) ⊂ Type 0 (Recursively Enumerable). ' 
				'Each level corresponds to automata: DFA, PDA, Linear Bounded Automaton, Turing Machine.')
	if 'closure' in m or 'closure properties' in m:
		return ('Regular languages are closed under union, concatenation, Kleene star, complement, intersection, reversal, difference. ' 
				'Context-free languages are closed under union, concatenation, Kleene star, but NOT intersection or complement.')
	if 'decidable' in m or 'decidability' in m:
		return ('A problem is decidable if there exists an algorithm (Turing machine) that always halts and gives a yes/no answer. ' 
				'Example: "Does this DFA accept string w?" is decidable. The Halting Problem is undecidable.')
	if 'halting problem' in m or 'halting' in m:
		return ('The Halting Problem asks: given a program and input, does the program halt? Turing proved this is undecidable — ' 
				'no algorithm can determine this for all programs. It\'s a fundamental limit on computation.')
	if 'state diagram' in m or 'transition' in m:
		return ('A state diagram visually represents an automaton. Nodes are states, edges labeled with input symbols are transitions. ' 
				'Double circles mark accepting states. It\'s useful for designing and understanding small automata.')
	if 'language' in m and 'generate' in m:
		return ('A grammar generates a language through production rules. Starting from a start symbol, repeatedly apply rules until you get a string of terminals. ' 
				'The set of all possible strings is the generated language.')
	if 'parse' in m or 'parser' in m or 'll parser' in m or 'lr parser' in m:
		return ('A parser takes input (tokens) and builds a parse tree according to a grammar. LL parsers read left-to-right with leftmost derivations; ' 
				'LR parsers read left-to-right with rightmost derivations (and are more powerful).')
	if 'lexical analysis' in m or 'tokeniz' in m or 'scanning' in m:
		return ('Lexical analysis (scanning/tokenization) converts a stream of characters into tokens (meaningful units like keywords, identifiers, numbers). ' 
				'It\'s the first phase of a compiler, typically implemented using finite automata.')
	if 'grammar' in m and 'normal form' in m:
		return ('Normal forms simplify grammars: Chomsky Normal Form (CNF) has rules A → BC or A → a; ' 
				'Greibach Normal Form (GNF) has rules A → aα where a is a terminal. Useful for parsing and proofs.')
	if 'derivation' in m or 'derivations' in m:
		return ('A derivation shows how to generate a string from a grammar. Each step applies one production rule. ' 
				'Leftmost derivation applies rules to the leftmost non-terminal; rightmost derivation applies to the rightmost.')
	if 'ambiguous' in m or 'ambiguity' in m:
		return ('A grammar is ambiguous if some string has multiple parse trees (two distinct derivations). ' 
				'Ambiguity is problematic in compiler design; we prefer unambiguous (or disambiguated) grammars.')
	if 'prove' in m or 'proof' in m:
		return ('To prove a language is NOT regular, use the pumping lemma: assume it\'s regular, show a string that contradicts the pumping property. ' 
				'To prove NOT context-free, use the context-free pumping lemma similarly.')
	if 'minimize' in m or 'minimization' in m:
		return ('DFA minimization removes unreachable and equivalent states, producing a smaller DFA that recognizes the same language. ' 
				'Algorithms: partition refinement (Hopcroft: O(n log n)), or simple equivalence checking (O(n²)).')

	# Expanded fallback with worked-example starters and guidance
	generic = ("I can help with automata theory and formal languages: e.g., DFA, NFA, regex, CFGs, PDAs, TMs, Pumping Lemma, "
			   "closure properties, decidability, parsing, grammars. Ask about conversions, proofs, language properties, or give me an example.")

	# Provide a few concrete example prompts that the user can copy & adapt.
	examples = (
		"\n\nExamples you can ask:\n"
		"- 'Show steps to convert regex (a|b)*abb to a DFA, including intermediate NFA.'\n"
		"- 'Prove that {a^n b^n | n>=0} is not regular using the pumping lemma; show the witness string and pumping argument.'\n"
		"- 'Give a PDA for the language {a^n b^n | n>=0} with transition table and explain stack behavior.'\n"
		"- 'Explain subset construction from NFA to DFA with a concrete 3-state example and show the resulting DFA states.'\n"
		"- 'Minimize this DFA: provide Myhill-Nerode equivalence classes and the minimized machine.'\n"
		"- 'Show a context-free grammar for L = {a^n b^n c^m | n,m >= 0} and give a few derivations.'\n"
		"- 'What is the halting problem and why is it undecidable?'\n"
		"- 'Explain the differences between LL and LR parsers.'\n"
	)

	long_help = (
		"If you want a worked example, paste a small language, regex, grammar, or machine and I will walk through conversions, proofs, or derivations step-by-step. "
		"Examples include conversion steps (regex→NFA→DFA), pumping lemma proofs, PDA design, grammar derivations, minimization, and decidability discussion. "
		"For privacy and safety, I only handle topics strictly related to automata theory and formal languages."
	)

	return generic + examples + "\n" + long_help


def explain_automata_for_beginners() -> str:
	"""Return a gentle, step-by-step explanation of Automata Theory for complete beginners.

	This helper is used by the fallback responder when the cloud model is not available.
	"""
	return '''Automata Theory — a beginner-friendly introduction:

1) What is Automata Theory and why it matters:
Automata Theory studies "machines" (called automata) that read inputs and decide whether the input belongs to a particular set called a language. It helps us understand what computers can and cannot compute, and it gives practical methods for tasks like text searching, compiler design, and verifying simple systems.

2) Basic building blocks (simple terms):
- Alphabet (Σ): a set of symbols, e.g., {a, b}.
- String: a finite sequence of symbols from the alphabet, e.g., 'abba'.
- Language: a set of strings over an alphabet (for example, all strings with an even number of a's).

3) The simplest machines — Finite Automata (DFA/NFA):
- Deterministic Finite Automaton (DFA): a machine with a finite number of states that reads the input left-to-right and follows exactly one transition for each symbol. If it ends in an accepting state, the input is accepted.
- Nondeterministic Finite Automaton (NFA): like a DFA but can have multiple possible transitions (or epsilon moves). NFAs are equivalent in power to DFAs: anything an NFA accepts, some DFA accepts too.

4) Regular expressions and their relation to automata:
Regular expressions are a way to describe patterns (languages) — for example, 'a*b' means zero or more a's followed by a b. Every regular expression corresponds to a finite automaton, and vice versa. This is why regex engines are useful for searching and simple parsing.

5) More power — Context-Free Grammars (CFGs) and Pushdown Automata (PDA):
Some languages need more than finite memory (for example, strings with n a's followed by n b's). Context-free grammars describe such languages, and pushdown automata (finite automata with a stack) recognize them. This is the theory behind many programming language parsers.

6) Theoretical limit — Turing Machines:
A Turing Machine is an abstract machine with an infinite tape used to model general computation. It can simulate any algorithm that a real computer can run (this is the idea behind 'computability'). Some problems are undecidable even for Turing machines.

7) How to learn more (practical steps):
- Start with examples: build small DFAs and NFAs for languages like 'strings ending in 01' or 'strings with an even number of a's'.
- Practice converting regex → NFA → DFA on short examples.
- Learn basic CFGs and try to write a grammar for simple nested structures like balanced parentheses.
- Read intuitive explanations of the pumping lemma and use it to prove a language is not regular (start with canonical examples).

8) A short example to make it concrete:
Language: strings over {a,b} that end with 'ab'. A simple DFA: start state q0, on 'a' go to q1, on 'b' stay in q0, from q1 on 'b' go to accept state q2, and so on — try drawing a 2–3 state machine and feeding sample strings to see acceptance behavior.

If you want, I can now: give a specific small example and walk through it step-by-step, draw the corresponding automaton (text description), or show conversions between regex, NFA, and DFA for a concrete pattern.'''


def generate_response(user_message: str) -> str:
	"""Generate a reply. Prefer the configured generative AI client; otherwise use the fallback.

	The generator is constrained by the server-side topic check (is_on_topic) so this function assumes the message passed is on-topic.
	"""
	# Try retrieving KB entries first (always available) and format them
	try:
		kb_hits = retrieve_for(user_message, top_k=4)
		if kb_hits:
			kb_response = "Here's what I found in my knowledge base:\n\n" + format_for(kb_hits)
			# If KB results are good, return them directly
			# (This ensures KB knowledge is always available, even if generative AI fails)
			if len(kb_response) > 100:  # Sanity check that we got meaningful results
				return kb_response
	except Exception:
		logging.exception('KB retrieval failed; continuing with generative model attempt.')

	# Try the cloud model if available & configured
	# Only attempt to call the generative client if it is configured and exposes the expected API surface.
	if API_KEY and genai is not None and hasattr(genai, 'GenerativeModel'):
		try:
			system_prompt = (
				'You are an expert tutor in automata theory and formal languages. '
				'Answer clearly and concisely. Only answer questions that are strictly about automata theory, formal languages, ' 
				'or directly related theory (e.g., computability, decidability). If the user asks anything outside these topics, ' 
				'refuse and remind them this assistant only handles automata/formal languages.'
			)
			# Use a conservative lower temperature.
			# Try to be compatible with common genai client shapes; handle variations in returned structure.
			# Encourage beginner-friendly, step-by-step explanations when requested
			# Strong factuality requirements: ask the model to be concise, factual, and to avoid hallucination.
			system_prompt += (
				" If the user asks for an explanation targeted at a beginner or someone with no prior knowledge, "
				"provide a gentle, step-by-step explanation with simple analogies, concrete examples, and suggested next steps for learning. "
				"Be strictly factual: cite standard theorems or known constructions when making factual claims, and if you are unsure about a factual claim, say 'I don't know' or ask for clarification instead of guessing. "
				"Avoid speculative language. When you provide a factual statement that comes from a well-known theorem or construction, include the theorem name or method (for example, 'By Thompson construction...' or 'Myhill-Nerode theorem states...')."
			)
			# if a conversation context is provided, include it as an extra system message so the model
			# can use recent history to produce coherent replies.
			messages = [{'role': 'system', 'content': system_prompt}]

			# Retrieval augmentation: if the user's query is likely to ask for formulas/definitions/theorems,
			# gather authoritative KB entries and include them as a system-level grounding message.
			try:
				kb_hits = retrieve_for(user_message, top_k=3)
				if kb_hits:
					grounding = 'Authoritative references:\n\n' + format_for(kb_hits)
					messages.append({'role': 'system', 'content': grounding})
			except Exception:
				# don't fail if KB retrieval breaks
				logging.exception('KB retrieval failed; continuing without grounding.')
			# note: callers may have set a ctx string in the request-scoped context via _set_context.
			# Retrieve and use it for conversation grounding.
			ctx = _get_context()
			if ctx:
				messages.append({'role': 'system', 'content': f'Conversation history (recent):\n{ctx}'})
			messages.append({'role': 'user', 'content': user_message})

			# Use Google Generative AI's generate_content API
			try:
				model = genai.GenerativeModel('gemini-pro')
				# Format messages for genai API (convert to string representation)
				formatted_messages = []
				for m in messages:
					role = m.get('role', 'user')
					content = m.get('content', '')
					formatted_messages.append(f"{role}: {content}")
				prompt = "\n".join(formatted_messages)
				
				resp = model.generate_content(prompt, generation_config=genai.types.GenerationConfig(temperature=0.2))
				text = resp.text if resp and hasattr(resp, 'text') else None
			except Exception as e:
				logging.exception('Failed to call genai.GenerativeModel: %s', str(e))
				text = None

			if text:
				# perform a lightweight hedging/uncertainty check; if the model hedged, fall back to curated responder
				try:
					if not is_confident_text(text):
						logging.warning('Generative API returned hedged/uncertain text; using fallback responder for safety.')
						return simple_fallback(user_message)
					# If confident, append KB references (if any) to the end of the reply to ground claims.
					try:
						kb_after = retrieve_for(user_message, top_k=3)
						if kb_after:
							refs = '\n\nReferences (authoritative):\n' + format_for(kb_after)
							# Append to model text; callers will format reply_html later
							return text + refs
					except Exception:
						logging.exception('KB post-check failed; returning model output without appended references.')
					return text
				except Exception:
					# if checking fails, still return the model text but log
					logging.exception('Failed while checking model response confidence; returning model output.')
					return text
		except Exception:
			logging.exception('Generative API call failed; falling back to local responder.')

	# final fallback
	return simple_fallback(user_message)


def format_reply_html(text: str) -> str:
	"""Return an HTML-safe version of the reply with paragraphs and <br> linebreaks.

	Logic:
	- Split text into paragraphs on blank lines (two or more newlines).
	- Within a paragraph, convert single newlines to <br> so line breaks are preserved.
	- Escape HTML special characters to avoid injection.
	"""
	if not text:
		return ''
	# Normalize line endings
	text = text.replace('\r\n', '\n').replace('\r', '\n')
	# Split into paragraphs on two-or-more newlines
	parts = re.split(r"\n\s*\n", text)
	html_parts = []
	for p in parts:
		p = p.strip()
		if not p:
			continue
		# Escape then replace single newlines with <br>
		esc = html.escape(p)
		esc = esc.replace('\n', '<br>')
		html_parts.append(f"<p>{esc}</p>")
	return '\n'.join(html_parts)


def is_confident_text(text: str) -> bool:
	"""Return True if the text appears confident (no hedging language).

	This is a lightweight heuristic: detect explicit hedging tokens that indicate uncertainty
	("I think", "maybe", "probably", "might", "could be", "seems", etc.).
	If any appear, consider the reply not confidently factual.
	"""
	if not text:
		return False
	hedges = [
		r"\bi think\b", r"\bI believe\b", r"\bprobably\b", r"\bmaybe\b",
		r"\bmight\b", r"\bcould be\b", r"\bseems?\b", r"\bprobably\b",
		r"\bpossibly\b", r"\bmay be\b", r"\bI'm not sure\b", r"\bI don't know\b",
	]
	t = text.lower()
	for h in hedges:
		if re.search(h, t):
			return False
	return True


def make_reply_payload(reply: str, **extra) -> dict:
	"""Build a consistent JSON payload for chat replies including HTML-formatted text.

	All successful chat responses should include both `reply` (plain text) and `reply_html` (escaped HTML
	with paragraphs and <br> preserved). `extra` can include additional keys to be merged.
	"""
	payload = {'ok': True, 'reply': reply, 'reply_html': format_reply_html(reply)}
	if extra:
		payload.update(extra)
	return payload


def extract_topic_from_last_message(last_message: str) -> str:
	"""Extract the main topic from the last assistant message to provide contextual examples.
	
	Returns a topic identifier (e.g., 'dfa', 'pumping_lemma', 'regex', etc.) based on keywords.
	"""
	if not last_message:
		return None
	m = last_message.lower()
	
	# Check for key topics
	topic_keywords = {
		'dfa': [r'\bdfa\b', r'\bdeterministic finite'],
		'nfa': [r'\bnfa\b', r'\bnondeterministic finite'],
		'regex': [r'\bregular expression\b', r'\bregex\b', r'\bthompson'],
		'subset_construction': [r'\bsubset construction\b', r'\bnfa.*dfa'],
		'pda': [r'\bpda\b', r'\bpushdown'],
		'cfg': [r'\b(context.?free|cfg)\b', r'\bgrammar\b'],
		'pumping_lemma': [r'\bpumping lemma\b', r'\bpumping\b'],
		'minimize': [r'\bminimiz', r'\bhopcroft', r'\bmyhill'],
		'closure': [r'\bclosure\b', r'\bclosure properties'],
		'chomsky': [r'\bchomsky'],
		'turing': [r'\bturing machine\b', r'\bturing\b', r'\btm\b'],
		'decidable': [r'\b(decidable|undecidable|halting)\b'],
		'parsing': [r'\b(parsing|parser|ll parser|lr parser)\b'],
		'derivation': [r'\bderivation\b', r'\bgrammar\b'],
	}
	
	for topic, patterns in topic_keywords.items():
		for pattern in patterns:
			if re.search(pattern, m):
				return topic
	
	return None


def provide_example_for_topic(topic: str) -> str:
	"""Generate a contextual example based on the topic from the previous message.
	
	Returns a concrete example relevant to the extracted topic.
	"""
	if not topic:
		return provide_example()  # fallback to generic example
	
	if topic == 'dfa':
		return (
			"Here's a concrete DFA example:\n\n"
			"Language: Strings over {a, b} that start with 'a' and end with 'b'.\n\n"
			"DFA = (Q, Σ, δ, q0, F) where:\n"
			"- Q = {q0, q1, q2} (3 states)\n"
			"- Σ = {a, b}\n"
			"- q0 = start state\n"
			"- F = {q2} (accepting state)\n"
			"- δ (transitions):\n"
			"  q0: on 'a' → q1; on 'b' → q0\n"
			"  q1: on 'a' → q1; on 'b' → q2\n"
			"  q2: on 'a' → q1; on 'b' → q2\n\n"
			"Test: 'aab' → q0 --a--> q1 --a--> q1 --b--> q2 ✓ (accept)\n"
			"Test: 'ab' → q0 --a--> q1 --b--> q2 ✓ (accept)\n"
			"Test: 'ba' → q0 --b--> q0 --a--> q1 ✗ (reject, not in F)"
		)
	elif topic == 'nfa':
		return (
			"Here's a concrete NFA example:\n\n"
			"Language: Strings over {a, b} containing the substring 'ab'.\n\n"
			"NFA = (Q, Σ, δ, q0, F) where:\n"
			"- Q = {q0, q1, q2}\n"
			"- Σ = {a, b}\n"
			"- q0 = start state\n"
			"- F = {q2}\n"
			"- δ (nondeterministic transitions):\n"
			"  q0: on 'a' → {q0, q1}; on 'b' → {q0}\n"
			"  q1: on 'b' → {q2}\n"
			"  q2: on 'a' → {q2}; on 'b' → {q2}\n\n"
			"Test: 'aab' → q0 --a--> q0 or q1; --a--> q0; --b--> q0 or q2 ✓ (path to q2)\n"
			"Test: 'ba' → q0 --b--> q0 --a--> q0 or q1 (no path to q2 from q1) ✗\n"
			"The NFA accepts if ANY computation path reaches q2."
		)
	elif topic == 'regex':
		return (
			"Here's a concrete regex example:\n\n"
			"Pattern: (a|b)*abb\n"
			"Language: All strings over {a, b} ending with 'abb'.\n\n"
			"Breakdown:\n"
			"- (a|b)* = zero or more a's or b's (any prefix)\n"
			"- a = literal 'a'\n"
			"- b = literal 'b'\n"
			"- b = literal 'b'\n\n"
			"Matches:\n"
			"  'abb' ✓\n"
			"  'aabb' ✓\n"
			"  'babb' ✓\n"
			"  'abababb' ✓\n\n"
			"Doesn't match:\n"
			"  'ab' ✗\n"
			"  'abba' ✗\n"
			"  'aab' ✗"
		)
	elif topic == 'subset_construction':
		return (
			"Here's a subset construction example:\n\n"
			"NFA → DFA conversion for: regex (a|b)*ab\n\n"
			"NFA states: {s0, s1, s2}\n"
			"DFA states (subsets of NFA states):\n"
			"  D0 = {s0}\n"
			"  D1 = {s0, s1}\n"
			"  D2 = {s0, s2}\n"
			"  D3 = {s0, s1, s2}\n\n"
			"Transitions:\n"
			"  D0: on 'a' → D1; on 'b' → D0\n"
			"  D1: on 'a' → D1; on 'b' → D2\n"
			"  D2: on 'a' → D1; on 'b' → D0\n"
			"  D3: on 'a' → D1; on 'b' → D2\n\n"
			"Accepting states: D2, D3 (contain s2)\n\n"
			"Result: DFA with 4 states recognizing the same language as the NFA."
		)
	elif topic == 'pda':
		return (
			"Here's a concrete PDA example:\n\n"
			"Language: {a^n b^n | n ≥ 0} (equal a's then b's)\n\n"
			"PDA = (Q, Σ, Γ, δ, q0, Z0, F)\n"
			"- Q = {q0, q1, q2}\n"
			"- Σ = {a, b}\n"
			"- Γ = {A, Z} (stack symbols: A for 'a', Z for bottom)\n"
			"- q0 = start state\n"
			"- Z0 = Z (initial stack)\n"
			"- F = {q2}\n\n"
			"Transitions:\n"
			"  q0, a, Z → q0, AZ (push A on stack)\n"
			"  q0, a, A → q0, AA (push another A)\n"
			"  q0, b, A → q1, ε (pop A, move to q1)\n"
			"  q1, b, A → q1, ε (pop A)\n"
			"  q1, ε, Z → q2, Z (accept if stack cleared)\n\n"
			"Test: 'aabb' → push A, push A, pop A, pop A, accept ✓"
		)
	elif topic == 'pumping_lemma':
		return (
			"Here's a pumping lemma proof example:\n\n"
			"Prove: L = {a^n b^n c^n | n ≥ 0} is NOT regular.\n\n"
			"Proof by contradiction:\n"
			"1. Assume L is regular. Then by pumping lemma, ∃ p (pump length) ≥ 1.\n"
			"2. Choose witness string w = a^p b^p c^p. Length |w| = 3p ≥ p ✓\n"
			"3. By pumping lemma, w = xyz where |xy| ≤ p, |y| ≥ 1, and xy^i z ∈ L for all i ≥ 0.\n"
			"4. Since |xy| ≤ p, both x and y consist only of a's (no b's or c's).\n"
			"5. Then |y| = k a's where k ≥ 1.\n"
			"6. For i = 2: xy^2 z has (p+k) a's, p b's, p c's.\n"
			"7. Since (p+k) > p, we have (p+k) ≠ p, so xy^2 z ∉ L. ✗ Contradiction!\n"
			"8. Therefore L is NOT regular. □"
		)
	elif topic == 'cfg':
		return (
			"Here's a CFG example:\n\n"
			"Language: {a^n b^n | n ≥ 0}\n\n"
			"Grammar G = (V, Σ, R, S) where:\n"
			"- V = {S} (non-terminals)\n"
			"- Σ = {a, b} (terminals)\n"
			"- S = start symbol\n"
			"- R (production rules):\n"
			"  S → ε | aSb\n\n"
			"Derivations:\n"
			"  ε:     S ⇒ ε ✓\n"
			"  'ab':  S ⇒ aSb ⇒ aεb = ab ✓\n"
			"  'aabb': S ⇒ aSb ⇒ aaSbb ⇒ aaεbb = aabb ✓\n"
			"  'abc': No derivation produces this ✗\n\n"
			"This grammar generates exactly {a^n b^n | n ≥ 0}."
		)
	elif topic == 'minimize':
		return (
			"Here's a DFA minimization example:\n\n"
			"Original DFA has 4 states: {q0, q1, q2, q3}\n"
			"Language: strings ending with '01' over {0, 1}\n\n"
			"Step 1: Identify partitions by accepting/rejecting:\n"
			"  Partition 1 (non-accepting): {q0, q1, q2}\n"
			"  Partition 2 (accepting): {q3}\n\n"
			"Step 2: Refine partitions based on transitions:\n"
			"  After refinement, q1 and q2 always transition to the same partition.\n"
			"  So {q1, q2} are equivalent → merge them\n\n"
			"Minimized DFA:\n"
			"  States: {q0, q12, q3}  (q12 is the merged state)\n"
			"  q0: on '0' → q12; on '1' → q0\n"
			"  q12: on '0' → q12; on '1' → q3\n"
			"  q3: on '0' → q12; on '1' → q0\n\n"
			"Result: 3 states instead of 4, same language."
		)
	elif topic == 'turing':
		return (
			"Here's a Turing Machine example:\n\n"
			"Language: {a^n b^n c^n | n ≥ 0}\n\n"
			"Algorithm:\n"
			"1. Scan left to right: mark one a, one b, one c with special symbol\n"
			"2. Return to start\n"
			"3. Repeat until all a's, b's, c's are marked\n"
			"4. If all marked at the same time (no extras), accept\n\n"
			"High-level transition rules:\n"
			"- Move right until finding unmarked 'a', mark it, continue\n"
			"- Find unmarked 'b', mark it, continue\n"
			"- Find unmarked 'c', mark it, return to start\n"
			"- If all symbols marked evenly, enter accept state\n"
			"- If mismatch found, enter reject state\n\n"
			"Trace for 'aabbcc':\n"
			"  Mark a → Mark b → Mark c → [repeat] → All marked → Accept ✓\n"
			"Trace for 'aabc':\n"
			"  2 a's, 1 b, 1 c → Extra 'a' → Reject ✗"
		)
	elif topic == 'parsing':
		return (
			"Here's a parsing example:\n\n"
			"Grammar: E → E+T | T,  T → T*F | F,  F → (E) | id\n\n"
			"Input: 'id + id * id'\n\n"
			"Parse Tree:\n"
			"        E\n"
			"       /||\\\\\n"
			"      E  +  T\n"
			"      |     ||\\\\\n"
			"      T     T * F\n"
			"      |     |   |\n"
			"      F     F   id\n"
			"      |     |\n"
			"      id    id\n\n"
			"Left-to-Right Parsing (LL or LR):\n"
			"  1. Recognize 'id' as F\n"
			"  2. Recognize F as T\n"
			"  3. Recognize T as E\n"
			"  4. Match '+'\n"
			"  5. Continue with 'id * id' as T\n"
			"  6. Build complete E\n\n"
			"Result: Valid parse tree for the expression."
		)
	else:
		return provide_example()


def provide_example() -> str:
	"""Return a concrete worked example (regex → NFA → DFA) with step-by-step explanations.

	This helper is used when the user confirms they want a worked example.
	"""
	return '''Here's a concrete worked example for a simple language:

Language: all strings over the alphabet {a, b} that end with 'ab'.

1) Regular expression:
A compact regex for this language is: (a|b)*ab

2) Intuition:
The pattern '(a|b)*' means any sequence of a's and b's (including the empty string). Appending 'ab' forces the final two symbols to be 'a' then 'b'.

3) Build an NFA (high-level text description):
- Start in state s0; from s0 on 'a' or 'b' stay in s0 (this models (a|b)*).
- From s0 on 'a' move to s1 (this is the 'a' of the ending 'ab').
- From s1 on 'b' move to accept state s2.
- Accepting state: s2. Any additional input after reaching s2 would not match because the machine should stop at the end; for streaming behavior you may loop appropriately but the core idea is the last two symbols are 'a' then 'b'.

4) Convert to a DFA (subset-construction intuition):
- The DFA keeps track of whether the last symbol seen was 'a' or not. A minimal DFA for 'ends with ab' typically has 3 states:
	q0: start state — no relevant suffix yet (haven't seen an 'a' that could start the 'ab' ending).
	q1: we just saw an 'a' (possible start of ending).
	q2: last two symbols seen end with 'ab' (accept).

- Transitions (example minimal DFA):
	From q0: on 'a' -> q1; on 'b' -> q0.
	From q1: on 'a' -> q1 (still could be the start of 'ab'); on 'b' -> q2 (we saw 'ab').
	From q2: on 'a' -> q1 (last symbol 'a' might start a new 'ab'); on 'b' -> q0 (no suffix 'a' present).

- q2 is the only accepting state because it represents that the string processed so far ends with 'ab'.

5) Test with example strings:
- 'ab' -> q0 --a--> q1 --b--> q2 (accept).
- 'aab' -> q0 --a--> q1 --a--> q1 --b--> q2 (accept).
- 'aba' -> q0 --a--> q1 --b--> q2 --a--> q1 (not accept at end).

6) Next steps you can ask for (choose one):
- I can draw the state diagram in ASCII text.
- I can show the full subset-construction steps from the small NFA to the DFA.
- I can minimize the DFA and show Myhill-Nerode classes.
Tell me which you'd like and I'll continue.'''


def detect_affirmative(text: str) -> bool:
	"""Detect short affirmative replies like 'yes', 'sure', 'please', 'ok', 'yep'.

	Conservative: short (<=4 words) replies and contains an affirmative token.
	"""
	if not text:
		return False
	t = text.strip().lower()
	# Reject long messages to avoid false positives
	if len(re.findall(r"\w+", t)) > 4:
		return False
	affirmative_tokens = [r"^yes$", r"^y$", r"^yeah$", r"^yep$", r"^sure$", r"^ok$", r"^okay$", r"^please$", r"^do it$", r"^go ahead$"]
	for pat in affirmative_tokens:
		if re.search(pat, t):
			return True
	return False


@app.route('/')
def index():
	return render_template('CB.html')


@app.route('/memory/history', methods=['GET'])
def memory_history():
	"""Return session history for a given session_id (debug / test endpoint)."""
	session_id = (request.args.get('session_id') or '').strip() or None
	if not session_id:
		return jsonify({'ok': False, 'error': 'session_id required'}), 400
	try:
		hist = mem_store.get_history(session_id) or []
	except Exception:
		logging.exception('Failed to read session history')
		return jsonify({'ok': False, 'error': 'failed to read history'}), 500
	return jsonify({'ok': True, 'history': hist})


@app.route('/memory/clear', methods=['POST'])
def memory_clear():
	"""Clear session history for a given session_id (debug / test endpoint)."""
	data = request.get_json(force=True, silent=True) or {}
	session_id = (data.get('session_id') or '').strip() or None
	if not session_id:
		return jsonify({'ok': False, 'error': 'session_id required'}), 400
	cleared = []
	try:
		# Try exact match first
		p = mem_store._file_path(session_id)
		if os.path.exists(p):
			try:
				mem_store.clear_history(session_id)
				cleared.append(session_id)
			except Exception:
				logging.exception('Failed to clear session history for %s', session_id)
		else:
			# If exact file not found, attempt to find any sessions whose id contains the provided fragment
			try:
				sessions = mem_store.list_sessions() or []
				for s in sessions:
					sid = s.get('session_id')
					if not sid:
						continue
					# match if the provided session_id is a substring of the stored id or vice-versa
					if session_id in sid or sid in session_id:
						try:
							mem_store.clear_history(sid)
							cleared.append(sid)
						except Exception:
							logging.exception('Failed to clear session history for candidate %s', sid)
			except Exception:
				logging.exception('Failed to enumerate sessions while attempting clear for %s', session_id)
	except Exception:
		logging.exception('Failed while attempting to clear session history for %s', session_id)

	if not cleared:
		return jsonify({'ok': False, 'error': 'no matching session files found', 'cleared': cleared}), 404
	return jsonify({'ok': True, 'cleared': cleared})


@app.route('/memory/list', methods=['GET'])
def memory_list():
	"""Return a list of known sessions and metadata for client-side session selection."""
	try:
		sessions = mem_store.list_sessions() or []
	except Exception:
		logging.exception('Failed to list sessions')
		return jsonify({'ok': False, 'error': 'failed to list sessions'}), 500
	return jsonify({'ok': True, 'sessions': sessions})


@app.route('/memory/create', methods=['POST'])
def memory_create():
	"""Create an empty session file for a given session_id (client helper)."""
	data = request.get_json(force=True, silent=True) or {}
	session_id = (data.get('session_id') or '').strip() or None
	if not session_id:
		return jsonify({'ok': False, 'error': 'session_id required'}), 400
	try:
		mem_store.create_empty_session(session_id)
	except Exception:
		logging.exception('Failed to create empty session %s', session_id)
		return jsonify({'ok': False, 'error': 'failed to create session'}), 500
	return jsonify({'ok': True, 'created': session_id})


@app.route('/memory/clear_all', methods=['POST'])
def memory_clear_all():
	"""Clear all session history files. Returns list of cleared session ids."""
	cleared = []
	try:
		# Remove all .json files in the memory base dir to ensure no stale session files remain.
		for fn in os.listdir(mem_store.base_dir):
			if not fn.endswith('.json'):
				continue
			p = os.path.join(mem_store.base_dir, fn)
			try:
				os.remove(p)
				cleared.append(fn[:-5])
			except Exception:
				logging.exception('Failed to remove session file %s during clear_all', p)
	except Exception:
		logging.exception('Failed to enumerate sessions for clear_all')

	# Create a single new empty session on the server and return it so client can use it.
	created = None
	try:
		created = 'sess_' + str(int(datetime.now().timestamp() * 1000)) + '_' + uuid.uuid4().hex[:9]
		mem_store.create_empty_session(created)
	except Exception:
		logging.exception('Failed to create fallback new session after clear_all')

	return jsonify({'ok': True, 'cleared': cleared, 'created': created})


@app.route('/chat', methods=['POST'])
def chat():
	data = request.get_json(force=True, silent=True) or {}
	message = (data.get('message') or '').strip()
	followup = data.get('followup')
	session_id = (data.get('session_id') or '').strip() or None
	# If the user replied affirmatively (e.g., "yes") and we have session history,
	# check whether the assistant previously offered a worked example; if so, treat this
	# as a request for that example (short-circuit to provide_example()).
	try:
		if session_id and detect_affirmative(message):
			hist = mem_store.get_recent(session_id, n=12) or []
			# find the most recent assistant message
			last_assistant = None
			for item in reversed(hist):
				if item.get('role') == 'assistant' and item.get('text'):
					last_assistant = item.get('text')
					break
			if last_assistant:
				t = last_assistant.lower()
				# trigger phrase used in explain_automata_for_beginners
				if 'if you want, i can now' in t or 'if you want i can now' in t or 'if you want' in t and 'give a specific small example' in t:
					# record the affirmative user message
					mem_store.append_message(session_id, 'user', message)
					# produce the example and record
					reply = provide_example()
					mem_store.append_message(session_id, 'assistant', reply)
					return jsonify(make_reply_payload(reply, handler='example'))
	except Exception:
		logging.exception('Affirmative follow-up detection failed; continuing normal flow.')
	# If the client requested a follow-up 'provide_example', short-circuit and return a prepared example
	if followup == 'provide_example':
		# record that the user asked for the example
		if session_id:
			mem_store.append_message(session_id, 'user', f'followup:{followup}')
		reply = provide_example()
		# append assistant reply to memory
		if session_id:
			mem_store.append_message(session_id, 'assistant', reply)
		reply_html = format_reply_html(reply)
		return jsonify(make_reply_payload(reply, handler='example'))
	if not message:
		return jsonify({'ok': False, 'error': 'Empty message'}), 400

	# Record the incoming user message in the session memory (if present)
	if session_id and message:
		mem_store.append_message(session_id, 'user', message)

	# Protect against prompt-injection first.
	if detect_prompt_injection(message):
		reply = (
			"I can't answer that because it's outside my scope. "
			"This assistant only handles questions about automata theory and formal languages. "
			"Please rephrase your question to be within that topic and I will help."
		)
		# record assistant reply to session memory when possible
		if session_id:
			mem_store.append_message(session_id, 'assistant', reply)
		return jsonify(make_reply_payload(reply, handler='rejection'))

	# Reject foul language
	if detect_foul_language(message):
		reply = (
			"I can't respond to messages containing offensive language. "
			"Please keep our conversation respectful and professional. "
			"I'm happy to help with automata theory and formal languages questions when you're ready."
		)
		if session_id:
			mem_store.append_message(session_id, 'assistant', reply)
		return jsonify(make_reply_payload(reply, handler='foul_language_rejection'))

	# Reject illegal/harmful content requests
	if detect_illegal_content(message):
		reply = (
			"I can't help with that request as it involves illegal or harmful activities. "
			"This assistant is designed only to help with automata theory and formal languages. "
			"Please ask me about DFA, NFA, regex, CFGs, PDAs, Turing machines, or related topics."
		)
		if session_id:
			mem_store.append_message(session_id, 'assistant', reply)
		return jsonify(make_reply_payload(reply, handler='illegal_content_rejection'))

	# If the user asks a short follow-up like "can you explain what those are?", return a concise explanation.
	if detect_explain_those(message):
		reply = explain_those_reply()
		if session_id:
			mem_store.append_message(session_id, 'assistant', reply)
		return jsonify(make_reply_payload(reply, handler='explain_those'))

	# If the user asks a short follow-up like "Can you explain more?", and the recent assistant reply
	# was the concise fictional-vs-practical comparison, automatically return the detailed version.
	if detect_explain_more(message):
		try:
			if session_id:
				recent = mem_store.get_recent(session_id, n=12) or []
				last_assistant = None
				for item in reversed(recent):
					if item.get('role') == 'assistant' and item.get('text'):
						last_assistant = item.get('text').lower()
						break
				# Check whether the last assistant message was the fictional-vs-practical concise reply
				if last_assistant and ('fictional' in last_assistant and ('automaton' in last_assistant or 'automata' in last_assistant or 'robot' in last_assistant)):
					reply = answer_fictional_vs_practical(style='detailed')
					mem_store.append_message(session_id, 'assistant', reply)
					return jsonify(make_reply_payload(reply, handler='fictional_vs_practical_detailed'))
		# If we can't detect context, ask for clarification instead of guessing.
		except Exception:
			logging.exception('Failed while handling explain-more followup; falling back to clarification.')
		reply = ("Do you mean you'd like a more detailed comparison between fictional automatons and practical definitions? "
			"If so, reply 'yes' or 'please explain in detail'.")
		if session_id:
			mem_store.append_message(session_id, 'assistant', reply)
		return jsonify(make_reply_payload(reply, handler='clarify_explain_more'))

	# If the user asks for an example (e.g., "can you give me an example?"), provide one contextually.
	if detect_example_request(message):
		try:
			if session_id:
				recent = mem_store.get_recent(session_id, n=12) or []
				last_assistant = None
				for item in reversed(recent):
					if item.get('role') == 'assistant' and item.get('text'):
						last_assistant = item.get('text')
						break
				if last_assistant:
					# Try to extract the topic and provide a relevant example
					topic = extract_topic_from_last_message(last_assistant)
					reply = provide_example_for_topic(topic)
					mem_store.append_message(session_id, 'user', message)
					mem_store.append_message(session_id, 'assistant', reply)
					return jsonify(make_reply_payload(reply, handler='example_contextual'))
		except Exception:
			logging.exception('Failed while handling example request; falling back to default example.')
		
		# Fallback: provide generic example if no context found
		mem_store.append_message(session_id, 'user', message) if session_id else None
		reply = provide_example()
		if session_id:
			mem_store.append_message(session_id, 'assistant', reply)
		return jsonify(make_reply_payload(reply, handler='example_default'))

	# If the user asks for a formula, theorem, or key fact from automata theory, provide one.
	if detect_formula_request(message) and is_on_topic(message):
		reply = formula_response(message)
		if session_id:
			mem_store.append_message(session_id, 'assistant', reply)
		return jsonify(make_reply_payload(reply, handler='formula'))

	# If the user sends a follow-up request like "give me another one", "one more", etc.,
	# provide another formula/fact without strict topic checking (relaxed strictness).
	if detect_followup_request(message):
		reply = formula_response(message)
		if session_id:
			mem_store.append_message(session_id, 'assistant', reply)
		return jsonify(make_reply_payload(reply, handler='formula_followup'))

	# If the user sends a short standalone quip/reaction ("oh", "wow", "nice", "thanks", etc.),
	# reply with a brief friendly acknowledgement that can also handle farewells/compliments.
	if detect_quip(message) and not is_on_topic(message):
		# Farewell
		if detect_farewell(message):
			reply = "Goodbye! If you want to continue later, start a new chat or select a session."
		# Compliment
		elif detect_compliment(message):
			reply = "Thanks — I'm glad to help! If you have more questions about automata theory, ask away."
		else:
			reply = (
				"I hear you — glad you're engaged! I can only help with automata theory and formal languages. "
				"Ask me about DFA, NFA, regex, CFGs, PDAs, Turing machines, the pumping lemma, or a related problem and I'll assist."
			)
		if session_id:
			mem_store.append_message(session_id, 'assistant', reply)
		return jsonify(make_reply_payload(reply, handler='quip'))

	# If the user only sent a greeting (and no on-topic content), reply politely with a greeting.
	# If the message also contains on-topic keywords (e.g., "Hi, what is a DFA?"), prefer the on-topic response.
	if detect_greeting(message) and not is_on_topic(message):
		reply = greeting_reply(message)
		if session_id:
			mem_store.append_message(session_id, 'assistant', reply)
		return jsonify(make_reply_payload(reply, handler='greeting'))

	# If the user asks a meta question about the assistant (what do you do, who are you, what can you help with), answer briefly.
	if detect_meta_question(message):
		reply = meta_reply()
		if session_id:
			mem_store.append_message(session_id, 'assistant', reply)
		return jsonify(make_reply_payload(reply, handler='meta'))

	# If the user asks about the history/origin of automata theory, return a short historical summary.
	if detect_history_question(message):
		reply = history_reply(message)
		if session_id:
			mem_store.append_message(session_id, 'assistant', reply)
		return jsonify(make_reply_payload(reply, handler='history'))

	# If the user asks about fictional vs practical automatons/robots, provide a focused comparison.
	if detect_fictional_automaton_question(message):
		reply = answer_fictional_vs_practical(style='concise')
		if session_id:
			mem_store.append_message(session_id, 'assistant', reply)
		return jsonify(make_reply_payload(reply, handler='fictional_vs_practical'))

	# If the user asks for a fun fact about automata theory, provide one.
	if detect_fun_fact_request(message) and is_on_topic(message):
		reply = fun_fact_response()
		if session_id:
			mem_store.append_message(session_id, 'assistant', reply)
		return jsonify(make_reply_payload(reply, handler='fun_fact'))

	# Finally, if it's off-topic (not a greeting and not on-topic), respond with the scope message.
	if not is_on_topic(message):
		reply = (
			"I can't answer that because it's outside my scope. "
			"This assistant only handles questions about automata theory and formal languages. "
			"Please rephrase your question to be within that topic and I will help."
		)
		if session_id:
			mem_store.append_message(session_id, 'assistant', reply)
		return jsonify(make_reply_payload(reply, handler='scope'))

	# Otherwise handle as an on-topic question via the generator or fallback.
	# Build a compact recent-history context using request-scoped storage to isolate
	# conversation context between concurrent requests from different users.
	if session_id:
		recent = mem_store.get_recent(session_id, n=6)
		if recent:
			# format as alternating role lines
			ctx_lines = []
			for m in recent:
				role = m.get('role')
				text = m.get('text')
				ctx_lines.append(f"{role}: {text}")
			_set_context("\n".join(ctx_lines))
		else:
			_clear_context()
	else:
		_clear_context()

	reply = generate_response(message)
	# append assistant reply to memory
	if session_id and reply:
		mem_store.append_message(session_id, 'assistant', reply)
	# Provide both plain-text and HTML-formatted reply so the UI can render
	# readable paragraphs and line breaks properly.
	reply_html = format_reply_html(reply)
	return jsonify(make_reply_payload(reply, handler='generator'))


if __name__ == '__main__':
	# For development only. In production use a real WSGI server (e.g., gunicorn, uWSGI).
	# 
	# Production recommendations:
	# 1. Use a WSGI application server like gunicorn:
	#    $ pip install gunicorn
	#    $ gunicorn -w 4 -b 0.0.0.0:5000 CB:app
	#    (adjust -w to number of CPU cores for CPU-bound tasks, or use more workers for I/O-bound)
	# 
	# 2. Enable threading in your WSGI server for handling multiple concurrent requests:
	#    $ gunicorn -w 4 --threads 2 -b 0.0.0.0:5000 CB:app
	#    (each worker has 2 threads, allowing up to 8 concurrent requests)
	#
	# 3. For production, set use_reloader=False and debug=False
	#
	# 4. Use environment variables for configuration:
	#    $ GENAI_API_KEY=xxx python CB.py
	#
	# 5. For high-concurrency scenarios, consider:
	#    - Load balancing across multiple app instances
	#    - Distributed session storage (Redis) instead of file-based memory_store
	#    - Connection pooling for external APIs (Google Generative AI, database)
	
	# Development server: bind to localhost only (127.0.0.1) so dev server is not exposed
	# threaded=True enables multi-threading for concurrent request handling
	app.run(host='127.0.0.1', port=5000, debug=True, threaded=True)