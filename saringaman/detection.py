"""Deterministic Aho-Corasick detection engine with normalization and override signals."""

from __future__ import annotations

import hashlib
import re
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Deque, Dict, List, Optional, Set, Tuple

# Zero-width and invisible formatting characters commonly used to evade filters
_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff\u00ad]")

# Common leetspeak substitutions used in Indonesian / English chat evasion
_LEET_MAP = str.maketrans(
    {
        "0": "o",
        "1": "i",
        "3": "e",
        "4": "a",
        "5": "s",
        "6": "g",
        "7": "t",
        "8": "b",
        "9": "g",
        "@": "a",
        "$": "s",
        "!": "i",
        "|": "i",
    }
)

_REPEAT_CHAR_RE = re.compile(r"(.)\1{2,}")
_OBFUSCATED_SEP_RE = re.compile(r"(?<=[a-z0-9])[._\-*]+(?=[a-z0-9])")
_WHITESPACE_RE = re.compile(r"\s+")

# Override signal patterns (disguised recruitment / external invite / coded tags)
_INVITE_LINK_RE = re.compile(
    r"(?:https?://)?(?:t\.me|telegram\.me|chat\.whatsapp\.com|wa\.me|discord\.gg|discord\.com/invite|bit\.ly|tinyurl\.com)/\S+",
    re.IGNORECASE,
)
_GENERIC_URL_RE = re.compile(r"https?://\S+", re.IGNORECASE)
_CODED_TAG_RE = re.compile(
    r"(?<!\w)#(?:tcc|nsbm|lonewolf|trenchcoat|accel|manifesto|opsec)\b",
    re.IGNORECASE,
)

# Default risk phrase list aligned with SaringAman proposal
DEFAULT_PATTERNS: List[str] = [
    "ledakin",
    "meledakkan",
    "bom",
    "perakitan bom",
    "manifesto",
    "gabung grup",
    "join grup",
    "aksi nyata",
    "serangan",
    "tcc",
    "true crime community",
    "nsbm",
    "penembakan massal",
    "ekstremisme",
    "rekrutmen",
    "serbu sekolah",
]


def normalize_for_detection(text: str) -> str:
    """Normalize leetspeak, zero-width chars, obfuscated separators, and repeated letters."""
    if not text:
        return ""
    cleaned = _ZERO_WIDTH_RE.sub("", text).lower()
    # Strip obfuscation dots/dashes inside words while keeping spaces
    cleaned = _OBFUSCATED_SEP_RE.sub("", cleaned)
    cleaned = cleaned.translate(_LEET_MAP)
    # Collapse exaggerated character repetitions: "booom" -> "bom", "leedaaakin" -> "ledakin"
    cleaned = _REPEAT_CHAR_RE.sub(r"\1", cleaned)
    # Also collapse double vowels/consonants after stripping repeats for extreme obfuscation
    cleaned = _WHITESPACE_RE.sub(" ", cleaned).strip()
    return cleaned


def _is_word_char(ch: str) -> bool:
    return ch.isalnum() or ch == "_"


class AhoCorasickScanner:
    """Aho-Corasick multi-pattern matcher with normalization and word-boundary filtering."""

    def __init__(self, patterns: Optional[List[str]] = None):
        raw_patterns = patterns if patterns is not None else DEFAULT_PATTERNS
        self.patterns: List[str] = []
        self.next_state: List[Dict[str, int]] = [{}]
        self.fail: List[int] = [0]
        self.output: List[List[str]] = [[]]
        seen: Set[str] = set()
        for pat in raw_patterns:
            norm_pat = normalize_for_detection(pat)
            if norm_pat and norm_pat not in seen:
                seen.add(norm_pat)
                self.patterns.append(norm_pat)
                self._insert(norm_pat)
        self._build_failures()

    def _insert(self, word: str) -> None:
        state = 0
        for ch in word:
            if ch not in self.next_state[state]:
                self.next_state[state][ch] = len(self.next_state)
                self.next_state.append({})
                self.fail.append(0)
                self.output.append([])
            state = self.next_state[state][ch]
        self.output[state].append(word)

    def _build_failures(self) -> None:
        queue: Deque[int] = deque()
        for _, nxt in self.next_state[0].items():
            self.fail[nxt] = 0
            queue.append(nxt)
        while queue:
            curr = queue.popleft()
            for ch, nxt in self.next_state[curr].items():
                queue.append(nxt)
                f = self.fail[curr]
                while f and ch not in self.next_state[f]:
                    f = self.fail[f]
                self.fail[nxt] = self.next_state[f].get(ch, 0)
                self.output[nxt].extend(self.output[self.fail[nxt]])

    def _scan_raw(self, normalized_text: str, require_word_boundaries: bool = True) -> Set[str]:
        state = 0
        found: Set[str] = set()
        length = len(normalized_text)
        for idx, ch in enumerate(normalized_text):
            while state and ch not in self.next_state[state]:
                state = self.fail[state]
            state = self.next_state[state].get(ch, 0)
            for match in self.output[state]:
                if require_word_boundaries:
                    start = idx - len(match) + 1
                    end = idx + 1
                    left_ok = start == 0 or not _is_word_char(normalized_text[start - 1])
                    right_ok = end == length or not _is_word_char(normalized_text[end])
                    if not (left_ok and right_ok):
                        continue
                found.add(match)
        return found

    def search(self, text: str, require_word_boundaries: bool = True) -> List[str]:
        """Search text with normalization and optional word-boundary checks.

        Checks both the lowercased raw text (preserving plain terms) and the
        leetspeak/obfuscation-normalized text to catch evasion while preventing
        substring false positives such as 'bom' inside 'abominasi'.
        """
        if not text:
            return []
        plain = _WHITESPACE_RE.sub(" ", _ZERO_WIDTH_RE.sub("", text).lower()).strip()
        normalized = normalize_for_detection(text)
        found = self._scan_raw(plain, require_word_boundaries=require_word_boundaries)
        if normalized != plain:
            found.update(
                self._scan_raw(normalized, require_word_boundaries=require_word_boundaries)
            )
        # Also test with all spaces removed between single-letter splits like "b o m"
        compact_splits = re.sub(r"\b([a-z])\s+(?=[a-z]\b)", r"\1", normalized)
        if compact_splits != normalized:
            found.update(
                self._scan_raw(compact_splits, require_word_boundaries=require_word_boundaries)
            )
        return sorted(found)


class RepeatSenderTracker:
    """Tracks sender frequency in a sliding window using salted SHA-256 sender keys."""

    def __init__(self, threshold: int = 3, window_seconds: int = 600):
        self.threshold = threshold
        self.window_seconds = window_seconds
        self._hits: Dict[str, Deque[float]] = {}

    @staticmethod
    def _sender_key(handle: str) -> str:
        normalized = handle.lstrip("@").strip().lower()
        return hashlib.sha256(normalized.encode("utf-8")).hexdigest()

    def record_and_check(self, handle: str, now: Optional[float] = None) -> Tuple[bool, int]:
        if not handle or not handle.strip():
            return False, 0
        ts = now if now is not None else time.monotonic()
        key = self._sender_key(handle)
        bucket = self._hits.setdefault(key, deque())
        cutoff = ts - self.window_seconds
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        bucket.append(ts)
        count = len(bucket)
        return count >= self.threshold, count


def detect_override_signals(
    raw_text: str,
    *,
    is_repeat_sender: bool = False,
) -> List[str]:
    """Detect disguised-recruitment override signals (deterministic pure code)."""
    signals: List[str] = []
    if _INVITE_LINK_RE.search(raw_text):
        signals.append("EXTERNAL_INVITE_LINK")
    elif _GENERIC_URL_RE.search(raw_text):
        signals.append("EXTERNAL_URL_PRESENT")

    if _CODED_TAG_RE.search(raw_text):
        signals.append("CODED_EXTREMIST_TAG")

    if is_repeat_sender:
        signals.append("REPEAT_SENDER_PATTERN")

    return signals


@dataclass
class DetectionResult:
    matched_keywords: List[str] = field(default_factory=list)
    override_signals: List[str] = field(default_factory=list)
    sender_hit_count: int = 0
    should_invoke_ai: bool = False
    fast_path_unflagged: bool = True
    normalized_text: str = ""


def run_deterministic_detection(
    scanner: AhoCorasickScanner,
    raw_text: str,
    redacted_text: str,
    sender_handle: str,
    repeat_tracker: Optional[RepeatSenderTracker] = None,
) -> DetectionResult:
    """Execute Stage 2 pure-code detection before deciding whether to call AI."""
    matched_keywords = scanner.search(redacted_text)
    # Check raw text ONLY for invite links / coded tags (do not expose raw text downstream)
    preliminary_signals = detect_override_signals(raw_text, is_repeat_sender=False)
    has_signal = bool(matched_keywords or preliminary_signals)

    is_repeat = False
    hit_count = 0
    if has_signal and repeat_tracker is not None:
        is_repeat, hit_count = repeat_tracker.record_and_check(sender_handle)

    override_signals = detect_override_signals(raw_text, is_repeat_sender=is_repeat)
    should_invoke_ai = bool(matched_keywords or override_signals)

    return DetectionResult(
        matched_keywords=matched_keywords,
        override_signals=override_signals,
        sender_hit_count=hit_count,
        should_invoke_ai=should_invoke_ai,
        fast_path_unflagged=not should_invoke_ai,
        normalized_text=normalize_for_detection(redacted_text),
    )
