"""Moderation queue routing, severity scoring, Max-Heap priority queue, and 5-10% audit sampling."""

from __future__ import annotations

import heapq
import secrets
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple


@dataclass
class RoutingDecision:
    effective_category: str
    routed_queue: str  # "URGENT" | "SPOTCHECK" | "ARCHIVE" | "UNFLAGGED"
    severity_score: int
    audit_sampled: bool
    override_applied: bool


def compute_severity_score(
    *,
    effective_category: str,
    ai_confidence: float,
    matched_keywords: List[str],
    override_signals: List[str],
    sender_hit_count: int = 0,
) -> int:
    """Compute a deterministic 0-100 severity score for Max-Heap priority ordering."""
    if effective_category == "UNFLAGGED":
        return 0

    base_map = {
        "SUPPORT_OR_RECRUITMENT": 75,
        "AMBIGUOUS_CONTEXT": 45,
        "EDGY_JOKE_OR_MEME": 25,
        "GAMING_OR_EDU": 10,
    }
    score = base_map.get(effective_category, 40)
    score += min(len(matched_keywords) * 3, 12)

    if "EXTERNAL_INVITE_LINK" in override_signals:
        score += 12
    elif "EXTERNAL_URL_PRESENT" in override_signals:
        score += 5
    if "CODED_EXTREMIST_TAG" in override_signals:
        score += 10
    if "REPEAT_SENDER_PATTERN" in override_signals or sender_hit_count >= 3:
        score += 8

    if effective_category == "SUPPORT_OR_RECRUITMENT":
        score += int(round(max(0.0, min(1.0, ai_confidence)) * 10))

    return max(1, min(100, score))


def route_case(
    *,
    ai_flag: str,
    ai_confidence: float,
    matched_keywords: List[str],
    override_signals: List[str],
    audit_sample_rate: float = 0.075,
    confidence_threshold: float = 0.70,
    sender_hit_count: int = 0,
    rng_roll: Optional[float] = None,
) -> RoutingDecision:
    """Apply Proposal BAB 3.1 Step 4 (override) & Step 5 (tiered routing + audit sampling)."""
    if not (0.05 <= audit_sample_rate <= 0.10):
        raise ValueError("audit_sample_rate must be between 0.05 (5%) and 0.10 (10%)")

    if ai_flag == "UNFLAGGED" and not matched_keywords and not override_signals:
        return RoutingDecision(
            effective_category="UNFLAGGED",
            routed_queue="UNFLAGGED",
            severity_score=0,
            audit_sampled=False,
            override_applied=False,
        )

    effective_cat = ai_flag
    override_applied = False

    # Step 4: Deterministic disguised-recruitment override
    if override_signals and effective_cat in ("GAMING_OR_EDU", "EDGY_JOKE_OR_MEME"):
        effective_cat = "AMBIGUOUS_CONTEXT"
        override_applied = True

    # Low confidence must never silently enter ARCHIVE
    if effective_cat == "GAMING_OR_EDU" and ai_confidence < confidence_threshold:
        effective_cat = "AMBIGUOUS_CONTEXT"
        override_applied = True

    audit_sampled = False
    if effective_cat == "SUPPORT_OR_RECRUITMENT":
        routed_queue = "URGENT"
    elif effective_cat == "GAMING_OR_EDU" and not override_signals:
        roll = rng_roll if rng_roll is not None else (secrets.randbelow(10_000) / 10_000.0)
        if roll < audit_sample_rate:
            routed_queue = "SPOTCHECK"
            audit_sampled = True
        else:
            routed_queue = "ARCHIVE"
    else:
        routed_queue = "SPOTCHECK"

    severity = compute_severity_score(
        effective_category=effective_cat,
        ai_confidence=ai_confidence,
        matched_keywords=matched_keywords,
        override_signals=override_signals,
        sender_hit_count=sender_hit_count,
    )
    return RoutingDecision(
        effective_category=effective_cat,
        routed_queue=routed_queue,
        severity_score=severity,
        audit_sampled=audit_sampled,
        override_applied=override_applied,
    )


class UrgentPriorityQueue:
    """Max-Heap priority queue ordered by (-severity_score, created_at, item_id)."""

    def __init__(self) -> None:
        self._heap: List[Tuple[int, str, str]] = []
        self._entries: Dict[str, Dict[str, Any]] = {}

    def push(self, case: Dict[str, Any]) -> None:
        item_id = case["item_id"]
        severity = int(case.get("severity_score", 0))
        created_at = str(case.get("created_at", ""))
        self._entries[item_id] = case
        heapq.heappush(self._heap, (-severity, created_at, item_id))

    def pop_next(self) -> Optional[Dict[str, Any]]:
        while self._heap:
            _, _, item_id = heapq.heappop(self._heap)
            case = self._entries.pop(item_id, None)
            if case is not None:
                return case
        return None

    def ordered_items(self) -> List[Dict[str, Any]]:
        """Return all active items in strict priority order without mutating the heap."""
        snapshot = sorted(self._heap)
        seen = set()
        result: List[Dict[str, Any]] = []
        for _, _, item_id in snapshot:
            if item_id in seen or item_id not in self._entries:
                continue
            seen.add(item_id)
            result.append(self._entries[item_id])
        return result

    def __len__(self) -> int:
        return len(self._entries)
