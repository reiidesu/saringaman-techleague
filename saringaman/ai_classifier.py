"""Real HTTP-based AI context classifier (OpenAI-compatible & Gemini REST API).

Never fabricates confidence scores: when unconfigured or on API failure, fails safe
to AMBIGUOUS_CONTEXT with confidence 0.0 so a human moderator reviews the item.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

import httpx

from .config import Settings

logger = logging.getLogger("saringaman.ai")

VALID_CATEGORIES = frozenset(
    {
        "GAMING_OR_EDU",
        "EDGY_JOKE_OR_MEME",
        "AMBIGUOUS_CONTEXT",
        "SUPPORT_OR_RECRUITMENT",
    }
)

_SYSTEM_PROMPT = """You are a content safety triage assistant for SaringAman (Indonesian & English online communities and schools).
Classify the REDACTED message plus its 2-3 surrounding context lines into EXACTLY one category:
- GAMING_OR_EDU: tactical gaming terms (e.g. Valorant, CS2), historical quotes, news, or academic discussion.
- EDGY_JOKE_OR_MEME: dark humor, exam hyperbole, or sarcasm with no real violent intent.
- AMBIGUOUS_CONTEXT: coded language, incomplete screenshot/context, or uncertain meaning.
- SUPPORT_OR_RECRUITMENT: explicit praise of violent perpetrators, extremist propaganda, or invitation to extremist/TCC channels.

Never perform enforcement or legal judgment; a human moderator makes the final verdict.
Respond ONLY with a valid JSON object matching this schema:
{
  "category": "GAMING_OR_EDU | EDGY_JOKE_OR_MEME | AMBIGUOUS_CONTEXT | SUPPORT_OR_RECRUITMENT",
  "confidence": 0.0,
  "reason": "Short explanation in Indonesian (max 200 chars)",
  "trigger_phrases": ["phrase1", "phrase2"]
}"""


@dataclass
class ClassificationResult:
    ai_flag: str
    confidence: float
    reason: str
    trigger_phrases: List[str] = field(default_factory=list)
    provider: str = "unconfigured"
    model: str = ""
    raw_category: Optional[str] = None
    low_confidence_downgraded: bool = False
    error: Optional[str] = None


def _extract_json_object(text: str) -> Dict:
    """Extract and parse a JSON object from raw model output (strips markdown fences)."""
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass
    match = re.search(r"\{.*\}", cleaned, re.DOTALL)
    if not match:
        raise ValueError("No JSON object found in AI response")
    parsed = json.loads(match.group(0))
    if not isinstance(parsed, dict):
        raise ValueError("AI JSON response must be an object")
    return parsed


def _validate_and_build_result(
    payload: Dict,
    *,
    confidence_threshold: float,
    provider: str,
    model: str,
) -> ClassificationResult:
    raw_cat = str(payload.get("category", "")).strip().upper()
    if raw_cat not in VALID_CATEGORIES:
        raise ValueError(f"Invalid AI category returned: {raw_cat!r}")

    raw_conf = payload.get("confidence")
    if isinstance(raw_conf, bool) or not isinstance(raw_conf, (int, float)):
        raise ValueError(f"Invalid AI confidence returned: {raw_conf!r}")
    conf = float(raw_conf)
    if not (0.0 <= conf <= 1.0):
        raise ValueError(f"AI confidence out of [0.0, 1.0] bounds: {conf}")

    reason = str(payload.get("reason", "")).strip()[:300]
    if not reason:
        reason = "Klasifikasi otomatis selesai; tetap memerlukan tinjauan manusia."

    triggers_raw = payload.get("trigger_phrases", [])
    if isinstance(triggers_raw, list):
        triggers = [str(t).strip()[:60] for t in triggers_raw[:8] if str(t).strip()]
    else:
        triggers = []

    effective_flag = raw_cat
    downgraded = False
    if conf < confidence_threshold and raw_cat != "AMBIGUOUS_CONTEXT":
        effective_flag = "AMBIGUOUS_CONTEXT"
        downgraded = True
        reason = f"[Conf < {confidence_threshold:.2f}] {reason}"[:300]

    return ClassificationResult(
        ai_flag=effective_flag,
        confidence=round(conf, 4),
        reason=reason,
        trigger_phrases=triggers,
        provider=provider,
        model=model,
        raw_category=raw_cat,
        low_confidence_downgraded=downgraded,
    )


def _build_user_prompt(
    redacted_text: str,
    redacted_context: List[str],
    matched_keywords: List[str],
    feedback_examples: Optional[List[Dict[str, str]]] = None,
) -> str:
    parts = []
    if feedback_examples:
        parts.append("Recent verified human corrections (avoid repeating these mistakes):")
        for ex in feedback_examples[:5]:
            parts.append(
                f'- Context: "{ex.get("context", "")}" | Msg: "{ex.get("text", "")}" '
                f'| AI guessed: {ex.get("ai_flag", "")} | Human corrected: {ex.get("human_bucket", "")}'
            )
        parts.append("")
    parts.append("Surrounding context lines (PII redacted):")
    if redacted_context:
        for line in redacted_context[:6]:
            parts.append(f"- {line}")
    else:
        parts.append("- (no surrounding context)")
    parts.append(f"\nMatched deterministic keywords: {matched_keywords}")
    parts.append(f"Message to classify (PII redacted): {redacted_text}")
    return "\n".join(parts)


class ContextClassifier:
    """Calls a real LLM REST API to classify flagged redacted messages."""

    def __init__(self, settings: Settings, http_client: Optional[httpx.Client] = None):
        self.settings = settings
        self._injected_client = http_client

    def is_configured(self) -> bool:
        return bool(self.settings.ai_api_key.strip())

    def _call_openai_compatible(self, user_prompt: str) -> Tuple[str, str]:
        url = (
            self.settings.ai_api_url.strip()
            or "https://api.openai.com/v1/chat/completions"
        )
        model = self.settings.ai_model.strip() or "gpt-4o-mini"
        headers = {
            "Authorization": f"Bearer {self.settings.ai_api_key.strip()}",
            "Content-Type": "application/json",
        }
        body = {
            "model": model,
            "temperature": 0.0,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": _SYSTEM_PROMPT},
                {"role": "user", "content": user_prompt},
            ],
        }
        client = self._injected_client or httpx.Client(
            timeout=self.settings.ai_timeout_seconds, follow_redirects=False
        )
        try:
            resp = client.post(url, headers=headers, json=body)
            resp.raise_for_status()
            data = resp.json()
            content = data["choices"][0]["message"]["content"]
            return content, model
        finally:
            if self._injected_client is None:
                client.close()

    def _call_gemini(self, user_prompt: str) -> Tuple[str, str]:
        model = self.settings.ai_model.strip() or "gemini-2.0-flash"
        url = self.settings.ai_api_url.strip() or (
            f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
        )
        headers = {
            "Content-Type": "application/json",
            "x-goog-api-key": self.settings.ai_api_key.strip(),
        }
        body = {
            "system_instruction": {"parts": [{"text": _SYSTEM_PROMPT}]},
            "contents": [{"parts": [{"text": user_prompt}]}],
            "generationConfig": {
                "temperature": 0.0,
                "responseMimeType": "application/json",
            },
        }
        client = self._injected_client or httpx.Client(
            timeout=self.settings.ai_timeout_seconds, follow_redirects=False
        )
        try:
            resp = client.post(url, headers=headers, json=body)
            resp.raise_for_status()
            data = resp.json()
            content = data["candidates"][0]["content"]["parts"][0]["text"]
            return content, model
        finally:
            if self._injected_client is None:
                client.close()

    def classify(
        self,
        redacted_text: str,
        redacted_context: List[str],
        matched_keywords: List[str],
        feedback_examples: Optional[List[Dict[str, str]]] = None,
    ) -> ClassificationResult:
        if not self.is_configured():
            return ClassificationResult(
                ai_flag="AMBIGUOUS_CONTEXT",
                confidence=0.0,
                reason="AI provider tidak dikonfigurasi (SARINGAMAN_AI_API_KEY kosong). Dialihkan ke tinjauan manusia.",
                trigger_phrases=list(matched_keywords),
                provider="unconfigured",
                model="",
            )

        user_prompt = _build_user_prompt(
            redacted_text, redacted_context, matched_keywords, feedback_examples
        )
        provider = self.settings.ai_provider
        last_error: Optional[str] = None

        for attempt in range(self.settings.ai_max_retries + 1):
            try:
                if provider == "gemini":
                    raw_text, model_used = self._call_gemini(user_prompt)
                elif provider == "openai":
                    raw_text, model_used = self._call_openai_compatible(user_prompt)
                else:
                    return ClassificationResult(
                        ai_flag="AMBIGUOUS_CONTEXT",
                        confidence=0.0,
                        reason=f"Provider AI tidak dikenal: {provider}. Dialihkan ke tinjauan manusia.",
                        trigger_phrases=list(matched_keywords),
                        provider="unsupported",
                        error=f"Unsupported provider {provider}",
                    )
                payload = _extract_json_object(raw_text)
                return _validate_and_build_result(
                    payload,
                    confidence_threshold=self.settings.ai_confidence_threshold,
                    provider=provider,
                    model=model_used,
                )
            except Exception as exc:
                last_error = str(exc)
                logger.warning(
                    "AI classification attempt %d failed (%s): %s",
                    attempt + 1,
                    provider,
                    last_error,
                )

        return ClassificationResult(
            ai_flag="AMBIGUOUS_CONTEXT",
            confidence=0.0,
            reason="Layanan AI gagal/timeout; item dialihkan ke antrean tinjauan manusia (fail-safe).",
            trigger_phrases=list(matched_keywords),
            provider=f"{provider}_error",
            model=self.settings.ai_model,
            error=last_error,
        )
