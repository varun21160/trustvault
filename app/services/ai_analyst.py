from collections.abc import Sequence
import json
import logging
import time

import httpx

from app.config import settings
from app.models.audit_log import AuditLog

logger = logging.getLogger(__name__)
RETRYABLE_STATUS_CODES = {429, 503}


def _call_gemini(model: str, prompt: str, timeout: float) -> str:
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    resp = httpx.post(
        url,
        headers={
            "x-goog-api-key": settings.gemini_api_key or "",
            "content-type": "application/json",
        },
        json={
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {"maxOutputTokens": 1500},
        },
        timeout=timeout,
    )
    resp.raise_for_status()
    data = resp.json()
    parts = data.get("candidates", [{}])[0].get("content", {}).get("parts", [])
    text = "".join(p["text"] for p in parts if isinstance(p, dict) and isinstance(p.get("text"), str)).strip()
    if not text:
        raise ValueError("Gemini response contained no text parts")
    return text


def _log_gemini_error(exc: Exception) -> None:
    status_code = exc.response.status_code if isinstance(exc, httpx.HTTPStatusError) else None
    raw_detail = exc.response.text[:200] if isinstance(exc, httpx.HTTPStatusError) else str(exc)[:200]
    safe_detail = raw_detail.replace(settings.gemini_api_key, "[REDACTED]") if settings.gemini_api_key else raw_detail
    logger.warning(
        "Gemini API call failed: type=%s status=%s detail=%s",
        type(exc).__name__,
        status_code,
        safe_detail,
    )


def analyze_audit_metadata(entries: Sequence[AuditLog]) -> str:
    """
    Send ONLY audit metadata (never file contents or filenames) to the Google Gemini API
    and return a plain-language advisory summary. Never makes access decisions.
    """
    if not settings.gemini_api_key:
        return "AI Audit Analyst is not configured (missing GEMINI_API_KEY)."

    if not entries:
        return "No audit entries available to analyze."

    # Strictly metadata only: no file contents, no filenames.
    metadata = [
        {
            "ts": e.ts.isoformat() if e.ts else None,
            "actor_id": str(e.actor_id) if e.actor_id else None,
            "action": e.action,
            "outcome": e.outcome,
            "document_id": str(e.document_id) if e.document_id else None,
        }
        for e in entries[:100]
    ]

    prompt = (
        "You are a security audit analyst. Summarize the following audit log metadata "
        "in plain text with no markdown (no asterisks, no bullet symbols, no headings), "
        "using short paragraphs separated by blank lines. Highlight any unusual patterns "
        "(e.g. repeated denied attempts, odd-hour downloads, or bursts of shares). "
        "Keep it concise and advisory only.\n\n"
        + json.dumps(metadata)
    )

    deadline = time.monotonic() + 12.0

    try:
        return _call_gemini(settings.gemini_model, prompt, timeout=min(10.0, max(1.0, deadline - time.monotonic())))
    except httpx.HTTPStatusError as exc:
        _log_gemini_error(exc)
        if exc.response.status_code not in RETRYABLE_STATUS_CODES:
            return "AI Audit Analyst is temporarily unavailable. Please rely on the rule-based alerts above."

        # Retry once on 429/503 after a short wait
        if deadline - time.monotonic() > 2.5:
            time.sleep(1.5)
            try:
                return _call_gemini(
                    settings.gemini_model,
                    prompt,
                    timeout=min(10.0, max(1.0, deadline - time.monotonic())),
                )
            except Exception as retry_exc:
                _log_gemini_error(retry_exc)

        # Optional fallback model if configured
        if settings.gemini_fallback_model and deadline - time.monotonic() > 1.0:
            try:
                return _call_gemini(
                    settings.gemini_fallback_model,
                    prompt,
                    timeout=min(10.0, max(1.0, deadline - time.monotonic())),
                )
            except Exception as fb_exc:
                _log_gemini_error(fb_exc)

        return "AI Audit Analyst is temporarily unavailable. Please rely on the rule-based alerts above."
    except Exception as exc:
        _log_gemini_error(exc)
        return "AI Audit Analyst is temporarily unavailable. Please rely on the rule-based alerts above."
