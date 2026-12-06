from collections.abc import Sequence
import json
import logging

import httpx

from app.config import settings
from app.models.audit_log import AuditLog

logger = logging.getLogger(__name__)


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
        "in plain language and highlight any unusual patterns (e.g. repeated denied attempts, "
        "odd-hour downloads, or bursts of shares). Keep it concise and advisory only.\n\n"
        + json.dumps(metadata)
    )

    url = f"https://generativelanguage.googleapis.com/v1beta/models/{settings.gemini_model}:generateContent"

    try:
        resp = httpx.post(
            url,
            headers={
                "x-goog-api-key": settings.gemini_api_key,
                "content-type": "application/json",
            },
            json={
                "contents": [{"parts": [{"text": prompt}]}],
                "generationConfig": {"maxOutputTokens": 400},
            },
            timeout=10.0,
        )
        resp.raise_for_status()
        data = resp.json()
        return data["candidates"][0]["content"]["parts"][0]["text"]
    except Exception as exc:
        status_code = exc.response.status_code if isinstance(exc, httpx.HTTPStatusError) else None
        raw_detail = exc.response.text[:200] if isinstance(exc, httpx.HTTPStatusError) else str(exc)[:200]
        safe_detail = raw_detail.replace(settings.gemini_api_key, "[REDACTED]") if settings.gemini_api_key else raw_detail
        logger.warning(
            "Gemini API call failed: type=%s status=%s detail=%s",
            type(exc).__name__,
            status_code,
            safe_detail,
        )
        return "AI Audit Analyst is temporarily unavailable. Please rely on the rule-based alerts above."
