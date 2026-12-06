import json

import httpx

from app.config import settings
from app.models.audit_log import AuditLog

ANTHROPIC_URL = "https://api.anthropic.com/v1/messages"


def analyze_audit_metadata(entries: list[AuditLog]) -> str:
    """
    Send ONLY audit metadata (never file contents or filenames) to Claude
    and return a plain-language advisory summary. Never makes access decisions.
    """
    if not settings.anthropic_api_key:
        return "AI Audit Analyst is not configured (missing ANTHROPIC_API_KEY)."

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

    try:
        resp = httpx.post(
            ANTHROPIC_URL,
            headers={
                "x-api-key": settings.anthropic_api_key,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            },
            json={
                "model": "claude-3-5-haiku-latest",
                "max_tokens": 400,
                "messages": [{"role": "user", "content": prompt}],
            },
            timeout=10.0,
        )
        resp.raise_for_status()
        data = resp.json()
        return data["content"][0]["text"]
    except Exception:
        return "AI Audit Analyst is temporarily unavailable. Please rely on the rule-based alerts above."
