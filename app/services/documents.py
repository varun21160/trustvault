import hashlib
import os
import re

MAX_FILE_SIZE_BYTES = 5 * 1024 * 1024  # 5 MB

INLINE_VIEWABLE_TYPES = frozenset({"application/pdf", "image/png", "image/jpeg", "text/plain"})


def detect_allowed_content_type(data: bytes) -> str | None:
    """
    Detect file type from magic bytes / content, not from filename or client header.
    Returns canonical MIME type if allowed, or None if disallowed.
    """
    if not data:
        return None
    if data.startswith(b"%PDF-"):
        return "application/pdf"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    # Allow plain UTF-8 text without null bytes
    if b"\x00" not in data:
        try:
            data.decode("utf-8")
            return "text/plain"
        except UnicodeDecodeError:
            return None
    return None


def sanitise_filename(filename: str | None) -> str:
    """Strip directory paths and unsafe characters from a filename."""
    if not filename:
        return "document"
    base = os.path.basename(filename.strip())
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", base)
    cleaned = cleaned.lstrip(".")
    if not cleaned:
        return "document"
    return cleaned[:200]


def compute_sha256(data: bytes) -> str:
    """Return hex SHA-256 digest of file bytes."""
    return hashlib.sha256(data).hexdigest()
