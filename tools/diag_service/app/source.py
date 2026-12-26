"""Root-safe logical path resolution and streamed normalized line iteration."""

from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

from .errors import ApiError

_WINDOWS_DRIVE = re.compile(r"^[A-Za-z]:")
_SENSITIVE_NAMES = {
    "credentials",
    "credentials.json",
    ".netrc",
    ".npmrc",
    ".pypirc",
}
_SENSITIVE_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".jks")


@dataclass(frozen=True)
class ResolvedSource:
    logical: str
    physical: Path


def _is_sensitive_name(name: str) -> bool:
    lower = name.lower()
    if lower == ".env" or lower.startswith(".env."):
        return True
    if lower.startswith(("id_rsa", "id_ed25519", "id_dsa")):
        return True
    if lower.endswith(_SENSITIVE_SUFFIXES) or lower in _SENSITIVE_NAMES:
        return True
    return False


def canonical_logical_path(raw_path: str) -> str:
    """Normalize a model-supplied relative logical path and reject absolute/traversal forms."""
    if not raw_path or "\x00" in raw_path:
        raise ApiError(400, 4001, "invalid or inaccessible path")
    if raw_path.startswith(("/", "\\")) or _WINDOWS_DRIVE.match(raw_path):
        raise ApiError(400, 4001, "invalid or inaccessible path")
    parts: list[str] = []
    for part in raw_path.replace("\\", "/").split("/"):
        if part in ("", ".."):
            raise ApiError(400, 4001, "invalid or inaccessible path")
        if part == ".":
            continue
        parts.append(part)
    if not parts:
        raise ApiError(400, 4001, "invalid or inaccessible path")
    return "/".join(parts)


def _within_root(path: Path, root: Path) -> bool:
    path_norm = os.path.normcase(str(path))
    root_norm = os.path.normcase(str(root))
    try:
        return os.path.commonpath([path_norm, root_norm]) == root_norm
    except ValueError:
        return False


def resolve_source(allowed_root: Path, raw_path: str) -> ResolvedSource:
    """Resolve a logical relative path under allowed_root, rejecting escape and sensitive files."""
    logical = canonical_logical_path(raw_path)
    if any(_is_sensitive_name(part) for part in logical.split("/")):
        raise ApiError(400, 4001, "invalid or inaccessible path")
    candidate = allowed_root.joinpath(*logical.split("/"))
    try:
        physical = candidate.resolve(strict=True)
    except (OSError, RuntimeError):
        raise ApiError(400, 4001, "invalid or inaccessible path") from None
    if not _within_root(physical, allowed_root) or not physical.is_file():
        raise ApiError(400, 4001, "invalid or inaccessible path")
    if _is_sensitive_name(physical.name):
        raise ApiError(400, 4001, "invalid or inaccessible path")
    return ResolvedSource(logical=logical, physical=physical)


def iter_normalized_lines(path: Path) -> Iterator[str]:
    """Stream UTF-8 lines with CRLF/CR normalized and the terminating newline removed."""
    try:
        with path.open("r", encoding="utf-8", newline=None) as handle:
            for raw in handle:
                yield raw[:-1] if raw.endswith("\n") else raw
    except UnicodeDecodeError:
        raise ApiError(400, 4001, "source is not valid UTF-8") from None
    except OSError:
        raise ApiError(400, 4001, "invalid or inaccessible path") from None


def snippet_hash(line: str) -> str:
    """SHA-256 of the normalized line text (UTF-8, no terminating newline)."""
    return hashlib.sha256(line.encode("utf-8")).hexdigest()


def make_excerpt(line: str, limit: int = 240) -> str:
    """Truncate display excerpts to at most `limit` Unicode code points."""
    if len(line) <= limit:
        return line
    return f"{line[:limit]}…"
