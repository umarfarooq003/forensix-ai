"""Input validation and safe file handling.

These helpers implement the security requirements for evidence intake:
filename sanitisation, path-traversal protection, extension/MIME checks and
safe (zip-bomb resistant) archive extraction.
"""
from __future__ import annotations

import os
import re
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, List, Optional, Tuple

from app.config import settings
from app.utils.logging import get_logger

logger = get_logger(__name__)

_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")

# Extensions that deserve closer inspection when found inside evidence.
SUSPICIOUS_EXTENSIONS = {
    ".exe", ".dll", ".scr", ".pif", ".com", ".bat", ".cmd", ".vbs", ".vbe",
    ".js", ".jse", ".wsf", ".wsh", ".ps1", ".psm1", ".hta", ".jar", ".msi",
    ".lnk", ".sys", ".elf", ".so", ".bin", ".sh", ".py", ".pl", ".php",
}

SCRIPT_EXTENSIONS = {".ps1", ".psm1", ".bat", ".cmd", ".sh", ".py", ".pl", ".php", ".vbs", ".js"}

# Forensic artefacts that legitimately have no file extension on Unix systems.
# An investigator exporting /etc/passwd or ~/.ssh/authorized_keys should not have
# to rename the file before it can be registered as evidence.
ARTIFACT_FILENAMES = {
    "syslog", "messages", "secure", "auth", "authlog", "kern", "dmesg",
    "crontab", "root_crontab", "cron", "passwd", "group", "sudoers", "hosts",
    "fstab", "authorized_keys", "known_hosts", "bash_history", "history",
    "lastlog", "wtmp", "btmp", "utmp", "faillog", "profile", "bashrc",
}


def is_known_artifact_name(filename: str) -> bool:
    """True for extensionless Unix artefacts that are valid evidence."""
    name = Path(filename).name.lower().lstrip(".")
    stem = Path(name).stem
    return name in ARTIFACT_FILENAMES or stem in ARTIFACT_FILENAMES


EXECUTABLE_MIME_HINTS = (
    "application/x-dosexec",
    "application/x-executable",
    "application/x-sharedlib",
    "application/x-mach-binary",
    "application/vnd.microsoft.portable-executable",
)


class ValidationError(ValueError):
    """Raised when user-supplied input fails a safety check."""


@dataclass
class ArchiveExtractionResult:
    """Outcome of a guarded archive extraction."""

    extracted: List[Path]
    skipped: List[Tuple[str, str]]
    total_uncompressed_bytes: int

    @property
    def extracted_count(self) -> int:
        return len(self.extracted)

    @property
    def skipped_count(self) -> int:
        return len(self.skipped)


def sanitize_filename(filename: str, fallback: str = "evidence.bin") -> str:
    """Return a filesystem-safe basename.

    Strips directory components (defeats ``../`` and absolute paths), removes
    unusual characters and truncates very long names.
    """
    if not filename:
        return fallback
    name = os.path.basename(filename.replace("\\", "/")).strip()
    name = name.lstrip(".") or fallback
    name = _SAFE_NAME_RE.sub("_", name)
    if not name or name in {".", ".."}:
        return fallback
    if len(name) > 180:
        stem, dot, ext = name.rpartition(".")
        name = (stem[:150] + dot + ext[:20]) if dot else name[:180]
    return name


def validate_extension(filename: str, allowed: Optional[Iterable[str]] = None) -> str:
    """Validate a file extension against the allow-list.

    Returns the lower-cased extension.  Raises :class:`ValidationError` when the
    extension is not permitted.
    """
    allowed_list = [e.lower() for e in (allowed or settings.allowed_evidence_extensions)]
    ext = Path(filename).suffix.lower()
    if not ext:
        if is_known_artifact_name(filename):
            # Recognised Unix artefact (syslog, passwd, authorized_keys, ...).
            return ""
        raise ValidationError(
            f"File '{filename}' has no extension and is not a recognised forensic "
            f"artefact name. Supported extensions: {', '.join(sorted(allowed_list))}; "
            f"recognised extensionless artefacts: "
            f"{', '.join(sorted(ARTIFACT_FILENAMES))}"
        )
    if ext not in allowed_list:
        raise ValidationError(
            f"Extension '{ext}' is not an accepted evidence type. "
            f"Supported types: {', '.join(sorted(allowed_list))}"
        )
    return ext


def validate_size(size_bytes: int, max_bytes: Optional[int] = None) -> int:
    """Reject empty files and files above the configured upload ceiling."""
    limit = max_bytes or settings.max_upload_bytes
    if size_bytes <= 0:
        raise ValidationError("File is empty (0 bytes) and cannot be registered as evidence")
    if size_bytes > limit:
        raise ValidationError(
            f"File size {size_bytes / (1024 * 1024):.2f} MB exceeds the "
            f"{limit / (1024 * 1024):.0f} MB upload limit"
        )
    return size_bytes


def resolve_within(base_dir: Path, *parts: str) -> Path:
    """Join ``parts`` onto ``base_dir`` and guarantee the result stays inside it.

    This is the single choke point for path-traversal protection.
    """
    base = Path(base_dir).resolve()
    candidate = base.joinpath(*parts)
    try:
        resolved = candidate.resolve()
    except (OSError, RuntimeError) as exc:  # pragma: no cover - defensive
        raise ValidationError(f"Could not resolve path '{candidate}': {exc}") from exc
    if resolved != base and base not in resolved.parents:
        raise ValidationError(
            f"Refusing path traversal: '{'/'.join(parts)}' escapes the evidence directory"
        )
    return resolved


def is_suspicious_extension(filename: str) -> bool:
    """True when the extension belongs to the watch-list (not proof of malware)."""
    return Path(filename).suffix.lower() in SUSPICIOUS_EXTENSIONS


def extension_mime_mismatch(filename: str, mime_type: Optional[str]) -> Optional[str]:
    """Describe an extension/MIME disagreement, or ``None`` when consistent.

    A mismatch is an indicator worth investigating, never a verdict.
    """
    if not mime_type:
        return None
    ext = Path(filename).suffix.lower()
    mime = mime_type.lower()

    text_exts = {".txt", ".log", ".csv", ".json", ".jsonl", ".xml", ".ps1", ".sh", ".py", ".bat"}
    if ext in text_exts and any(hint in mime for hint in EXECUTABLE_MIME_HINTS):
        return (
            f"Extension '{ext}' suggests a text/script file but the content signature "
            f"reports '{mime_type}' (executable)"
        )
    if ext in {".exe", ".dll"} and mime.startswith("text/"):
        return (
            f"Extension '{ext}' suggests a Windows executable but the content signature "
            f"reports '{mime_type}'"
        )
    if ext == ".zip" and "zip" not in mime and "octet-stream" not in mime:
        return f"Extension '.zip' does not match detected content type '{mime_type}'"
    if ext == ".evtx" and mime.startswith("text/"):
        return (
            "Extension '.evtx' suggests a binary Windows event log but the content "
            f"signature reports '{mime_type}'"
        )
    return None


def safe_extract_zip(
    archive_path: Path,
    destination: Path,
    max_members: Optional[int] = None,
    max_total_bytes: Optional[int] = None,
    max_ratio: Optional[int] = None,
) -> ArchiveExtractionResult:
    """Extract a ZIP archive with path-traversal and zip-bomb protections.

    Members are skipped (never fatal) when they use absolute paths, ``..``
    components, symlinks, or when the archive exceeds the configured member
    count / uncompressed size / compression-ratio limits.
    """
    limit_members = max_members or settings.max_archive_members
    limit_bytes = max_total_bytes or settings.max_archive_uncompressed_bytes
    limit_ratio = max_ratio or settings.archive_max_ratio

    destination = Path(destination).resolve()
    destination.mkdir(parents=True, exist_ok=True)

    extracted: List[Path] = []
    skipped: List[Tuple[str, str]] = []
    total_bytes = 0

    if not zipfile.is_zipfile(archive_path):
        raise ValidationError(f"'{archive_path.name}' is not a valid ZIP archive")

    with zipfile.ZipFile(archive_path) as zf:
        members = zf.infolist()
        if len(members) > limit_members:
            raise ValidationError(
                f"Archive contains {len(members)} members, above the safety limit of {limit_members}"
            )

        declared_total = sum(m.file_size for m in members)
        compressed_total = sum(m.compress_size for m in members) or 1
        if declared_total > limit_bytes:
            raise ValidationError(
                f"Archive expands to {declared_total / (1024 * 1024):.1f} MB, above the "
                f"{limit_bytes / (1024 * 1024):.0f} MB safety limit (possible zip bomb)"
            )
        if declared_total / compressed_total > limit_ratio:
            raise ValidationError(
                f"Archive compression ratio {declared_total / compressed_total:.0f}:1 exceeds the "
                f"{limit_ratio}:1 safety limit (possible zip bomb)"
            )

        for member in members:
            name = member.filename
            if member.is_dir():
                continue
            # Symlinks / special files: the high 16 bits hold the Unix mode.
            mode = member.external_attr >> 16
            if mode and (mode & 0o170000) == 0o120000:
                skipped.append((name, "symbolic links are not extracted"))
                continue
            if name.startswith("/") or ".." in Path(name.replace("\\", "/")).parts:
                skipped.append((name, "path traversal attempt"))
                continue
            safe_name = sanitize_filename(name)
            try:
                target = resolve_within(destination, safe_name)
            except ValidationError as exc:
                skipped.append((name, str(exc)))
                continue
            if total_bytes + member.file_size > limit_bytes:
                skipped.append((name, "uncompressed size limit reached"))
                continue
            try:
                with zf.open(member) as source, open(target, "wb") as handle:
                    written = 0
                    while True:
                        chunk = source.read(65536)
                        if not chunk:
                            break
                        written += len(chunk)
                        if written > member.file_size + 1024:
                            raise ValidationError("declared size mismatch during extraction")
                        handle.write(chunk)
                total_bytes += written
                extracted.append(target)
            except (OSError, ValidationError, zipfile.BadZipFile) as exc:
                skipped.append((name, f"extraction failed: {exc}"))
                target.unlink(missing_ok=True)

    logger.info(
        "Extracted %d file(s) from %s (%d skipped, %.2f MB)",
        len(extracted), archive_path.name, len(skipped), total_bytes / (1024 * 1024),
    )
    return ArchiveExtractionResult(extracted, skipped, total_bytes)
