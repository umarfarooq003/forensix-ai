"""File metadata extraction.

Collects filesystem metadata without altering the evidence.  Access times are
reported as recorded by the filesystem and come with the caveat that mounting
or copying evidence can change them.
"""
from __future__ import annotations

import os
import stat
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from app.utils.logging import get_logger

logger = get_logger(__name__)


@dataclass
class FileMetadata:
    """Filesystem metadata for one file."""

    filename: str
    path: str
    size_bytes: int
    extension: str
    mime_type: Optional[str]
    created_time: Optional[str]
    modified_time: Optional[str]
    accessed_time: Optional[str]
    changed_time: Optional[str]
    permissions: str
    permissions_octal: str
    owner_uid: Optional[int]
    owner_gid: Optional[int]
    is_hidden: bool
    is_symlink: bool
    inode: Optional[int]
    hard_links: Optional[int]
    notes: list = field(default_factory=list)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "filename": self.filename,
            "path": self.path,
            "size_bytes": self.size_bytes,
            "size_human": human_size(self.size_bytes),
            "extension": self.extension,
            "mime_type": self.mime_type,
            "created_time": self.created_time,
            "modified_time": self.modified_time,
            "accessed_time": self.accessed_time,
            "changed_time": self.changed_time,
            "permissions": self.permissions,
            "permissions_octal": self.permissions_octal,
            "owner_uid": self.owner_uid,
            "owner_gid": self.owner_gid,
            "is_hidden": self.is_hidden,
            "is_symlink": self.is_symlink,
            "inode": self.inode,
            "hard_links": self.hard_links,
            "notes": self.notes,
        }


def human_size(size_bytes: int) -> str:
    """Format a byte count for display."""
    value = float(size_bytes)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.2f} {unit}"
        value /= 1024
    return f"{value:.2f} TB"


def _timestamp(value: Optional[float]) -> Optional[str]:
    if value is None:
        return None
    try:
        return datetime.fromtimestamp(value, tz=timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):  # pragma: no cover
        return None


def detect_mime(path: Path) -> Optional[str]:
    """Detect MIME type with libmagic when available."""
    try:
        import magic  # type: ignore

        return magic.from_file(str(path), mime=True)
    except Exception:  # pragma: no cover - libmagic optional on Kali minimal
        logger.debug("python-magic unavailable; MIME detection limited for %s", path.name)
        return None


def extract_metadata(path: Path) -> FileMetadata:
    """Collect metadata for a file without modifying it."""
    file_path = Path(path)
    info = file_path.lstat()
    notes: list = []

    # Windows/macOS expose a creation time; Linux ext4 usually does not.
    created = getattr(info, "st_birthtime", None)
    if created is None:
        notes.append(
            "Creation time is not available on this filesystem; st_ctime below is the "
            "inode change time, not file creation"
        )

    if file_path.name.startswith("."):
        notes.append("File name begins with '.', which hides it on Unix-like systems")

    mode = stat.filemode(info.st_mode)
    if info.st_mode & stat.S_ISUID:
        notes.append("SetUID bit is set - the file runs with the owner's privileges")
    if info.st_mode & stat.S_ISGID:
        notes.append("SetGID bit is set - the file runs with the group's privileges")
    if info.st_mode & stat.S_IWOTH:
        notes.append("File is world-writable")

    metadata = FileMetadata(
        filename=file_path.name,
        path=str(file_path),
        size_bytes=info.st_size,
        extension=file_path.suffix.lower(),
        mime_type=detect_mime(file_path) if not stat.S_ISLNK(info.st_mode) else None,
        created_time=_timestamp(created),
        modified_time=_timestamp(info.st_mtime),
        accessed_time=_timestamp(info.st_atime),
        changed_time=_timestamp(info.st_ctime),
        permissions=mode,
        permissions_octal=oct(stat.S_IMODE(info.st_mode)),
        owner_uid=getattr(info, "st_uid", None),
        owner_gid=getattr(info, "st_gid", None),
        is_hidden=file_path.name.startswith("."),
        is_symlink=stat.S_ISLNK(info.st_mode),
        inode=getattr(info, "st_ino", None),
        hard_links=getattr(info, "st_nlink", None),
        notes=notes,
    )
    return metadata


def directory_metadata(directory: Path, max_files: int = 2000) -> Dict[str, Any]:
    """Walk a directory and collect metadata for the files inside it."""
    root = Path(directory)
    files = []
    count = 0
    for entry in sorted(root.rglob("*")):
        if count >= max_files:
            break
        if entry.is_file() or entry.is_symlink():
            try:
                files.append(extract_metadata(entry).as_dict())
                count += 1
            except OSError as exc:  # pragma: no cover
                logger.warning("Could not stat %s: %s", entry, exc)
    return {
        "directory": str(root),
        "file_count": len(files),
        "truncated": count >= max_files,
        "files": files,
    }
