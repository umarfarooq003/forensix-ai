"""Evidence intake, storage and integrity verification.

Guarantees enforced here:

* original uploads are written once and immediately set read-only (0o444);
* a SHA-256 baseline is recorded at intake and re-checked on demand;
* every action lands in the chain-of-custody log;
* archives are expanded into a *working copy* directory, never over the original.
"""
from __future__ import annotations

import json
import os
import shutil
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from app.config import settings
from app.core.hashing import FileHashes, hash_file, verify_file
from app.database import repository as repo
from app.database.models import Evidence, EvidenceStatus, Investigation
from app.utils.logging import get_logger
from app.utils.timestamps import utc_now
from app.utils.validators import (
    ValidationError, resolve_within, safe_extract_zip, sanitize_filename,
    validate_extension, validate_size,
)

logger = get_logger(__name__)

# Maps extensions to the parser family used later by the analysis pipeline.
EVIDENCE_TYPE_MAP: Dict[str, str] = {
    ".evtx": "windows_eventlog",
    ".log": "linux_log",
    ".txt": "text_log",
    ".csv": "csv_log",
    ".json": "json_log",
    ".jsonl": "json_log",
    ".xml": "xml_log",
    ".tsv": "csv_log",
    ".reg": "persistence_artifact",
    ".service": "persistence_artifact",
    ".timer": "persistence_artifact",
    ".conf": "text_log",
    ".cfg": "text_log",
    ".ini": "text_log",
    ".zip": "archive",
    ".pcap": "network_capture",
    ".pcapng": "network_capture",
    ".exe": "executable",
    ".dll": "executable",
    ".bin": "binary",
    ".ps1": "script",
    ".sh": "script",
    ".py": "script",
    ".bat": "script",
    ".vbs": "script",
    ".raw": "memory_image",
    ".mem": "memory_image",
    ".dmp": "memory_image",
    ".yar": "yara_rule",
}


@dataclass
class IntakeResult:
    """Outcome of registering one evidence file."""

    evidence: Optional[Evidence]
    created: bool
    message: str
    hashes: Optional[FileHashes] = None
    extracted_members: List[str] = field(default_factory=list)
    skipped_members: List[Tuple[str, str]] = field(default_factory=list)


def case_directory(investigation: Investigation) -> Path:
    """Return (and create) the per-case evidence directory."""
    directory = resolve_within(settings.evidence_dir, investigation.case_id)
    directory.mkdir(parents=True, exist_ok=True)
    return directory


def working_directory(investigation: Investigation, evidence_id: str) -> Path:
    """Directory for working copies derived from an evidence item."""
    directory = resolve_within(
        settings.cases_dir, investigation.case_id, "working", evidence_id
    )
    directory.mkdir(parents=True, exist_ok=True)
    return directory


def _set_read_only(path: Path) -> None:
    """Make a stored original read-only for owner, group and others."""
    try:
        os.chmod(path, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
    except OSError as exc:  # pragma: no cover - filesystem dependent
        logger.warning("Could not set read-only permission on %s: %s", path, exc)


# Extensionless Unix artefacts, mapped by filename.
ARTIFACT_TYPE_MAP: Dict[str, str] = {
    "syslog": "linux_log", "messages": "linux_log", "secure": "linux_log",
    "auth": "linux_log", "authlog": "linux_log", "kern": "linux_log",
    "dmesg": "linux_log", "lastlog": "linux_log", "faillog": "linux_log",
    "crontab": "persistence_artifact", "root_crontab": "persistence_artifact",
    "cron": "persistence_artifact", "authorized_keys": "persistence_artifact",
    "passwd": "persistence_artifact", "group": "persistence_artifact",
    "sudoers": "persistence_artifact", "bash_history": "text_log",
    "history": "text_log", "hosts": "text_log", "fstab": "text_log",
    "known_hosts": "text_log", "profile": "text_log", "bashrc": "text_log",
}


def detect_evidence_type(extension: str, filename: str = "") -> str:
    """Map an extension (or a known artefact filename) to its evidence family."""
    if extension:
        return EVIDENCE_TYPE_MAP.get(extension.lower(), "unknown")
    name = Path(filename).name.lower().lstrip(".")
    stem = Path(name).stem
    return ARTIFACT_TYPE_MAP.get(name) or ARTIFACT_TYPE_MAP.get(stem) or "text_log"


def register_evidence_bytes(
    session: Session,
    investigation: Investigation,
    filename: str,
    data: bytes,
    source_description: str = "",
    collected_by: str = "analyst",
    is_synthetic: bool = False,
) -> IntakeResult:
    """Register evidence supplied as an in-memory upload."""
    safe_name = sanitize_filename(filename)
    extension = validate_extension(safe_name)
    validate_size(len(data))

    target_dir = case_directory(investigation)
    destination = _unique_destination(target_dir, safe_name)
    destination.write_bytes(data)
    _set_read_only(destination)
    return _finalise_registration(
        session, investigation, filename, destination, extension,
        source_description, collected_by, is_synthetic,
    )


def register_evidence_path(
    session: Session,
    investigation: Investigation,
    source_path: Path,
    source_description: str = "",
    collected_by: str = "analyst",
    original_filename: Optional[str] = None,
    is_synthetic: bool = False,
) -> IntakeResult:
    """Register evidence that already exists on disk by copying it in.

    The source file is read, never modified or moved.
    """
    source = Path(source_path)
    if not source.is_file():
        raise ValidationError(f"Evidence source '{source}' is not a readable file")
    display_name = original_filename or source.name
    safe_name = sanitize_filename(display_name)
    extension = validate_extension(safe_name)
    validate_size(source.stat().st_size)

    target_dir = case_directory(investigation)
    destination = _unique_destination(target_dir, safe_name)
    shutil.copy2(source, destination)
    _set_read_only(destination)
    return _finalise_registration(
        session, investigation, display_name, destination, extension,
        source_description, collected_by, is_synthetic,
    )


def _unique_destination(directory: Path, safe_name: str) -> Path:
    """Pick a non-clashing filename inside ``directory``."""
    candidate = resolve_within(directory, safe_name)
    if not candidate.exists():
        return candidate
    stem, suffix = candidate.stem, candidate.suffix
    counter = 1
    while True:
        candidate = resolve_within(directory, f"{stem}_{counter}{suffix}")
        if not candidate.exists():
            return candidate
        counter += 1


def _finalise_registration(
    session: Session,
    investigation: Investigation,
    original_filename: str,
    destination: Path,
    extension: str,
    source_description: str,
    collected_by: str,
    is_synthetic: bool,
) -> IntakeResult:
    """Hash the stored file, deduplicate and create the database records."""
    hashes = hash_file(destination)

    duplicate = repo.find_evidence_by_hash(session, investigation.id, hashes.sha256)
    if duplicate is not None:
        # Identical content already on this case - keep the first copy only.
        try:
            destination.chmod(stat.S_IRUSR | stat.S_IWUSR)
            destination.unlink()
        except OSError:  # pragma: no cover
            pass
        repo.add_custody_record(
            session, investigation.id, duplicate.id, "duplicate_upload_rejected",
            actor=collected_by,
            details=f"Upload '{original_filename}' matched existing evidence "
                    f"{duplicate.evidence_id} (SHA-256 {hashes.sha256})",
            hash_at_action=hashes.sha256,
        )
        return IntakeResult(
            evidence=duplicate, created=False,
            message=f"Identical content is already registered as {duplicate.evidence_id}",
            hashes=hashes,
        )

    mime_type = _detect_mime(destination)
    evidence = repo.add_evidence(
        session, investigation,
        original_filename=original_filename[:255],
        stored_filename=destination.name,
        stored_path=str(destination),
        file_size=hashes.size_bytes,
        extension=extension,
        mime_type=mime_type,
        evidence_type=detect_evidence_type(extension, original_filename),
        sha256=hashes.sha256,
        md5=hashes.md5,
        source_description=source_description,
        collected_by=collected_by,
        is_synthetic=is_synthetic,
        status=EvidenceStatus.REGISTERED,
        metadata_json=json.dumps({"sha1": hashes.sha1, "mime_type": mime_type}),
    )
    repo.record_hash(session, evidence, "sha256", hashes.sha256, "intake", True)
    repo.record_hash(session, evidence, "md5", hashes.md5, "intake", True)
    repo.add_custody_record(
        session, investigation.id, evidence.id, "evidence_registered",
        actor=collected_by,
        details=f"'{original_filename}' stored read-only as {destination.name} "
                f"({hashes.size_bytes} bytes, type {evidence.evidence_type})",
        hash_at_action=hashes.sha256,
    )

    extracted: List[str] = []
    skipped: List[Tuple[str, str]] = []
    if extension == ".zip":
        extracted, skipped = _expand_archive(session, investigation, evidence, destination,
                                             collected_by)

    logger.info("Registered evidence %s for %s", evidence.evidence_id, investigation.case_id)
    return IntakeResult(
        evidence=evidence, created=True,
        message=f"Registered as {evidence.evidence_id}",
        hashes=hashes, extracted_members=extracted, skipped_members=skipped,
    )


def _expand_archive(
    session: Session,
    investigation: Investigation,
    evidence: Evidence,
    archive_path: Path,
    actor: str,
) -> Tuple[List[str], List[Tuple[str, str]]]:
    """Safely expand a ZIP into a working directory and register its members."""
    work_dir = working_directory(investigation, evidence.evidence_id)
    try:
        result = safe_extract_zip(archive_path, work_dir)
    except ValidationError as exc:
        repo.mark_evidence_status(session, evidence, EvidenceStatus.PARSE_FAILED, str(exc))
        repo.add_custody_record(
            session, investigation.id, evidence.id, "archive_extraction_refused",
            actor=actor, details=str(exc),
        )
        logger.warning("Archive %s refused: %s", archive_path.name, exc)
        return [], [(archive_path.name, str(exc))]

    registered: List[str] = []
    for member in result.extracted:
        try:
            validate_extension(member.name)
        except ValidationError:
            result.skipped.append((member.name, "member type not accepted as evidence"))
            continue
        try:
            member_result = register_evidence_path(
                session, investigation, member,
                source_description=f"Extracted from archive {evidence.evidence_id}"
                                   f" ({evidence.original_filename})",
                collected_by=actor, original_filename=member.name,
                is_synthetic=evidence.is_synthetic,
            )
            if member_result.evidence is not None:
                registered.append(member_result.evidence.evidence_id)
        except ValidationError as exc:
            result.skipped.append((member.name, str(exc)))

    repo.add_custody_record(
        session, investigation.id, evidence.id, "archive_extracted",
        actor=actor,
        details=f"{len(registered)} member(s) registered, {len(result.skipped)} skipped",
    )
    return registered, result.skipped


def _detect_mime(path: Path) -> Optional[str]:
    """Detect MIME type via libmagic, falling back to signature sniffing."""
    try:
        import magic  # type: ignore

        return magic.from_file(str(path), mime=True)
    except Exception:  # pragma: no cover - libmagic optional
        return _sniff_mime(path)


def _sniff_mime(path: Path) -> Optional[str]:
    """Minimal built-in signature check used when python-magic is unavailable."""
    try:
        with open(path, "rb") as handle:
            header = handle.read(8)
    except OSError:
        return None
    if header.startswith(b"MZ"):
        return "application/x-dosexec"
    if header.startswith(b"\x7fELF"):
        return "application/x-executable"
    if header.startswith(b"PK\x03\x04"):
        return "application/zip"
    if header.startswith(b"ElfFile\x00"):
        return "application/x-ms-evtx"
    if header.startswith(b"\xd4\xc3\xb2\xa1") or header.startswith(b"\xa1\xb2\xc3\xd4"):
        return "application/vnd.tcpdump.pcap"
    try:
        path.read_text(encoding="utf-8")
        return "text/plain"
    except (UnicodeDecodeError, OSError):
        return "application/octet-stream"


def verify_evidence(
    session: Session, evidence: Evidence, actor: str = "analyst", stage: str = "verification"
) -> Dict[str, Any]:
    """Re-hash stored evidence and compare against the intake baseline."""
    path = Path(evidence.stored_path)
    if not path.is_file():
        repo.add_custody_record(
            session, evidence.investigation_id, evidence.id, "integrity_check_failed",
            actor=actor, details=f"Stored file missing at {path}",
        )
        return {
            "evidence_id": evidence.evidence_id,
            "verified": False,
            "reason": "stored evidence file is missing",
            "baseline_sha256": evidence.sha256,
            "current_sha256": None,
            "checked_at": utc_now().isoformat(),
        }

    matches = verify_file(path, evidence.sha256)
    current = hash_file(path)
    repo.record_hash(session, evidence, "sha256", current.sha256, stage, matches)
    repo.add_custody_record(
        session, evidence.investigation_id, evidence.id,
        "integrity_verified" if matches else "integrity_mismatch",
        actor=actor,
        details=("SHA-256 matches the intake baseline" if matches else
                 f"SHA-256 mismatch: baseline {evidence.sha256}, current {current.sha256}"),
        hash_at_action=current.sha256,
    )
    return {
        "evidence_id": evidence.evidence_id,
        "verified": matches,
        "reason": "hash matches intake baseline" if matches
                  else "hash differs from intake baseline - evidence may have been modified",
        "baseline_sha256": evidence.sha256,
        "current_sha256": current.sha256,
        "baseline_md5": evidence.md5,
        "current_md5": current.md5,
        "checked_at": utc_now().isoformat(),
    }


def make_working_copy(investigation: Investigation, evidence: Evidence) -> Path:
    """Copy evidence into the working area so analysis never touches the original."""
    work_dir = working_directory(investigation, evidence.evidence_id)
    target = work_dir / evidence.stored_filename
    if not target.exists():
        shutil.copy2(evidence.stored_path, target)
        try:
            target.chmod(stat.S_IRUSR | stat.S_IWUSR)
        except OSError:  # pragma: no cover
            pass
    return target
