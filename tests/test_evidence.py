"""Tests for evidence intake, storage, custody and security validation."""
from __future__ import annotations

import os
import stat
import zipfile
from pathlib import Path

import pytest

from app.config import settings
from app.core.evidence_manager import (
    detect_evidence_type, make_working_copy, register_evidence_bytes,
    register_evidence_path, verify_evidence,
)
from app.database import repository as repo
from app.database.models import EvidenceStatus
from app.utils.validators import (
    ValidationError, extension_mime_mismatch, is_known_artifact_name,
    resolve_within, safe_extract_zip, sanitize_filename, validate_extension,
    validate_size,
)
from tests.conftest import SAMPLE_AUTH_LOG


# -------------------------------------------------------------- registration
def test_register_evidence_records_hashes_and_custody(session, investigation):
    """Registering evidence stores hashes and writes a custody entry."""
    result = register_evidence_bytes(
        session, investigation, "auth.log", SAMPLE_AUTH_LOG.encode(),
        source_description="unit test", collected_by="pytest",
    )
    assert result.created is True
    evidence = result.evidence
    assert len(evidence.sha256) == 64
    assert len(evidence.md5) == 32
    assert evidence.evidence_type == "linux_log"
    assert evidence.status == EvidenceStatus.REGISTERED

    hashes = {record.stage for record in evidence.hashes}
    assert "intake" in hashes
    custody = repo.list_custody(session, investigation.id)
    assert any(record.action == "evidence_registered" for record in custody)


def test_stored_original_is_read_only(session, investigation):
    """The stored original is written with read-only permissions."""
    result = register_evidence_bytes(
        session, investigation, "auth.log", SAMPLE_AUTH_LOG.encode())
    mode = os.stat(result.evidence.stored_path).st_mode
    assert not mode & stat.S_IWUSR, "stored evidence must not be writable"


def test_duplicate_content_is_not_registered_twice(session, investigation):
    """Identical content on the same case is recognised as a duplicate."""
    first = register_evidence_bytes(session, investigation, "a.log", b"same content\n")
    second = register_evidence_bytes(session, investigation, "b.log", b"same content\n")
    assert first.created is True
    assert second.created is False
    assert second.evidence.evidence_id == first.evidence.evidence_id
    assert len(repo.list_evidence(session, investigation.id)) == 1


def test_register_evidence_from_path_leaves_source_untouched(
    session, investigation, tmp_evidence_file
):
    """Registering from disk copies the file and never modifies the source."""
    before = tmp_evidence_file.read_text()
    result = register_evidence_path(session, investigation, tmp_evidence_file)
    assert result.created is True
    assert tmp_evidence_file.read_text() == before
    assert Path(result.evidence.stored_path) != tmp_evidence_file


def test_working_copy_is_separate_from_original(session, investigation, linux_evidence):
    """Analysis works on a copy, so the original cannot be altered."""
    copy = make_working_copy(investigation, linux_evidence)
    assert copy.exists()
    assert copy != Path(linux_evidence.stored_path)
    assert copy.read_bytes() == Path(linux_evidence.stored_path).read_bytes()


# ------------------------------------------------------------------ integrity
def test_verify_evidence_passes_for_unmodified_file(session, linux_evidence):
    """An untouched evidence file verifies successfully."""
    result = verify_evidence(session, linux_evidence, actor="pytest")
    assert result["verified"] is True
    assert result["current_sha256"] == linux_evidence.sha256


def test_verify_evidence_detects_tampering(session, linux_evidence):
    """Modifying the stored file is detected and recorded."""
    path = Path(linux_evidence.stored_path)
    path.chmod(stat.S_IRUSR | stat.S_IWUSR)
    path.write_text("tampered")

    result = verify_evidence(session, linux_evidence, actor="pytest")
    assert result["verified"] is False
    assert result["current_sha256"] != linux_evidence.sha256

    custody = repo.list_custody(session, linux_evidence.investigation_id)
    assert any(record.action == "integrity_mismatch" for record in custody)


def test_verify_evidence_reports_missing_file(session, linux_evidence):
    """A deleted evidence file is reported rather than crashing."""
    path = Path(linux_evidence.stored_path)
    path.chmod(stat.S_IRUSR | stat.S_IWUSR)
    path.unlink()
    result = verify_evidence(session, linux_evidence)
    assert result["verified"] is False
    assert "missing" in result["reason"]


# ----------------------------------------------------------------- validation
@pytest.mark.parametrize("filename,expected", [
    ("../../etc/passwd", "passwd"),
    ("C:\\Windows\\evil.exe", "evil.exe"),
    ("..\\..\\boot.ini", "boot.ini"),
    ("normal name.log", "normal_name.log"),
    ("", "evidence.bin"),
])
def test_sanitize_filename_strips_paths(filename, expected):
    """Directory components and unusual characters are removed."""
    assert sanitize_filename(filename) == expected


def test_resolve_within_blocks_traversal(tmp_path):
    """Paths that escape the base directory are refused."""
    with pytest.raises(ValidationError):
        resolve_within(tmp_path, "../outside.txt")
    inside = resolve_within(tmp_path, "inside.txt")
    assert str(inside).startswith(str(tmp_path.resolve()))


def test_validate_extension_rejects_unknown_type():
    """Extensions outside the allow-list are refused."""
    with pytest.raises(ValidationError):
        validate_extension("payload.docx")
    assert validate_extension("auth.log") == ".log"


def test_known_artifact_names_are_accepted():
    """Extensionless Unix artefacts are valid evidence."""
    assert is_known_artifact_name("authorized_keys") is True
    assert is_known_artifact_name("syslog") is True
    assert validate_extension("passwd") == ""
    assert detect_evidence_type("", "syslog") == "linux_log"
    assert detect_evidence_type("", "authorized_keys") == "persistence_artifact"


def test_validate_size_limits():
    """Empty files and oversized files are both refused."""
    with pytest.raises(ValidationError):
        validate_size(0)
    with pytest.raises(ValidationError):
        validate_size(settings.max_upload_bytes + 1)
    assert validate_size(1024) == 1024


def test_extension_mime_mismatch_detected():
    """An executable disguised with a .txt extension is reported."""
    message = extension_mime_mismatch("notes.txt", "application/x-dosexec")
    assert message is not None and "executable" in message
    assert extension_mime_mismatch("notes.txt", "text/plain") is None


def test_upload_rejects_unsupported_extension(session, investigation):
    """The intake path refuses an unsupported file type."""
    with pytest.raises(ValidationError):
        register_evidence_bytes(session, investigation, "malware.docx", b"data")


# -------------------------------------------------------------------- archives
def test_safe_extract_blocks_path_traversal(tmp_path):
    """A zip entry using ../ is skipped, not written outside the target."""
    archive = tmp_path / "evil.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("../escaped.log", "should not escape")
        zf.writestr("legit.log", "fine")

    destination = tmp_path / "out"
    result = safe_extract_zip(archive, destination)
    assert not (tmp_path / "escaped.log").exists()
    assert any(path.name == "legit.log" for path in result.extracted)
    assert result.extracted_count == 1
    extracted_names = {p.name for p in result.extracted}
    assert "escaped.log" not in extracted_names or all(
        str(p).startswith(str(destination.resolve())) for p in result.extracted
    )


def test_safe_extract_blocks_zip_bomb(tmp_path):
    """A highly compressible archive above the ratio limit is refused."""
    archive = tmp_path / "bomb.zip"
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("bomb.log", "0" * (6 * 1024 * 1024))

    with pytest.raises(ValidationError) as error:
        safe_extract_zip(archive, tmp_path / "out", max_total_bytes=1024 * 1024)
    assert "zip bomb" in str(error.value) or "safety limit" in str(error.value)


def test_safe_extract_respects_member_limit(tmp_path):
    """An archive with too many members is refused."""
    archive = tmp_path / "many.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        for index in range(12):
            zf.writestr(f"file{index}.log", "data")
    with pytest.raises(ValidationError):
        safe_extract_zip(archive, tmp_path / "out", max_members=5)


def test_archive_upload_registers_members(session, investigation, tmp_path):
    """A ZIP of supported logs registers each member as its own evidence item."""
    archive = tmp_path / "logs.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("auth.log", SAMPLE_AUTH_LOG)
        zf.writestr("syslog.log", "Dec 24 10:00:00 web01 systemd[1]: Started app\n")

    result = register_evidence_bytes(
        session, investigation, "logs.zip", archive.read_bytes(), collected_by="pytest")
    assert result.created is True
    assert len(result.extracted_members) == 2
    stored = repo.list_evidence(session, investigation.id)
    assert len(stored) == 3  # the archive plus two members
