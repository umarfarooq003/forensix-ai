"""Static file analysis.

Every detection carries an explanation and is classified as a *suspicious
indicator*, never as proof of malware.  Uploaded files are read, never executed.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.core.hashing import hash_file
from app.database.models import Confidence, Severity
from app.forensic_modules.metadata_analyzer import extract_metadata, human_size
from app.utils.logging import get_logger
from app.utils.validators import (
    SCRIPT_EXTENSIONS, SUSPICIOUS_EXTENSIONS, extension_mime_mismatch,
    is_suspicious_extension,
)

logger = get_logger(__name__)

# Magic bytes -> human description.
FILE_SIGNATURES: Dict[bytes, str] = {
    b"MZ": "Windows PE executable (DOS MZ header)",
    b"\x7fELF": "Linux/Unix ELF executable",
    b"PK\x03\x04": "ZIP-based container (zip, docx, jar, apk)",
    b"\xca\xfe\xba\xbe": "Java class / Mach-O fat binary",
    b"ElfFile\x00": "Windows EVTX event log",
    b"%PDF": "PDF document",
    b"\x1f\x8b": "GZIP archive",
    b"Rar!": "RAR archive",
    b"\xd0\xcf\x11\xe0": "Legacy Microsoft Office / OLE compound file",
    b"\xd4\xc3\xb2\xa1": "PCAP capture (little-endian)",
    b"\xa1\xb2\xc3\xd4": "PCAP capture (big-endian)",
    b"\x0a\x0d\x0d\x0a": "PCAPNG capture",
}

# Strings that are notable inside scripts and binaries.
SUSPICIOUS_STRINGS: Dict[str, str] = {
    "invoke-expression": "PowerShell Invoke-Expression executes arbitrary strings as code",
    "iex ": "PowerShell IEX alias executes arbitrary strings as code",
    "frombase64string": "Base64 decoding often conceals a payload",
    "-encodedcommand": "PowerShell -EncodedCommand runs Base64-encoded script blocks",
    "downloadstring": "Downloads remote content directly into memory",
    "downloadfile": "Downloads a remote file to disk",
    "bypass": "Execution-policy or control bypass flag",
    "-nop": "PowerShell -NoProfile is common in offensive one-liners",
    "-w hidden": "Hidden window flag conceals execution from the user",
    "mimikatz": "Name of a well-known credential-dumping tool",
    "lsass": "LSASS is the process targeted for credential dumping",
    "net user /add": "Creates a new local account",
    "schtasks /create": "Creates a scheduled task (persistence)",
    "reg add": "Writes to the Windows registry (possible persistence)",
    "vssadmin delete": "Deletes volume shadow copies (ransomware behaviour)",
    "wbadmin delete": "Deletes backups (ransomware behaviour)",
    "bcdedit": "Modifies boot configuration (often used to disable recovery)",
    "certutil -urlcache": "certutil abused as a file downloader",
    "bitsadmin /transfer": "BITS abused as a file downloader",
    "chmod +x": "Makes a file executable",
    "nc -e": "Netcat with command execution (reverse shell)",
    "/dev/tcp/": "Bash network redirection (reverse shell)",
    "curl http": "Downloads remote content",
    "wget http": "Downloads remote content",
    "base64 -d": "Base64 decoding on Unix (often conceals a payload)",
    "crontab -": "Modifies cron entries (persistence)",
    "authorized_keys": "SSH key file - a common persistence target",
    "useradd": "Creates a new Unix account",
}

LARGE_FILE_BYTES = 150 * 1024 * 1024
TINY_EXECUTABLE_BYTES = 1024


@dataclass
class FileDetection:
    """One observation about a file, with its reason."""

    title: str
    reason: str
    severity: Severity
    confidence: Confidence
    indicator_category: str
    detail: Optional[str] = None

    def as_dict(self) -> Dict[str, Any]:
        return {
            "title": self.title,
            "reason": self.reason,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "indicator_category": self.indicator_category,
            "detail": self.detail,
        }


@dataclass
class FileAnalysisResult:
    """Full static-analysis result for one file."""

    metadata: Dict[str, Any]
    hashes: Dict[str, Any]
    signature: Optional[str]
    detections: List[FileDetection] = field(default_factory=list)
    strings_found: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    @property
    def is_executable(self) -> bool:
        return bool(self.signature and "executable" in self.signature.lower())

    def as_dict(self) -> Dict[str, Any]:
        return {
            "metadata": self.metadata,
            "hashes": self.hashes,
            "signature": self.signature,
            "is_executable": self.is_executable,
            "detections": [d.as_dict() for d in self.detections],
            "strings_found": self.strings_found,
            "errors": self.errors,
        }


def identify_signature(path: Path) -> Optional[str]:
    """Identify a file by its magic bytes (content, not extension)."""
    try:
        with open(path, "rb") as handle:
            header = handle.read(16)
    except OSError as exc:  # pragma: no cover
        logger.warning("Could not read header of %s: %s", path, exc)
        return None
    for magic, description in FILE_SIGNATURES.items():
        if header.startswith(magic):
            return description
    return None


def scan_strings(path: Path, max_bytes: int = 2 * 1024 * 1024) -> List[str]:
    """Look for notable strings in the first ``max_bytes`` of a file.

    Matching is case-insensitive.  Finding a string is an indicator for an
    analyst to review - it is not a malware verdict.
    """
    try:
        with open(path, "rb") as handle:
            blob = handle.read(max_bytes)
    except OSError:  # pragma: no cover
        return []
    text = blob.decode("utf-8", errors="replace").lower()
    return sorted({needle for needle in SUSPICIOUS_STRINGS if needle in text})


def analyze_file(path: Path, evidence_label: Optional[str] = None) -> FileAnalysisResult:
    """Run static analysis on a single file."""
    file_path = Path(path)
    errors: List[str] = []

    try:
        metadata = extract_metadata(file_path).as_dict()
    except OSError as exc:
        return FileAnalysisResult({}, {}, None, [], [], [f"metadata unavailable: {exc}"])

    try:
        hashes = hash_file(file_path).as_dict()
    except (OSError, FileNotFoundError) as exc:
        hashes = {}
        errors.append(f"hashing failed: {exc}")

    signature = identify_signature(file_path)
    detections: List[FileDetection] = []
    name = file_path.name
    extension = file_path.suffix.lower()
    size = metadata.get("size_bytes", 0)
    mime = metadata.get("mime_type")

    if is_suspicious_extension(name):
        detections.append(FileDetection(
            title=f"Potentially dangerous file extension '{extension}'",
            reason=(
                f"'{extension}' belongs to the watch-list of executable and script types "
                "that are frequently abused. This is a reason to inspect the file, not "
                "evidence that it is malicious."
            ),
            severity=Severity.LOW,
            confidence=Confidence.CONFIRMED,
            indicator_category="suspicious_file",
            detail=f"watch-list extensions: {', '.join(sorted(SUSPICIOUS_EXTENSIONS))[:120]}...",
        ))

    mismatch = extension_mime_mismatch(name, mime)
    if mismatch:
        detections.append(FileDetection(
            title="File extension does not match detected content type",
            reason=(
                f"{mismatch}. Renaming an executable to look like a document is a common "
                "way to get it past simple filters."
            ),
            severity=Severity.MEDIUM,
            confidence=Confidence.HIGH,
            indicator_category="defense_evasion",
            detail=f"extension={extension}, mime={mime}",
        ))

    if signature and "executable" in signature.lower():
        severity = Severity.LOW if extension in {".exe", ".dll", ".so"} else Severity.MEDIUM
        detections.append(FileDetection(
            title="File content is an executable binary",
            reason=(
                f"Magic bytes identify this file as: {signature}. Executables in evidence "
                "should be reviewed for origin and signing."
            ),
            severity=severity,
            confidence=Confidence.CONFIRMED,
            indicator_category="suspicious_file",
            detail=signature,
        ))
        if size < TINY_EXECUTABLE_BYTES:
            detections.append(FileDetection(
                title="Unusually small executable",
                reason=(
                    f"The file is only {human_size(size)}, which is small for a working "
                    "binary and can indicate a dropper, stub or truncated sample."
                ),
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
                indicator_category="suspicious_file",
            ))

    if metadata.get("is_hidden"):
        detections.append(FileDetection(
            title="Hidden file",
            reason="The filename begins with '.', hiding it from normal directory listings.",
            severity=Severity.LOW,
            confidence=Confidence.CONFIRMED,
            indicator_category="defense_evasion",
        ))

    if size > LARGE_FILE_BYTES:
        detections.append(FileDetection(
            title="Unusually large file for a log artefact",
            reason=(
                f"The file is {human_size(size)}. Very large artefacts can hide staged data "
                "or slow analysis; confirm the expected size with the collector."
            ),
            severity=Severity.INFORMATIONAL,
            confidence=Confidence.CONFIRMED,
            indicator_category="data_staging",
        ))
    elif size == 0:
        detections.append(FileDetection(
            title="Empty file",
            reason="The file contains no data, so it cannot support any finding.",
            severity=Severity.INFORMATIONAL,
            confidence=Confidence.CONFIRMED,
            indicator_category="informational",
        ))

    for note in metadata.get("notes", []):
        if "SetUID" in note or "SetGID" in note:
            detections.append(FileDetection(
                title="SetUID/SetGID bit set",
                reason=f"{note}. These bits are a recognised privilege-escalation vector.",
                severity=Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                indicator_category="privilege_escalation",
            ))
        elif "world-writable" in note:
            detections.append(FileDetection(
                title="World-writable file",
                reason=f"{note}, so any local user could replace its contents.",
                severity=Severity.LOW,
                confidence=Confidence.CONFIRMED,
                indicator_category="policy_violation",
            ))

    strings_found: List[str] = []
    if extension in SCRIPT_EXTENSIONS or (signature and "executable" in signature.lower()) \
            or (mime or "").startswith("text/"):
        strings_found = scan_strings(file_path)
        for needle in strings_found:
            detections.append(FileDetection(
                title=f"Notable string in file content: '{needle.strip()}'",
                reason=SUSPICIOUS_STRINGS[needle] + (
                    ". The string was found by static inspection; the file was not executed."
                ),
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                indicator_category=_string_category(needle),
                detail=f"matched string: {needle.strip()}",
            ))

    if evidence_label:
        metadata["evidence_label"] = evidence_label

    return FileAnalysisResult(
        metadata=metadata, hashes=hashes, signature=signature,
        detections=detections, strings_found=strings_found, errors=errors,
    )


def _string_category(needle: str) -> str:
    """Map a matched string to an indicator category for scoring."""
    if needle in {"mimikatz", "lsass"}:
        return "credential_access"
    if needle in {"schtasks /create", "reg add", "crontab -", "authorized_keys", "useradd",
                  "net user /add"}:
        return "persistence"
    if needle in {"vssadmin delete", "wbadmin delete", "bcdedit", "bypass", "-w hidden",
                  "-nop", "-encodedcommand", "frombase64string", "base64 -d"}:
        return "defense_evasion"
    if needle in {"downloadstring", "downloadfile", "certutil -urlcache",
                  "bitsadmin /transfer", "curl http", "wget http"}:
        return "execution"
    if needle in {"nc -e", "/dev/tcp/"}:
        return "lateral_movement"
    return "execution"


def analyze_directory(directory: Path, limit: int = 500) -> List[FileAnalysisResult]:
    """Analyse every file in a directory tree (bounded by ``limit``)."""
    results: List[FileAnalysisResult] = []
    for entry in sorted(Path(directory).rglob("*")):
        if len(results) >= limit:
            break
        if entry.is_file():
            results.append(analyze_file(entry))
    return results
