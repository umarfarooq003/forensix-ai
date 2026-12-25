"""YARA static scanning.

Only static scanning is performed - uploaded files are read, never executed.
If ``yara-python`` is unavailable this module reports the limitation and
disables itself; the rest of the application keeps working.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.config import settings
from app.database.models import Confidence, Severity
from app.utils.logging import get_logger

logger = get_logger(__name__)

MAX_SCAN_BYTES = 100 * 1024 * 1024
SCAN_TIMEOUT_SECONDS = 60

INSTALL_HINT = (
    "YARA scanning is disabled because 'yara-python' is not installed. "
    "On Kali Linux install it with: sudo apt install -y yara && "
    "pip install yara-python"
)

# Severity implied by a rule's declared metadata, when present.
_SEVERITY_BY_NAME = {
    "informational": Severity.INFORMATIONAL,
    "info": Severity.INFORMATIONAL,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}


def yara_available() -> bool:
    """True when yara-python can be imported."""
    try:
        import yara  # type: ignore  # noqa: F401

        return True
    except Exception:  # pragma: no cover - optional dependency
        return False


@dataclass
class YaraMatch:
    """One rule match against one file."""

    rule_name: str
    file_path: str
    description: str
    severity: Severity
    confidence: Confidence
    author: Optional[str] = None
    reference: Optional[str] = None
    tags: List[str] = field(default_factory=list)
    matched_strings: List[str] = field(default_factory=list)
    meta: Dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "rule_name": self.rule_name,
            "file_path": self.file_path,
            "description": self.description,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "author": self.author,
            "reference": self.reference,
            "tags": self.tags,
            "matched_strings": self.matched_strings[:20],
            "meta": self.meta,
        }


@dataclass
class YaraScanResult:
    """Outcome of a scan over one or more files."""

    available: bool
    rules_loaded: int = 0
    rule_files: List[str] = field(default_factory=list)
    files_scanned: int = 0
    matches: List[YaraMatch] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    limitations: List[str] = field(default_factory=list)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "available": self.available,
            "rules_loaded": self.rules_loaded,
            "rule_files": self.rule_files,
            "files_scanned": self.files_scanned,
            "match_count": len(self.matches),
            "matches": [m.as_dict() for m in self.matches],
            "errors": self.errors,
            "limitations": self.limitations,
        }


def _rule_paths(rules_dir: Optional[Path] = None) -> List[Path]:
    """List the ``.yar``/``.yara`` files in the controlled rules directory."""
    directory = Path(rules_dir or settings.yara_rules_dir)
    if not directory.is_dir():
        return []
    return sorted(
        path for path in directory.rglob("*")
        if path.is_file() and path.suffix.lower() in {".yar", ".yara"}
    )


def compile_rules(rules_dir: Optional[Path] = None):
    """Compile every rule file in the rules directory.

    Returns ``(compiled_rules, loaded_paths, errors)``.  A rule file that fails
    to compile is skipped with an error message rather than aborting the scan.
    """
    if not yara_available():
        return None, [], [INSTALL_HINT]

    import yara  # type: ignore

    paths = _rule_paths(rules_dir)
    if not paths:
        return None, [], [
            f"No .yar/.yara rule files found in {rules_dir or settings.yara_rules_dir}"
        ]

    sources: Dict[str, str] = {}
    errors: List[str] = []
    loaded: List[str] = []
    for path in paths:
        try:
            # Compile individually first so one bad file cannot break the set.
            yara.compile(filepath=str(path))
        except Exception as exc:
            errors.append(f"{path.name}: {exc}")
            continue
        sources[path.stem] = str(path)
        loaded.append(str(path))

    if not sources:
        return None, [], errors or ["no rule files compiled successfully"]

    try:
        compiled = yara.compile(filepaths=sources)
    except Exception as exc:  # pragma: no cover - namespace conflict
        return None, [], errors + [f"combined compilation failed: {exc}"]

    logger.info("Compiled %d YARA rule file(s)", len(loaded))
    return compiled, loaded, errors


def _match_to_result(match: Any, file_path: Path) -> YaraMatch:
    """Convert a yara match object into a :class:`YaraMatch`."""
    meta = dict(getattr(match, "meta", {}) or {})
    severity_label = str(meta.get("severity", "medium")).lower()
    severity = _SEVERITY_BY_NAME.get(severity_label, Severity.MEDIUM)
    confidence_label = str(meta.get("confidence", "medium")).lower()
    confidence = {
        "low": Confidence.LOW, "medium": Confidence.MEDIUM,
        "high": Confidence.HIGH, "confirmed": Confidence.HIGH,
    }.get(confidence_label, Confidence.MEDIUM)

    matched_strings: List[str] = []
    for item in getattr(match, "strings", []) or []:
        identifier = getattr(item, "identifier", None)
        if identifier is None:  # yara-python < 4.3 tuple format
            try:
                _, identifier, data = item
                matched_strings.append(f"{identifier}: {data[:60]!r}")
            except (TypeError, ValueError):
                matched_strings.append(str(item)[:80])
            continue
        instances = getattr(item, "instances", []) or []
        for instance in instances[:3]:
            data = getattr(instance, "matched_data", b"")
            offset = getattr(instance, "offset", "?")
            matched_strings.append(f"{identifier} @ {offset}: {bytes(data)[:60]!r}")

    return YaraMatch(
        rule_name=match.rule,
        file_path=str(file_path),
        description=str(meta.get("description", "No description provided by the rule")),
        severity=severity,
        confidence=confidence,
        author=meta.get("author"),
        reference=meta.get("reference"),
        tags=list(getattr(match, "tags", []) or []),
        matched_strings=matched_strings,
        meta=meta,
    )


def scan_file(path: Path, rules_dir: Optional[Path] = None,
              compiled: Any = None) -> YaraScanResult:
    """Scan a single file with the compiled rule set."""
    file_path = Path(path)
    result = YaraScanResult(available=yara_available())
    if not result.available:
        result.limitations.append(INSTALL_HINT)
        return result

    loaded: List[str] = []
    errors: List[str] = []
    if compiled is None:
        compiled, loaded, errors = compile_rules(rules_dir)
        result.rule_files = loaded
        result.rules_loaded = len(loaded)
        result.errors.extend(errors)
        if compiled is None:
            result.limitations.append("No usable YARA rules; scanning skipped")
            return result

    if not file_path.is_file():
        result.errors.append(f"'{file_path}' is not a readable file")
        return result
    if file_path.stat().st_size > MAX_SCAN_BYTES:
        result.limitations.append(
            f"'{file_path.name}' is larger than "
            f"{MAX_SCAN_BYTES // (1024 * 1024)} MB and was not scanned"
        )
        return result

    try:
        matches = compiled.match(str(file_path), timeout=SCAN_TIMEOUT_SECONDS)
    except Exception as exc:
        result.errors.append(f"scan of '{file_path.name}' failed: {exc}")
        return result

    result.files_scanned = 1
    result.matches = [_match_to_result(m, file_path) for m in matches]
    if result.matches:
        logger.info("%d YARA match(es) on %s", len(result.matches), file_path.name)
    return result


def scan_paths(paths: List[Path], rules_dir: Optional[Path] = None) -> YaraScanResult:
    """Scan several files using one compiled rule set."""
    aggregate = YaraScanResult(available=yara_available())
    if not aggregate.available:
        aggregate.limitations.append(INSTALL_HINT)
        return aggregate

    compiled, loaded, errors = compile_rules(rules_dir)
    aggregate.rule_files = loaded
    aggregate.rules_loaded = len(loaded)
    aggregate.errors.extend(errors)
    if compiled is None:
        aggregate.limitations.append("No usable YARA rules; scanning skipped")
        return aggregate

    for path in paths:
        single = scan_file(Path(path), compiled=compiled)
        aggregate.files_scanned += single.files_scanned
        aggregate.matches.extend(single.matches)
        aggregate.errors.extend(single.errors)
        aggregate.limitations.extend(single.limitations)
    return aggregate


def scan_directory(directory: Path, rules_dir: Optional[Path] = None,
                   limit: int = 500) -> YaraScanResult:
    """Scan every file in a directory tree."""
    files = [p for p in sorted(Path(directory).rglob("*")) if p.is_file()][:limit]
    return scan_paths(files, rules_dir=rules_dir)


def status() -> Dict[str, Any]:
    """Report module availability for the dashboard and health check."""
    available = yara_available()
    paths = _rule_paths()
    return {
        "available": available,
        "rules_directory": str(settings.yara_rules_dir),
        "rule_file_count": len(paths),
        "rule_files": [p.name for p in paths],
        "message": "YARA scanning ready" if available and paths else (
            INSTALL_HINT if not available else "No rule files present in the rules directory"
        ),
    }
