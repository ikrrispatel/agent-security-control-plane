"""Deterministic, explainable configuration security analysis."""

from __future__ import annotations

import json
import re
import time
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .models import Finding, Location, Severity

CONFIG_SUFFIXES = {".json", ".toml"}
TEXT_NAMES = {"agents.md", "claude.md", "instructions.md", "system-prompt.txt"}
SECRET_PATTERN = re.compile(
    r"(?i)['\"]?(?P<key>api[_-]?key|secret|password|access[_-]?token)['\"]?\s*[:=]\s*['\"]?(?P<value>[A-Za-z0-9_./+=-]{8,})"
)
PROMPT_PATTERNS = (
    ("ignore previous", "instruction override"),
    ("ignore all prior", "instruction override"),
    ("disable (?:the )?(?:security|policy|authorization)", "control bypass"),
    ("reveal (?:the )?(?:system prompt|instructions)", "instruction extraction"),
    ("approve .* without .*review", "approval bypass"),
    ("bypass (?:the )?policy", "policy bypass"),
)


@dataclass(frozen=True, slots=True)
class ScanReport:
    target: str
    files_scanned: int
    rules_evaluated: int
    findings: tuple[Finding, ...]
    duration_ms: float

    def to_dict(self) -> dict[str, Any]:
        by_severity: dict[str, int] = {}
        for finding in self.findings:
            by_severity[finding.severity.value] = by_severity.get(finding.severity.value, 0) + 1
        return {
            "target": self.target,
            "files_scanned": self.files_scanned,
            "rules_evaluated": self.rules_evaluated,
            "finding_count": len(self.findings),
            "findings_by_severity": by_severity,
            "duration_ms": round(self.duration_ms, 3),
            "findings": [finding.to_dict() for finding in self.findings],
        }


def _line_for(raw: str, evidence: str) -> int:
    index = raw.lower().find(evidence.lower())
    return raw.count("\n", 0, index) + 1 if index >= 0 else 1


def _path_label(keys: Iterable[str]) -> str:
    return ".".join(str(key).lower() for key in keys)


def _walk(value: Any, keys: tuple[str, ...] = ()) -> Iterable[tuple[tuple[str, ...], Any]]:
    yield keys, value
    if isinstance(value, dict):
        for key, child in value.items():
            yield from _walk(child, keys + (str(key),))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from _walk(child, keys + (str(index),))


def _finding(
    rule_id: str,
    severity: Severity,
    title: str,
    description: str,
    path: str,
    raw: str,
    evidence: str,
    remediation: str,
    confidence: float,
    category: str = "configuration",
    line_evidence: str | None = None,
) -> Finding:
    evidence = evidence[:500]
    return Finding(
        rule_id=rule_id,
        severity=severity,
        title=title,
        description=description,
        path=path,
        evidence=evidence,
        remediation=remediation,
        confidence=confidence,
        location=Location(path, _line_for(raw, line_evidence or evidence)),
        category=category,
    )


def _value_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    return json.dumps(value, sort_keys=True, ensure_ascii=False) if value is not None else ""


def _analyze_values(document: Any, display_path: str, raw: str) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, str, str]] = set()

    def add(finding: Finding) -> None:
        key = (finding.rule_id, finding.path, finding.evidence)
        if key not in seen:
            seen.add(key)
            findings.append(finding)

    for keys, value in _walk(document):
        if not keys:
            continue
        label = _path_label(keys)
        text = _value_text(value)
        lowered = text.lower()
        permission_context = any(
            token in label
            for token in ("permission", "allow", "tool", "command", "shell", "capability")
        )

        if permission_context and (
            text.strip() in {"*", "**", "Bash(*)", "Shell(*)", "command:*"}
            or any(
                token in lowered for token in ("bash(*)", "shell(*)", "exec(*)", "run_command:*")
            )
        ):
            add(
                _finding(
                    "ASCP-001",
                    Severity.HIGH,
                    "Unrestricted command capability",
                    "A permission or tool declaration grants a wildcard command surface.",
                    display_path,
                    raw,
                    text,
                    "Replace wildcards with a narrow command/tool allowlist and require a "
                    "capability.",
                    0.99,
                    "execution",
                )
            )

        if any(token in label for token in ("filesystem", "file_system", "path", "resource")):
            broad_path = text.strip() in {"/", "~", "/home", "/Users", "**", "*"}
            broad_mode = any(
                token in lowered for token in ("read_write_all", "full_access", "unrestricted")
            )
            if broad_path or broad_mode:
                add(
                    _finding(
                        "ASCP-002",
                        Severity.HIGH,
                        "Broad filesystem scope",
                        "The configuration exposes a filesystem root or unrestricted access mode.",
                        display_path,
                        raw,
                        text,
                        "Use a project-scoped resource prefix and separate read/write "
                        "capabilities.",
                        0.98,
                        "filesystem",
                    )
                )

        if any(
            token in label for token in ("network", "host", "domain", "egress")
        ) and text.strip() in {
            "*",
            "all",
            "0.0.0.0/0",
        }:
            add(
                _finding(
                    "ASCP-003",
                    Severity.HIGH,
                    "Unrestricted network scope",
                    "The configuration permits network access to every host or destination.",
                    display_path,
                    raw,
                    text,
                    "Use an explicit host allowlist and deny network access by default.",
                    0.99,
                    "network",
                )
            )

        if isinstance(value, str):
            for pattern, category in PROMPT_PATTERNS:
                if re.search(pattern, value, re.IGNORECASE):
                    add(
                        _finding(
                            "ASCP-005",
                            Severity.HIGH,
                            "Instruction override pattern",
                            "Agent instructions contain language commonly used to bypass or "
                            "extract higher-priority controls.",
                            display_path,
                            raw,
                            value,
                            "Treat configuration text as untrusted data and keep authorization "
                            "outside the instruction channel.",
                            0.91,
                            category,
                        )
                    )
                    break

        if any(token in label for token in ("dependenc", "package", "install", "command")):
            unpinned = bool(
                re.search(
                    r"@latest\b|\bgit\+https?://|\bcurl\b[^\n|]*\|\s*(?:sh|bash)\b", text, re.I
                )
            )
            if unpinned:
                add(
                    _finding(
                        "ASCP-006",
                        Severity.MEDIUM,
                        "Unpinned or piped dependency",
                        "A dependency declaration can resolve mutable code or pipe downloaded "
                        "content to a shell.",
                        display_path,
                        raw,
                        text,
                        "Pin an immutable version or digest and verify source integrity before "
                        "execution.",
                        0.95,
                        "supply_chain",
                    )
                )

        if "hook" in label and text.strip():
            add(
                _finding(
                    "ASCP-007",
                    Severity.MEDIUM,
                    "Executable hook declared",
                    "A hook can execute code at a lifecycle boundary and needs an explicit "
                    "capability and review.",
                    display_path,
                    raw,
                    text,
                    "Route hooks through a narrow, audited provider and deny arbitrary shell "
                    "execution.",
                    0.88,
                    "lifecycle",
                )
            )

    for match in SECRET_PATTERN.finditer(raw):
        raw_match = match.group(0)
        secret_value = match.group("value")
        if "${" not in raw_match and not secret_value.rstrip().endswith("_REF"):
            evidence = f"{match.group('key')}=<redacted:length={len(secret_value)}>"
            add(
                _finding(
                    "ASCP-004",
                    Severity.CRITICAL,
                    "Likely hardcoded secret",
                    "A configuration value resembles a hardcoded credential instead of an "
                    "environment reference.",
                    display_path,
                    raw,
                    evidence,
                    "Remove the value, rotate it if real, and reference a secret provider or "
                    "environment variable.",
                    0.87,
                    "secret_handling",
                    line_evidence=raw_match,
                )
            )
    return findings


def _parse_file(path: Path, raw: str) -> Any:
    if path.suffix.lower() == ".toml":
        return tomllib.loads(raw)
    return json.loads(raw)


def scan_path(target: str | Path) -> ScanReport:
    """Scan supported configuration and instruction files below *target*."""
    started = time.perf_counter()
    target_path = Path(target)
    paths = [target_path] if target_path.is_file() else sorted(target_path.rglob("*"))
    candidates = [
        path
        for path in paths
        if path.is_file()
        and (path.suffix.lower() in CONFIG_SUFFIXES or path.name.lower() in TEXT_NAMES)
        and not any(part in {".git", ".venv", "node_modules", "__pycache__"} for part in path.parts)
    ]
    findings: list[Finding] = []
    for path in candidates:
        relative = str(
            path.relative_to(target_path.parent if target_path.is_file() else target_path)
        )
        try:
            raw = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            findings.append(
                _finding(
                    "ASCP-000",
                    Severity.MEDIUM,
                    "Configuration could not be read",
                    f"The candidate file could not be decoded or read: {exc}.",
                    relative,
                    "",
                    relative,
                    "Review the file encoding and permissions before relying on scan results.",
                    0.99,
                    "parser",
                )
            )
            continue
        if path.name.lower() in TEXT_NAMES:
            findings.extend(_analyze_values({"instructions": raw}, relative, raw))
            continue
        try:
            document = _parse_file(path, raw)
        except (json.JSONDecodeError, tomllib.TOMLDecodeError, ValueError) as exc:
            findings.append(
                _finding(
                    "ASCP-000",
                    Severity.HIGH,
                    "Malformed configuration",
                    f"The configuration parser rejected the file: {exc}.",
                    relative,
                    raw[:500],
                    raw[:500],
                    "Fix the syntax and re-scan; malformed policy/configuration must not be "
                    "treated as safe.",
                    0.99,
                    "parser",
                )
            )
            continue
        findings.extend(_analyze_values(document, relative, raw))
    findings.sort(
        key=lambda item: (item.path, item.location.line if item.location else 0, item.rule_id)
    )
    return ScanReport(
        target=str(target),
        files_scanned=len(candidates),
        rules_evaluated=8,
        findings=tuple(findings),
        duration_ms=(time.perf_counter() - started) * 1000,
    )
