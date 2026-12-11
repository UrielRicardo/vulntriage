"""Read scanner reports into ``Finding`` objects.

Supported:
- SARIF 2.1.0: Semgrep (``--sarif``), CodeQL, Trivy (``-f sarif``), Bandit, Gitleaks, Nuclei, ...
- Semgrep native JSON (``semgrep --json``)
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

from .models import Finding

LEVEL_TO_SEVERITY = {"error": "high", "warning": "medium", "note": "low", "none": "info"}
SEMGREP_SEVERITY = {"ERROR": "high", "WARNING": "medium", "INFO": "low", "CRITICAL": "critical", "HIGH": "high",
                    "MEDIUM": "medium", "LOW": "low"}
_CWE_RE = re.compile(r"CWE-\d+", re.I)


class ReportError(ValueError):
    pass


def _security_severity(score: Any) -> str | None:
    """CodeQL/Trivy put a CVSS-like score in ``properties.security-severity``."""
    try:
        s = float(score)
    except (TypeError, ValueError):
        return None
    if s >= 9.0:
        return "critical"
    if s >= 7.0:
        return "high"
    if s >= 4.0:
        return "medium"
    return "low"


def _normalize_path(uri: str, repo_root: Path | None) -> str:
    if uri.startswith("file://"):
        uri = unquote(urlparse(uri).path)
        if re.match(r"^/[A-Za-z]:/", uri):  # file:///C:/...
            uri = uri[1:]
    path = uri.replace("\\", "/")
    if repo_root is not None:
        try:
            path = Path(path).resolve().relative_to(repo_root.resolve()).as_posix() if Path(path).is_absolute() else path
        except ValueError:
            pass
    return path.removeprefix("./")


def _cwes(*sources: Any) -> list[str]:
    found: list[str] = []
    for src in sources:
        for m in _CWE_RE.findall(json.dumps(src) if not isinstance(src, str) else src):
            cwe = m.upper()
            if cwe not in found:
                found.append(cwe)
    return found


def parse_sarif(data: dict, repo_root: Path | None = None) -> list[Finding]:
    findings: list[Finding] = []
    for run_idx, run in enumerate(data.get("runs") or []):
        driver = (run.get("tool") or {}).get("driver") or {}
        tool = driver.get("name", "unknown")
        rules = driver.get("rules") or []
        rules_by_id = {r.get("id"): r for r in rules if r.get("id")}

        for res_idx, res in enumerate(run.get("results") or []):
            rule = None
            if res.get("ruleIndex") is not None and res["ruleIndex"] < len(rules):
                rule = rules[res["ruleIndex"]]
            rule_id = res.get("ruleId") or (rule or {}).get("id") or "unknown-rule"
            rule = rule or rules_by_id.get(rule_id) or {}

            locs = res.get("locations") or []
            if not locs:
                continue
            phys = locs[0].get("physicalLocation") or {}
            uri = (phys.get("artifactLocation") or {}).get("uri")
            if not uri:
                continue
            region = phys.get("region") or {}
            start = int(region.get("startLine") or 1)
            end = int(region.get("endLine") or start)

            props = rule.get("properties") or {}
            level = res.get("level") or (rule.get("defaultConfiguration") or {}).get("level") or "warning"
            severity = _security_severity(props.get("security-severity")) or LEVEL_TO_SEVERITY.get(level, "medium")

            findings.append(Finding(
                tool=tool,
                rule_id=rule_id,
                rule_name=(rule.get("shortDescription") or {}).get("text") or rule.get("name") or "",
                message=(res.get("message") or {}).get("text", ""),
                severity=severity,
                file=_normalize_path(uri, repo_root),
                start_line=start,
                end_line=max(start, end),
                cwe=_cwes(props.get("tags", []), props.get("cwe", []), rule.get("help") or {}),
                snippet=(region.get("snippet") or {}).get("text", ""),
                run_index=run_idx,
                result_index=res_idx,
            ))
    return findings


def parse_semgrep_json(data: dict, repo_root: Path | None = None) -> list[Finding]:
    findings = []
    for idx, r in enumerate(data.get("results") or []):
        extra = r.get("extra") or {}
        meta = extra.get("metadata") or {}
        start = int((r.get("start") or {}).get("line") or 1)
        end = int((r.get("end") or {}).get("line") or start)
        sev = SEMGREP_SEVERITY.get(str(meta.get("impact") or extra.get("severity") or "WARNING").upper(), "medium")
        findings.append(Finding(
            tool="semgrep",
            rule_id=r.get("check_id", "unknown-rule"),
            message=extra.get("message", ""),
            severity=sev,
            file=_normalize_path(r.get("path", ""), repo_root),
            start_line=start,
            end_line=max(start, end),
            cwe=_cwes(meta.get("cwe", [])),
            snippet=extra.get("lines", "") if extra.get("lines") != "requires login" else "",
            result_index=idx,
        ))
    return findings


def load_report(path: str | Path, repo_root: Path | None = None) -> tuple[list[Finding], dict, str]:
    """Return (findings, raw report, format). Format is auto-detected."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ReportError(f"{path}: cannot read JSON report: {exc}") from exc
    if not isinstance(data, dict):
        raise ReportError(f"{path}: report must be a JSON object")
    if "runs" in data:
        return parse_sarif(data, repo_root), data, "sarif"
    if "results" in data and isinstance(data["results"], list):
        return parse_semgrep_json(data, repo_root), data, "semgrep-json"
    raise ReportError(f"{path}: unrecognized format (expected SARIF 2.1.0 or Semgrep JSON)")


def dedupe(findings: list[Finding]) -> list[Finding]:
    seen, out = set(), []
    for f in findings:
        if f.key not in seen:
            seen.add(f.key)
            out.append(f)
    return out
