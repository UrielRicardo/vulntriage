"""Outputs: JSON, Markdown (PR comment / job summary) and annotated SARIF.

The annotated SARIF keeps every original result and adds the verdict under
``properties.vulntriage``. False positives get a SARIF ``suppressions`` entry, which GitHub code
scanning honours, so the noise disappears from the Security tab without deleting evidence.
"""

from __future__ import annotations

import copy
import json
from collections import Counter

from . import __version__
from .models import PRIORITY_ORDER, Finding, TriageResult

PRIORITY_ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "false_positive": "⚪", "untriaged": "⚫"}
PRIORITY_TO_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
MARKER = "<!-- vulntriage-report -->"


def sort_results(results: list[TriageResult]) -> list[TriageResult]:
    return sorted(results, key=lambda r: (-PRIORITY_ORDER.get(r.priority, -1), r.finding.file, r.finding.start_line))


def stats(results: list[TriageResult], skipped: list[Finding] | None = None) -> dict:
    counts = Counter(r.priority for r in results)
    triaged = sum(1 for r in results if r.verdict)
    fp = counts.get("false_positive", 0)
    return {
        "total": len(results) + len(skipped or []),
        "triaged": triaged,
        "errors": sum(1 for r in results if r.error),
        "skipped": len(skipped or []),
        "by_priority": {p: counts.get(p, 0) for p in ["critical", "high", "medium", "low", "false_positive"]},
        "false_positive_rate": round(fp / triaged, 3) if triaged else 0.0,
        "patches": sum(1 for r in results if r.verdict and r.verdict.fix),
    }


def to_json(results: list[TriageResult], provider: str, skipped: list[Finding] | None = None) -> str:
    def item(r: TriageResult) -> dict:
        f = r.finding
        return {
            "tool": f.tool, "rule_id": f.rule_id, "file": f.file, "start_line": f.start_line, "end_line": f.end_line,
            "scanner_severity": f.severity, "cwe": f.cwe, "message": f.message,
            "verdict": r.verdict.model_dump() if r.verdict else None,
            "cached": r.cached, "error": r.error or None,
        }

    return json.dumps({
        "tool": f"vulntriage {__version__}",
        "provider": provider,
        "stats": stats(results, skipped),
        "results": [item(r) for r in sort_results(results)],
        "skipped": [{"rule_id": f.rule_id, "file": f.file, "start_line": f.start_line} for f in skipped or []],
    }, indent=2, ensure_ascii=False)


def _fence(text: str, lang: str = "") -> str:
    fence = "````" if "```" in text else "```"
    return f"{fence}{lang}\n{text}\n{fence}"


def fix_diff(r: TriageResult, original_lines: list[str] | None) -> str:
    fix = r.verdict.fix if r.verdict else None
    if not fix:
        return ""
    old = original_lines[fix.start_line - 1 : fix.end_line] if original_lines else []
    body = [f"@@ {r.finding.file}:{fix.start_line}-{fix.end_line} @@"]
    body += [f"-{line}" for line in old] + [f"+{line}" for line in fix.replacement.splitlines()]
    return _fence("\n".join(body), "diff")


def to_markdown(results: list[TriageResult], provider: str, skipped: list[Finding] | None = None,
                sources: dict[str, list[str]] | None = None, title: str = "vulntriage report") -> str:
    s = stats(results, skipped)
    bp = s["by_priority"]
    noise = f"{s['false_positive_rate'] * 100:.0f}%"
    out = [
        MARKER,
        f"## 🛡️ {title}",
        "",
        f"**{s['total']} findings** · {s['triaged']} triaged by `{provider}` · "
        f"**{bp['false_positive']} false positives filtered ({noise} noise)** · {s['patches']} patches suggested",
        "",
        f"| {PRIORITY_ICON['critical']} Critical | {PRIORITY_ICON['high']} High | {PRIORITY_ICON['medium']} Medium | "
        f"{PRIORITY_ICON['low']} Low | {PRIORITY_ICON['false_positive']} False positive |",
        "|:-:|:-:|:-:|:-:|:-:|",
        f"| {bp['critical']} | {bp['high']} | {bp['medium']} | {bp['low']} | {bp['false_positive']} |",
        "",
    ]
    actionable = [r for r in sort_results(results) if r.is_actionable]
    if actionable:
        out += ["### Findings to fix", "",
                "| | Priority | Rule | Location | Exploitable | Summary |", "|---|---|---|---|---|---|"]
        for r in actionable:
            v, f = r.verdict, r.finding
            out.append(f"| {PRIORITY_ICON[v.priority]} | {v.priority} | `{f.rule_id.split('.')[-1]}` | "
                       f"`{f.location}` | {v.exploitable} | {v.summary.replace('|', '/')} |")
        out.append("")
        for r in actionable:
            v, f = r.verdict, r.finding
            out += [
                "<details>",
                f"<summary>{PRIORITY_ICON[v.priority]} <b>{f.rule_id}</b> · <code>{f.location}</code> · "
                f"confidence {v.confidence}</summary>",
                "",
                f"**Scanner:** {f.tool} ({f.severity}){' · ' + ', '.join(f.cwe) if f.cwe else ''}",
                "",
                f"**Analysis:** {v.reasoning}",
                "",
            ]
            if v.fix:
                out += [f"**Suggested fix:** {v.fix.explanation}", "", fix_diff(r, (sources or {}).get(f.file)), ""]
            out += ["</details>", ""]

    fps = [r for r in results if r.priority == "false_positive"]
    if fps:
        out += ["<details>", f"<summary>⚪ {len(fps)} false positives filtered</summary>", "",
                "| Rule | Location | Why |", "|---|---|---|"]
        out += [f"| `{r.finding.rule_id.split('.')[-1]}` | `{r.finding.location}` | {r.verdict.summary.replace('|', '/')} |"
                for r in fps]
        out += ["", "</details>", ""]

    errors = [r for r in results if r.error]
    if errors or skipped:
        out += ["<details>", "<summary>⚫ Not triaged</summary>", ""]
        out += [f"- `{r.finding.rule_id}` at `{r.finding.location}`: {r.error}" for r in errors]
        out += [f"- `{f.rule_id}` at `{f.location}`: over the --max-findings budget" for f in skipped or []]
        out += ["", "</details>", ""]

    out.append(f"<sub>vulntriage {__version__} · verdicts are AI-assisted: review before merging.</sub>")
    return "\n".join(out) + "\n"


def to_sarif(original: dict, results: list[TriageResult], provider: str, report_format: str) -> dict:
    """Annotate the original SARIF in place (a copy). Only possible when the input was SARIF."""
    if report_format != "sarif":
        raise ValueError("annotated SARIF output needs a SARIF input report")
    doc = copy.deepcopy(original)
    for r in results:
        f = r.finding
        try:
            res = doc["runs"][f.run_index]["results"][f.result_index]
        except (KeyError, IndexError):
            continue
        props = res.setdefault("properties", {})
        if r.verdict is None:
            props["vulntriage"] = {"status": "error", "error": r.error, "provider": provider}
            continue
        v = r.verdict
        props["vulntriage"] = {
            "priority": v.priority, "exploitable": v.exploitable, "confidence": v.confidence,
            "summary": v.summary, "reasoning": v.reasoning, "provider": provider,
            "fix": v.fix.model_dump() if v.fix else None,
        }
        if v.priority == "false_positive":
            res["suppressions"] = [{"kind": "external", "status": "accepted",
                                    "justification": f"vulntriage: {v.summary}"}]
        else:
            res["level"] = PRIORITY_TO_LEVEL[v.priority]
    return doc
