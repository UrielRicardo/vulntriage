"""Command line: ``vulntriage triage REPORT [options]``."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path

from . import __version__
from .context import _safe_resolve
from .github import GitHubError, PRContext, publish
from .models import PRIORITY_ORDER, SEVERITY_ORDER, TriageResult, Verdict
from .output import PRIORITY_ICON, stats, to_json, to_markdown, to_sarif
from .parsers import ReportError, dedupe, load_report
from .providers import ProviderError, build_provider
from .triage import VerdictCache, run_triage, select


def _log(msg: str, quiet: bool = False) -> None:
    if not quiet:
        print(msg, file=sys.stderr)


def _sources(results: list[TriageResult], repo: Path) -> dict[str, list[str]]:
    out = {}
    for r in results:
        if r.verdict and r.verdict.fix and r.finding.file not in out:
            p = _safe_resolve(repo, r.finding.file)
            if p and p.is_file():
                out[r.finding.file] = p.read_text(encoding="utf-8", errors="replace").splitlines()
    return out


def cmd_triage(args: argparse.Namespace) -> int:
    repo = Path(args.repo).resolve()
    findings, raw, fmt = load_report(args.report, repo)
    findings = dedupe(findings)
    to_triage, skipped = select(findings, args.min_severity, args.max_findings)
    provider = build_provider(args.provider, args.model, args.base_url)
    cache = None if args.no_cache else VerdictCache(Path(args.cache))

    _log(f"[*] {len(findings)} findings from {args.report} ({fmt}); triaging {len(to_triage)} with {provider.name}",
         args.quiet)

    def progress(r: TriageResult, done: int, total: int) -> None:
        if args.quiet:
            return
        tag = PRIORITY_ICON.get(r.priority, "?") if sys.stderr.encoding and "utf" in sys.stderr.encoding.lower() else ""
        state = r.error or f"{r.priority:<14} {r.verdict.summary[:90]}"
        print(f"[{done:>3}/{total}] {tag} {r.finding.location:<40} {state}{'  (cached)' if r.cached else ''}",
              file=sys.stderr)

    results = asyncio.run(run_triage(to_triage, provider, repo, args.concurrency, cache, progress))

    markdown = to_markdown(results, provider.name, skipped, _sources(results, repo))
    s = stats(results, skipped)
    bp = s["by_priority"]
    _log(f"\n[*] critical={bp['critical']} high={bp['high']} medium={bp['medium']} low={bp['low']} "
         f"false_positive={bp['false_positive']} errors={s['errors']} patches={s['patches']}", args.quiet)

    if args.json:
        Path(args.json).write_text(to_json(results, provider.name, skipped), encoding="utf-8")
        _log(f"[+] json: {args.json}", args.quiet)
    if args.markdown:
        Path(args.markdown).write_text(markdown, encoding="utf-8")
        _log(f"[+] markdown: {args.markdown}", args.quiet)
    if args.sarif:
        Path(args.sarif).write_text(json.dumps(to_sarif(raw, results, provider.name, fmt), indent=2), encoding="utf-8")
        _log(f"[+] annotated sarif: {args.sarif}", args.quiet)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
            fh.write(markdown)
    if args.github_review:
        try:
            workspace = Path(os.environ.get("GITHUB_WORKSPACE", ".")).resolve()
            try:
                prefix = repo.relative_to(workspace).as_posix()
            except ValueError:
                prefix = "."
            prefix = "" if prefix == "." else prefix + "/"
            inline, _ = publish(results, markdown, PRContext.from_env(args.pr), prefix)
            _log(f"[+] pull request: {inline} inline comment(s) + summary comment", args.quiet)
        except GitHubError as exc:
            _log(f"[!] could not publish to the pull request: {exc}")
            return 2

    if args.fail_on:
        floor = PRIORITY_ORDER[args.fail_on]
        if any(r.verdict and PRIORITY_ORDER[r.verdict.priority] >= floor for r in results):
            _log(f"[!] failing: findings at or above '{args.fail_on}' priority", args.quiet)
            return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="vulntriage", description="AI triage for SAST/SCA findings (SARIF / Semgrep JSON)")
    p.add_argument("--version", action="version", version=f"vulntriage {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    t = sub.add_parser("triage", help="triage a scanner report")
    t.add_argument("report", help="SARIF 2.1.0 or Semgrep JSON report")
    t.add_argument("--repo", default=".", help="repository root the report paths are relative to (default: .)")
    t.add_argument("-p", "--provider", default=os.environ.get("VULNTRIAGE_PROVIDER", "anthropic"),
                   choices=["anthropic", "openai", "ollama", "heuristic"])
    t.add_argument("-m", "--model", help="model name (default depends on provider)")
    t.add_argument("--base-url", help="base URL for openai/ollama providers")
    t.add_argument("-c", "--concurrency", type=int, default=4)
    t.add_argument("--min-severity", default="low", choices=list(SEVERITY_ORDER), help="ignore findings below this")
    t.add_argument("--max-findings", type=int, default=50, help="cost cap: triage at most N findings (highest first)")
    t.add_argument("--cache", default=".vulntriage-cache.json", help="verdict cache file")
    t.add_argument("--no-cache", action="store_true")
    t.add_argument("--json", help="write JSON results here")
    t.add_argument("--markdown", help="write the Markdown report here")
    t.add_argument("--sarif", help="write annotated SARIF here (false positives suppressed)")
    t.add_argument("--github-review", action="store_true", help="comment on the pull request (GitHub Actions)")
    t.add_argument("--pr", type=int, help="pull request number (default: from the Actions event)")
    t.add_argument("--fail-on", choices=["critical", "high", "medium", "low"], help="exit 1 at or above this priority")
    t.add_argument("-q", "--quiet", action="store_true")
    t.set_defaults(func=cmd_triage)

    s = sub.add_parser("schema", help="print the JSON schema the LLM must answer with")
    s.set_defaults(func=cmd_schema)
    return p


def cmd_schema(_args: argparse.Namespace) -> int:
    print(json.dumps(Verdict.model_json_schema(), indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (ReportError, ProviderError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
