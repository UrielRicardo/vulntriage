"""Triage engine: context → (cache | provider) → validated verdict, concurrently."""

from __future__ import annotations

import asyncio
import hashlib
import json
from collections.abc import Callable
from pathlib import Path

from .context import CodeContext, extract_context
from .models import SEVERITY_ORDER, Finding, TriageResult, Verdict
from .prompt import SYSTEM_PROMPT
from .providers import Provider, ProviderError

ProgressFn = Callable[[TriageResult, int, int], None]
CACHE_VERSION = hashlib.sha256(SYSTEM_PROMPT.encode()).hexdigest()[:8]


class VerdictCache:
    """Same rule + same code + same model ⇒ same verdict. Saves tokens on re-runs of a PR."""

    def __init__(self, path: Path | None):
        self.path = path
        self.data: dict[str, dict] = {}
        if path and path.is_file():
            try:
                self.data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                self.data = {}

    @staticmethod
    def key(provider: str, finding: Finding, ctx: CodeContext) -> str:
        raw = "\x00".join([CACHE_VERSION, provider, finding.rule_id, finding.file, finding.message, ctx.window])
        return hashlib.sha256(raw.encode()).hexdigest()

    def get(self, key: str) -> Verdict | None:
        hit = self.data.get(key)
        return Verdict.model_validate(hit) if hit else None

    def put(self, key: str, verdict: Verdict) -> None:
        self.data[key] = verdict.model_dump()

    def save(self) -> None:
        if self.path:
            self.path.write_text(json.dumps(self.data, indent=1, sort_keys=True), encoding="utf-8")


def sanitize_fix(verdict: Verdict, ctx: CodeContext) -> Verdict:
    """Drop patches that point outside the code the model saw, or that change nothing."""
    fix = verdict.fix
    if fix is None:
        return verdict
    if verdict.priority == "false_positive" or not ctx.exists or not ctx.line_range_ok(fix.start_line, fix.end_line):
        return verdict.model_copy(update={"fix": None})
    original = "\n".join(ctx.lines[fix.start_line - 1 : fix.end_line])
    replacement = fix.replacement.strip("\n")
    if replacement.startswith("```"):
        replacement = "\n".join(replacement.splitlines()[1:-1])
    if replacement.strip() == original.strip():
        return verdict.model_copy(update={"fix": None})
    return verdict.model_copy(update={"fix": fix.model_copy(update={"replacement": replacement})})


def select(findings: list[Finding], min_severity: str = "info", max_findings: int | None = None) -> tuple[list, list]:
    """Highest scanner severity first; returns (to_triage, skipped)."""
    floor = SEVERITY_ORDER[min_severity]
    eligible = [f for f in findings if SEVERITY_ORDER.get(f.severity, 2) >= floor]
    eligible.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 2), f.file, f.start_line))
    if max_findings is not None and len(eligible) > max_findings:
        return eligible[:max_findings], eligible[max_findings:]
    return eligible, []


async def run_triage(
    findings: list[Finding],
    provider: Provider,
    repo_root: Path,
    concurrency: int = 4,
    cache: VerdictCache | None = None,
    on_progress: ProgressFn | None = None,
) -> list[TriageResult]:
    sem = asyncio.Semaphore(max(1, concurrency))
    done = 0
    results: list[TriageResult] = [None] * len(findings)  # type: ignore[list-item]

    async def one(i: int, finding: Finding) -> None:
        nonlocal done
        ctx = extract_context(finding, repo_root)
        key = VerdictCache.key(provider.name, finding, ctx)
        cached = cache.get(key) if cache else None
        if cached is not None:
            result = TriageResult(finding, sanitize_fix(cached, ctx), provider.name, cached=True)
        else:
            async with sem:
                try:
                    verdict = await provider.triage(finding, ctx)
                    if cache:
                        cache.put(key, verdict)
                    result = TriageResult(finding, sanitize_fix(verdict, ctx), provider.name)
                except ProviderError as exc:
                    result = TriageResult(finding, None, provider.name, error=str(exc))
        results[i] = result
        done += 1
        if on_progress:
            on_progress(result, done, len(findings))

    try:
        await asyncio.gather(*(one(i, f) for i, f in enumerate(findings)))
    finally:
        await provider.aclose()
        if cache:
            cache.save()
    return results
