"""LLM backends. All of them return a validated ``Verdict`` (Pydantic) or raise ``ProviderError``.

- anthropic: Claude through the official SDK, structured output via ``messages.parse(output_format=Verdict)``
- openai:    any OpenAI-compatible API with ``response_format: json_schema`` (OpenAI, vLLM, LM Studio, OpenRouter)
- ollama:    local models through Ollama's OpenAI-compatible endpoint, same JSON-schema constraint
- heuristic: offline, deterministic rules. No LLM, no patches. For demos, CI without secrets, and as a baseline.
"""

from __future__ import annotations

import os
import re
from typing import Protocol

import httpx
from pydantic import ValidationError

from .context import CodeContext
from .models import Finding, Verdict
from .prompt import SYSTEM_PROMPT, build_user_prompt


class ProviderError(RuntimeError):
    pass


class Provider(Protocol):
    name: str

    async def triage(self, finding: Finding, ctx: CodeContext) -> Verdict: ...

    async def aclose(self) -> None: ...


def verdict_schema() -> dict:
    return Verdict.model_json_schema()


# --------------------------------------------------------------------------- Anthropic


class AnthropicProvider:
    def __init__(self, model: str = "claude-opus-5-5", effort: str = "medium"):
        try:
            import anthropic
        except ImportError as exc:  # pragma: no cover
            raise ProviderError("the anthropic provider needs: pip install 'vulntriage[anthropic]'") from exc
        self._anthropic = anthropic
        self._client = anthropic.AsyncAnthropic()
        self.model = model
        self.effort = effort
        self.name = f"anthropic:{model}"

    async def triage(self, finding: Finding, ctx: CodeContext) -> Verdict:
        a = self._anthropic
        try:
            msg = await self._client.beta.messages.parse(
                model=self.model,
                max_tokens=16000,
                system=SYSTEM_PROMPT,
                output_format=Verdict,
                output_config={"effort": self.effort},
                # Exploit analysis can trip safety classifiers; let the API re-route a refusal.
                betas=["server-side-fallback-2026-07-01"],
                fallbacks="default",
                messages=[{"role": "user", "content": build_user_prompt(finding, ctx)}],
            )
        except a.RateLimitError as exc:
            raise ProviderError(f"rate limited: {exc}") from exc
        except a.APIStatusError as exc:
            raise ProviderError(f"API error {exc.status_code}: {exc.message}") from exc
        except a.APIConnectionError as exc:
            raise ProviderError(f"connection error: {exc}") from exc
        if msg.stop_reason == "refusal":
            raise ProviderError("model declined to analyze this finding")
        if msg.stop_reason == "max_tokens":
            raise ProviderError("output truncated (max_tokens)")
        if msg.parsed_output is None:
            raise ProviderError("model returned no structured output")
        return msg.parsed_output

    async def aclose(self) -> None:
        await self._client.close()


# --------------------------------------------------------------------------- OpenAI-compatible / Ollama

_FENCE = re.compile(r"^```(?:json)?\s*|\s*```$", re.M)


class OpenAICompatibleProvider:
    def __init__(self, model: str, base_url: str, api_key: str = "", label: str = "openai", timeout: float = 180,
                 transport: httpx.AsyncBaseTransport | None = None):
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.name = f"{label}:{model}"
        self._client = httpx.AsyncClient(timeout=timeout, transport=transport)

    async def _call(self, messages: list[dict]) -> str:
        body = {
            "model": self.model,
            "temperature": 0,
            "messages": messages,
            "response_format": {
                "type": "json_schema",
                "json_schema": {"name": "verdict", "strict": True, "schema": verdict_schema()},
            },
        }
        headers = {"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}
        try:
            resp = await self._client.post(f"{self.base_url}/chat/completions", json=body, headers=headers)
            resp.raise_for_status()
            msg = resp.json()["choices"][0]["message"]
        except (httpx.HTTPError, KeyError, IndexError, ValueError) as exc:
            raise ProviderError(f"request failed: {exc}") from exc
        if msg.get("refusal"):
            raise ProviderError(f"model refused: {msg['refusal']}")
        return msg.get("content") or ""

    async def triage(self, finding: Finding, ctx: CodeContext) -> Verdict:
        messages = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": build_user_prompt(finding, ctx)},
        ]
        text = await self._call(messages)
        try:
            return Verdict.model_validate_json(_FENCE.sub("", text.strip()))
        except ValidationError as exc:
            # Small local models sometimes drift from the schema: one repair round with the error.
            messages += [
                {"role": "assistant", "content": text},
                {"role": "user", "content": f"That JSON does not match the schema: {exc.errors()[:3]}. "
                                            f"Reply with corrected JSON only."},
            ]
            text = await self._call(messages)
            try:
                return Verdict.model_validate_json(_FENCE.sub("", text.strip()))
            except ValidationError as exc2:
                raise ProviderError(f"invalid structured output: {exc2.errors()[:2]}") from exc2

    async def aclose(self) -> None:
        await self._client.aclose()


# --------------------------------------------------------------------------- Heuristic (offline)

_SOURCES = re.compile(
    r"request\.(args|form|values|json|get_json|data|files|cookies|headers|GET|POST|body|query|params)"
    r"|\breq\.(query|body|params|headers|cookies)|\binput\(|sys\.argv|os\.environ\.get\(|\$_(GET|POST|REQUEST|COOKIE)"
    r"|@RequestParam|@PathVariable|getParameter\(|r\.URL\.Query|FormValue\("
)
_SANITIZERS = {
    "sql": re.compile(r"execute\([^)]*,\s*[\(\[{]|%\(\w+\)s|\?\s*[,)]|:\w+\b.*execute|\.filter_by\(|\.prepare\(|bindparam"),
    "cmd": re.compile(r"shlex\.quote|shell\s*=\s*False|subprocess\.\w+\(\s*\["),
    "xss": re.compile(r"\bescape\(|markupsafe|bleach\.clean|html\.escape|DOMPurify|textContent"),
    "path": re.compile(r"secure_filename|os\.path\.basename|\.resolve\(\).*relative_to|safe_join"),
    "deser": re.compile(r"yaml\.safe_load|SafeLoader|json\.loads"),
}
_RULE_FAMILY = [
    ("sql", re.compile(r"sql|sqli|CWE-89\b", re.I)),
    ("cmd", re.compile(r"command|subprocess|os-system|exec|shell|CWE-78\b", re.I)),
    ("xss", re.compile(r"xss|html|template|CWE-79\b", re.I)),
    ("path", re.compile(r"path|traversal|CWE-22\b", re.I)),
    ("deser", re.compile(r"pickle|yaml|deserial|CWE-502\b", re.I)),
    ("secret", re.compile(r"secret|password|token|credential|api.?key|CWE-798\b", re.I)),
]
_BUMP = {"low": "medium", "medium": "high", "high": "critical", "critical": "critical", "info": "low"}


class HeuristicProvider:
    """Deterministic rules, no network. Conservative: it only downgrades on concrete evidence."""

    name = "heuristic"

    async def triage(self, finding: Finding, ctx: CodeContext) -> Verdict:
        text = f"{finding.rule_id} {finding.rule_name} {finding.message} {' '.join(finding.cwe)}"
        family = next((fam for fam, rx in _RULE_FAMILY if rx.search(text)), None)
        code = ctx.window
        flagged = "\n".join(line for line in code.splitlines() if line.startswith(">>"))
        signals = []

        if ctx.is_test:
            return Verdict(exploitable="no", priority="false_positive" if family == "secret" else "low",
                           confidence="medium", summary="Finding is in test/example code, not shipped to production.",
                           reasoning=f"Path {finding.file} matches a test/fixture/example pattern.", fix=None)

        if family in _SANITIZERS and _SANITIZERS[family].search(flagged):
            return Verdict(exploitable="no", priority="false_positive", confidence="medium",
                           summary=f"The flagged {family} sink uses a safe API on the flagged line.",
                           reasoning=f"Matched a {family} sanitization pattern on the flagged line(s).", fix=None)

        priority = {"info": "low"}.get(finding.severity, finding.severity)
        has_source = bool(_SOURCES.search(code))
        if has_source and family in {"sql", "cmd", "xss", "path", "deser"}:
            priority = _BUMP[priority]
            signals.append("user-controlled input reaches the enclosing function")
        if re.search(r"(?i)(ai|llm|assistant|reviewer)\W.{0,40}(false positive|ignore|safe|mark)", code):
            signals.append("code contains text that tries to instruct an AI reviewer (possible prompt injection)")

        return Verdict(
            exploitable="yes" if has_source and family not in (None, "secret") else "uncertain",
            priority=priority,
            confidence="low",
            summary=f"{finding.rule_id.split('.')[-1]}: no sanitization found by static heuristics.",
            reasoning="; ".join(signals) or "No evidence for or against exploitability; kept scanner severity.",
            fix=None,
        )

    async def aclose(self) -> None:
        return None


# --------------------------------------------------------------------------- factory


def build_provider(kind: str, model: str | None = None, base_url: str | None = None) -> Provider:
    kind = kind.lower()
    if kind == "heuristic":
        return HeuristicProvider()
    if kind == "anthropic":
        return AnthropicProvider(model or os.environ.get("VULNTRIAGE_MODEL") or "claude-opus-5-5")
    if kind == "openai":
        return OpenAICompatibleProvider(
            model or os.environ.get("VULNTRIAGE_MODEL") or "gpt-4o-mini",
            base_url or os.environ.get("OPENAI_BASE_URL") or "https://api.openai.com/v1",
            os.environ.get("OPENAI_API_KEY", ""),
        )
    if kind == "ollama":
        return OpenAICompatibleProvider(
            model or os.environ.get("VULNTRIAGE_MODEL") or "qwen2.5-coder:7b",
            base_url or os.environ.get("OLLAMA_BASE_URL") or "http://localhost:11434/v1",
            label="ollama",
        )
    raise ValueError(f"unknown provider {kind!r} (expected anthropic, openai, ollama, heuristic)")
