import asyncio
import json
from types import SimpleNamespace

import httpx
import pytest

from vulntriage.context import extract_context
from vulntriage.models import SuggestedFix, Verdict
from vulntriage.parsers import load_report
from vulntriage.providers import AnthropicProvider, OpenAICompatibleProvider, ProviderError, verdict_schema
from vulntriage.triage import VerdictCache, run_triage, sanitize_fix

GOOD = {"exploitable": "yes", "priority": "critical", "confidence": "high", "summary": "SQLi on id.",
        "reasoning": "request.args flows into string-concatenated SQL.",
        "fix": {"start_line": 26, "end_line": 26,
                "replacement": '    cur.execute("SELECT name, price FROM products WHERE id = ?", (product_id,))',
                "explanation": "Parameterize the query."}}


def _sqli(example_sarif, example_repo):
    findings, _, _ = load_report(example_sarif, example_repo)
    return next(f for f in findings if f.start_line == 26)


def test_schema_is_closed_for_structured_outputs():
    schema = verdict_schema()
    assert schema["additionalProperties"] is False
    assert schema["$defs"]["SuggestedFix"]["additionalProperties"] is False
    assert set(schema["required"]) == set(schema["properties"])  # strict mode: everything required


def _openai(responses):
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        calls.append(body)
        content = responses[len(calls) - 1]
        return httpx.Response(200, json={"choices": [{"message": {"content": content}}]})

    return OpenAICompatibleProvider("m", "http://llm.test/v1", transport=httpx.MockTransport(handler)), calls


def test_openai_provider_sends_json_schema(example_sarif, example_repo):
    f = _sqli(example_sarif, example_repo)
    provider, calls = _openai([json.dumps(GOOD)])
    v = asyncio.run(provider.triage(f, extract_context(f, example_repo)))
    assert v.priority == "critical" and v.fix.start_line == 26
    fmt = calls[0]["response_format"]
    assert fmt["type"] == "json_schema" and fmt["json_schema"]["strict"] is True


def test_openai_provider_repairs_bad_json_once(example_sarif, example_repo):
    f = _sqli(example_sarif, example_repo)
    provider, calls = _openai(['{"priority": "urgent"}', "```json\n" + json.dumps(GOOD) + "\n```"])
    v = asyncio.run(provider.triage(f, extract_context(f, example_repo)))
    assert v.exploitable == "yes" and len(calls) == 2
    assert "does not match the schema" in calls[1]["messages"][-1]["content"]

    provider, _ = _openai(["nope", "still nope"])
    with pytest.raises(ProviderError, match="invalid structured output"):
        asyncio.run(provider.triage(f, extract_context(f, example_repo)))


def _anthropic(monkeypatch, message):
    pytest.importorskip("anthropic")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    provider = AnthropicProvider()
    sent = {}

    async def parse(**kwargs):
        sent.update(kwargs)
        return message

    provider._client = SimpleNamespace(beta=SimpleNamespace(messages=SimpleNamespace(parse=parse)))
    return provider, sent


def test_anthropic_provider_uses_parse_with_pydantic(monkeypatch, example_sarif, example_repo):
    f = _sqli(example_sarif, example_repo)
    msg = SimpleNamespace(stop_reason="end_turn", parsed_output=Verdict.model_validate(GOOD))
    provider, sent = _anthropic(monkeypatch, msg)
    v = asyncio.run(provider.triage(f, extract_context(f, example_repo)))
    assert v.priority == "critical"
    assert sent["output_format"] is Verdict and sent["model"] == "claude-opus-5-5" and sent["fallbacks"] == "default"


def test_anthropic_refusal_is_an_error(monkeypatch, example_sarif, example_repo):
    f = _sqli(example_sarif, example_repo)
    provider, _ = _anthropic(monkeypatch, SimpleNamespace(stop_reason="refusal", parsed_output=None))
    with pytest.raises(ProviderError, match="declined"):
        asyncio.run(provider.triage(f, extract_context(f, example_repo)))


def test_sanitize_fix_drops_out_of_window_and_noop_patches(example_sarif, example_repo):
    f = _sqli(example_sarif, example_repo)
    ctx = extract_context(f, example_repo)
    good = Verdict.model_validate(GOOD)
    assert sanitize_fix(good, ctx).fix is not None
    far = good.model_copy(update={"fix": SuggestedFix(start_line=1, end_line=2, replacement="x", explanation="e")})
    assert sanitize_fix(far, ctx).fix is None
    same = good.model_copy(update={"fix": good.fix.model_copy(update={"replacement": ctx.lines[25]})})
    assert sanitize_fix(same, ctx).fix is None


class CountingProvider:
    name = "counting"

    def __init__(self):
        self.calls = 0

    async def triage(self, finding, ctx):
        self.calls += 1
        return Verdict.model_validate({**GOOD, "fix": None})

    async def aclose(self):
        pass


def test_cache_avoids_second_call(tmp_path, example_sarif, example_repo):
    findings, _, _ = load_report(example_sarif, example_repo)
    cache_path = tmp_path / "cache.json"
    p1 = CountingProvider()
    asyncio.run(run_triage(findings, p1, example_repo, cache=VerdictCache(cache_path)))
    p2 = CountingProvider()
    results = asyncio.run(run_triage(findings, p2, example_repo, cache=VerdictCache(cache_path)))
    assert p1.calls == len(findings) and p2.calls == 0 and all(r.cached for r in results)
