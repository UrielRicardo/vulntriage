# vulntriage

[![CI](https://github.com/UrielRicardo/vulntriage/actions/workflows/ci.yml/badge.svg)](https://github.com/UrielRicardo/vulntriage/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%E2%80%933.13-blue)
![SARIF](https://img.shields.io/badge/SARIF-2.1.0-orange)
![License](https://img.shields.io/badge/license-MIT-green)

**AI triage for SAST findings in CI/CD.** vulntriage reads the SARIF (or Semgrep JSON) report your scanner already
produces, pulls the relevant code from the repository, and asks an LLM, through **Pydantic structured outputs**,
whether each finding is actually exploitable in context. It then posts the result on the pull request:
a priority, a short technical explanation and, when it makes sense, a **one-click patch suggestion**.

> 🇧🇷 [Leia em português](README.pt-BR.md)

```
Semgrep / CodeQL / Trivy / Bandit ──► SARIF ──► vulntriage ──► PR review with suggestion patches
                                                    │          job summary (Markdown)
                                     code context ──┤          annotated SARIF (false positives suppressed)
                                  (enclosing func,  │          JSON
                                   imports, tests?) └─► LLM: Claude · OpenAI-compatible · Ollama · offline heuristic
```

## Why

Scanners are tuned for recall. On a real codebase that means dozens of findings per PR, most of them unreachable,
already sanitized, in test code, or just a pattern that looks dangerous (`subprocess.run(["uptime"])`). Teams stop
reading the alerts. vulntriage does the first pass a security engineer would do and keeps only what matters.

## Features

- **Any SARIF 2.1.0 producer** (Semgrep, CodeQL, Trivy, Bandit, Checkov, ...) plus native Semgrep JSON. Severity comes
  from `security-severity` when present, CWE from rule tags.
- **Real code context**: the enclosing function (decorators included), file imports, whether the path is test code.
  Paths in the report are confined to the repository (`../../etc/passwd` in a malicious report is refused).
- **Structured verdicts** validated by Pydantic: `exploitable` (yes/no/uncertain), `priority`
  (critical/high/medium/low/false_positive), `confidence`, `summary`, `reasoning`, optional `fix`.
  Run `vulntriage schema` to see the JSON schema the model must follow.
- **Patches that apply**: a fix is a line range plus replacement. It is dropped if it touches lines outside the code
  the model was shown, if it is a no-op, or if the finding is a false positive.
- **Pull request integration**: inline review comments with GitHub ```` ```suggestion ```` blocks on changed lines,
  plus one summary comment that is updated in place on every push (no comment spam).
- **Annotated SARIF**: every original result is kept, the verdict is added under `properties.vulntriage`, and false
  positives get a SARIF `suppressions` entry, so they disappear from GitHub code scanning without losing evidence.
- **Providers**: Anthropic (`claude-opus-5-5` by default), any OpenAI-compatible API, **Ollama** for local models,
  and an offline heuristic provider (no API, no cost) for CI demos and air-gapped runs.
- **Cost controls**: `--max-findings` budget (highest severity first), `--min-severity`, deduplication, and a verdict
  cache keyed by rule + code, so unchanged findings are never re-triaged.
- **Prompt injection resistant**: code and scanner text are wrapped in random `UNTRUSTED_<hex>` delimiters and the
  model is told to treat them as data. The demo app contains a comment that tries to talk the reviewer into marking
  a command injection as safe.

## Quick start

```bash
pip install "vulntriage[anthropic] @ git+https://github.com/UrielRicardo/vulntriage"

# offline, no API key: try it on the bundled demo app (from a clone of this repo)
vulntriage triage examples/semgrep.sarif --repo examples/demo-app -p heuristic --markdown report.md

# with Claude
export ANTHROPIC_API_KEY=...
vulntriage triage semgrep.sarif --json out.json --sarif triaged.sarif --fail-on critical

# with a local model through Ollama
ollama pull qwen2.5-coder:7b
vulntriage triage semgrep.sarif -p ollama -m qwen2.5-coder:7b
```

Output of the offline heuristic provider on the demo app (8 Semgrep findings):

```
[*] critical=4 high=0 medium=1 low=0 false_positive=3 errors=0 patches=0
```

| Finding | Verdict | Why |
|---|---|---|
| SQL built with `+` from `request.args` | 🔴 critical | user input reaches the sink |
| `shell=True` with `request.args` | 🔴 critical | user input reaches the sink; also flags the comment that tries to instruct the AI reviewer |
| `render_template_string` with concatenation | 🔴 critical | SSTI / XSS from user input |
| `send_file(os.path.join(...))` | 🔴 critical | path traversal |
| Hardcoded `SECRET_KEY` | 🟡 medium | kept at scanner severity |
| Parameterized query `execute(sql, (term,))` | ⚪ false positive | safe API on the flagged line |
| `subprocess.run(["uptime"])` | ⚪ false positive | constant argument list, no shell |
| Password in `tests/test_app.py` | ⚪ false positive | test fixture |

An LLM provider adds the real analysis and patches. Illustrative example of the PR inline comment it produces
(shows the format, not a recorded run):

````markdown
🔴 **CRITICAL** · `formatted-sql-query` · exploitable: yes

`id` from the query string is concatenated into the SQL statement; `/product?id=1 OR 1=1` dumps the table.

**Suggested fix:** Use a bound parameter.
```suggestion
    cur.execute("SELECT name, price FROM products WHERE id = ?", (product_id,))
```
````

## GitHub Actions

```yaml
permissions:
  contents: read
  pull-requests: write
  security-events: write

steps:
  - uses: actions/checkout@v5
  - run: pip install semgrep && semgrep scan --config auto --sarif --output semgrep.sarif || true
  - uses: UrielRicardo/vulntriage@v1
    env:
      ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
    with:
      report: semgrep.sarif
      fail-on: critical
  - uses: github/codeql-action/upload-sarif@v4
    with:
      sarif_file: vulntriage.sarif
```

Full example: [`examples/workflow.yml`](examples/workflow.yml). This repository's own CI runs a real Semgrep scan on
the demo app and triages it with the action ([`ci.yml`](.github/workflows/ci.yml)).

| Input | Default | |
|---|---|---|
| `report` | (required) | SARIF or Semgrep JSON |
| `provider` | `anthropic` | `anthropic`, `openai`, `ollama`, `heuristic` |
| `model`, `base-url` | provider default | e.g. `gpt-4o-mini`, `http://ollama:11434/v1` |
| `repo-path` | `.` | where report paths are rooted |
| `max-findings` | `50` | cost cap |
| `min-severity` | `low` | skip findings below |
| `fail-on` | (never) | fail the job at/above this priority |
| `comment-on-pr` | `true` | inline review + summary comment |
| `sarif-output`, `json-output` | `vulntriage.sarif`, `vulntriage.json` | |

## CLI

```
vulntriage triage REPORT [--repo .] [-p anthropic|openai|ollama|heuristic] [-m MODEL] [--base-url URL]
                         [-c 4] [--min-severity low] [--max-findings 50] [--cache FILE | --no-cache]
                         [--json F] [--markdown F] [--sarif F] [--github-review [--pr N]]
                         [--fail-on critical|high|medium|low] [-q]
vulntriage schema
```

Environment: `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `OPENAI_BASE_URL`, `OLLAMA_BASE_URL`, `VULNTRIAGE_MODEL`,
`VULNTRIAGE_PROVIDER`. Exit codes: `0` ok, `1` `--fail-on` threshold hit, `2` usage / report / provider error.

## How it works

1. **Parse** the report into findings (rule, CWE, severity, location), deduplicate, sort by severity, apply budget.
2. **Extract context**: walk up from the flagged line to the enclosing function or class (max 80 lines), number the
   lines, mark the flagged ones with `>>`, collect imports, detect test paths.
3. **Ask the model** with a system prompt that defines the priorities and the patch rules, and a user prompt that
   wraps every untrusted piece in random delimiters. The answer must match the `Verdict` Pydantic model
   (Anthropic: `messages.parse(output_format=Verdict)`; OpenAI/Ollama: `response_format` JSON schema, strict, with
   one repair round if validation fails).
4. **Sanitize** the fix, cache the verdict, and render JSON / Markdown / SARIF / PR review.

## Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
ruff check . && pytest -q
```

Tests mock both LLM providers (Anthropic client and an `httpx.MockTransport` for OpenAI/Ollama), so they run offline.

## Limitations

- An LLM verdict is an opinion, not a proof. Treat `false_positive` with `confidence: low` as "look again".
- The context window is one function. Cross-file data flow (a sanitizer in another module) can be missed; the model
  is told to answer `uncertain` in that case instead of guessing.
- Inline suggestions only appear on lines that are part of the PR diff (a GitHub API rule). Everything else goes into
  the summary comment.

> ⚠️ `examples/demo-app` is deliberately vulnerable. Do not deploy it.

## License

MIT
