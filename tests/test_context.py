from vulntriage.context import extract_context, is_test_path
from vulntriage.models import Finding
from vulntriage.prompt import build_user_prompt


def _f(file="app.py", line=26):
    return Finding(tool="t", rule_id="r", message="m", severity="high", file=file, start_line=line, end_line=line)


def test_window_starts_at_enclosing_function_with_decorator(example_repo):
    ctx = extract_context(_f(line=26), example_repo)
    assert ctx.exists and ctx.language == "python" and not ctx.is_test
    first = ctx.window.splitlines()[0]
    assert '@app.route("/product")' in first
    assert ">>   26 |" in ctx.window
    assert "import subprocess" in ctx.imports


def test_path_traversal_in_report_is_refused(example_repo):
    ctx = extract_context(_f(file="../../../../etc/passwd", line=1), example_repo)
    assert not ctx.exists and ctx.lines == []


def test_missing_file_falls_back_to_snippet(example_repo):
    f = _f(file="nope.py")
    f.snippet = "eval(x)"
    ctx = extract_context(f, example_repo)
    assert not ctx.exists and ctx.window == "eval(x)"


def test_is_test_path():
    assert is_test_path("tests/test_app.py") and is_test_path("src/foo.spec.ts") and is_test_path("pkg/a_test.go")
    assert not is_test_path("src/attestation.py") and not is_test_path("app.py")


def test_prompt_uses_random_delimiters(example_repo):
    ctx = extract_context(_f(line=42), example_repo)
    p1, p2 = build_user_prompt(_f(line=42), ctx), build_user_prompt(_f(line=42), ctx)
    tag = p1.split('kind="scanner_message"')[0].rsplit("<", 1)[1].strip()
    assert tag.startswith("UNTRUSTED_") and tag not in p2
    assert "AI reviewer" in p1  # the injection attempt is passed as data, inside the delimiters
