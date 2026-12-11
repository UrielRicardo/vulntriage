from vulntriage.github import build_inline_comments, diff_lines
from vulntriage.models import Finding, SuggestedFix, TriageResult, Verdict
from vulntriage.output import MARKER, stats, to_markdown, to_sarif


def _result(line, priority, fix=None, file="app.py", run=0, idx=0):
    f = Finding(tool="t", rule_id="a.b.rule", message="m", severity="high", file=file, start_line=line,
                end_line=line, run_index=run, result_index=idx)
    v = Verdict(exploitable="yes" if priority != "false_positive" else "no", priority=priority, confidence="high",
                summary="s", reasoning="r", fix=fix)
    return TriageResult(f, v, "p")


def test_sarif_suppresses_false_positives_and_relevels():
    original = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "x"}}, "results": [{"level": "warning"},
                                                                                               {"level": "error"}]}]}
    results = [_result(1, "critical", idx=0), _result(2, "false_positive", idx=1)]
    out = to_sarif(original, results, "p", "sarif")
    r0, r1 = out["runs"][0]["results"]
    assert r0["level"] == "error" and r0["properties"]["vulntriage"]["priority"] == "critical"
    assert r1["suppressions"][0]["kind"] == "external" and "suppressions" not in original["runs"][0]["results"][1]


def test_markdown_and_stats():
    fix = SuggestedFix(start_line=1, end_line=1, replacement="safe()", explanation="e")
    results = [_result(1, "critical", fix), _result(2, "false_positive"), _result(3, "low")]
    s = stats(results)
    assert s["by_priority"]["false_positive"] == 1 and s["patches"] == 1 and s["false_positive_rate"] == 0.333
    md = to_markdown(results, "p", sources={"app.py": ["danger()"]})
    assert md.startswith(MARKER) and "1 false positives filtered" in md
    assert "-danger()" in md and "+safe()" in md


def test_diff_lines():
    patch = "@@ -1,3 +1,4 @@\n a\n+b\n c\n d\n@@ -20 +21,2 @@\n x\n+y"
    assert diff_lines(patch) == [range(1, 5), range(21, 23)]
    assert diff_lines("@@ -5,2 +4,0 @@\n-a\n-b") == []


def test_inline_comments_use_suggestions_only_inside_the_diff():
    fix = SuggestedFix(start_line=2, end_line=3, replacement="safe(a)\nsafe(b)", explanation="e")
    in_diff = _result(2, "high", fix)
    outside = _result(50, "high")
    fp = _result(2, "false_positive")
    other_file = _result(2, "critical", file="lib.py")
    comments = build_inline_comments([in_diff, outside, fp, other_file], {"app.py": [range(1, 10)]})
    assert len(comments) == 1
    c = comments[0]
    assert c["start_line"] == 2 and c["line"] == 3 and "```suggestion\nsafe(a)\nsafe(b)\n```" in c["body"]


def test_path_prefix_maps_to_repo_root():
    comments = build_inline_comments([_result(2, "high")], {"svc/app.py": [range(1, 10)]}, "svc/")
    assert comments[0]["path"] == "svc/app.py"


def test_fix_outside_hunk_falls_back_to_plain_comment():
    fix = SuggestedFix(start_line=40, end_line=40, replacement="x", explanation="e")
    [c] = build_inline_comments([_result(5, "high", fix)], {"app.py": [range(1, 10)]})
    assert c["line"] == 5 and "suggestion" not in c["body"]
