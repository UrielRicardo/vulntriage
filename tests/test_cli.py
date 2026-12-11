import json

from vulntriage.cli import main


def test_end_to_end_heuristic(tmp_path, example_sarif, example_repo, monkeypatch):
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    out_json, out_md, out_sarif = tmp_path / "t.json", tmp_path / "t.md", tmp_path / "t.sarif"
    code = main(["triage", str(example_sarif), "--repo", str(example_repo), "-p", "heuristic", "--no-cache", "-q",
                 "--json", str(out_json), "--markdown", str(out_md), "--sarif", str(out_sarif)])
    assert code == 0

    doc = json.loads(out_json.read_text(encoding="utf-8"))
    by_line = {(r["file"], r["start_line"]): r["verdict"]["priority"] for r in doc["results"]}
    assert by_line[("app.py", 26)] == "critical"          # SQLi on request.args
    assert by_line[("app.py", 42)] == "critical"          # shell=True with user input
    assert by_line[("app.py", 34)] == "false_positive"    # parameterized query
    assert by_line[("app.py", 48)] == "false_positive"    # constant argv list
    assert by_line[("tests/test_app.py", 3)] == "false_positive"  # fake secret in a test
    assert doc["stats"]["false_positive_rate"] == 0.375

    ping = next(r for r in doc["results"] if r["start_line"] == 42)
    assert "instruct an AI reviewer" in ping["verdict"]["reasoning"]

    sarif = json.loads(out_sarif.read_text(encoding="utf-8"))
    suppressed = [r for r in sarif["runs"][0]["results"] if r.get("suppressions")]
    assert len(suppressed) == 3
    assert "Findings to fix" in out_md.read_text(encoding="utf-8")


def test_fail_on_and_step_summary(tmp_path, example_sarif, example_repo, monkeypatch):
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    args = ["triage", str(example_sarif), "--repo", str(example_repo), "-p", "heuristic", "--no-cache", "-q"]
    assert main(args + ["--fail-on", "critical"]) == 1
    assert "vulntriage report" in summary.read_text(encoding="utf-8")


def test_budget_skips_lowest_severity(tmp_path, example_sarif, example_repo):
    out = tmp_path / "t.json"
    main(["triage", str(example_sarif), "--repo", str(example_repo), "-p", "heuristic", "--no-cache", "-q",
          "--max-findings", "3", "--json", str(out)])
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert doc["stats"]["triaged"] == 3 and doc["stats"]["skipped"] == 5


def test_github_review_without_env_fails_cleanly(example_sarif, example_repo, monkeypatch):
    for var in ("GITHUB_TOKEN", "GH_TOKEN", "GITHUB_REPOSITORY", "GITHUB_STEP_SUMMARY"):
        monkeypatch.delenv(var, raising=False)
    args = ["triage", str(example_sarif), "--repo", str(example_repo), "-p", "heuristic", "--no-cache", "-q",
            "--github-review"]
    assert main(args) == 2
