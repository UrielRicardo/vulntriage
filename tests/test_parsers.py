import json

import pytest

from vulntriage.parsers import ReportError, dedupe, load_report, parse_sarif


def test_example_sarif(example_sarif, example_repo):
    findings, raw, fmt = load_report(example_sarif, example_repo)
    assert fmt == "sarif" and len(findings) == 8
    sqli = next(f for f in findings if f.start_line == 26)
    assert sqli.tool == "Semgrep OSS" and sqli.severity == "high" and sqli.cwe == ["CWE-89"]
    assert {f.file for f in findings} == {"app.py", "tests/test_app.py"}


def test_security_severity_and_rule_index():
    data = {"runs": [{"tool": {"driver": {"name": "CodeQL", "rules": [
        {"id": "py/sql-injection", "properties": {"security-severity": "9.8", "tags": ["external/cwe/cwe-089"]}}]}},
        "results": [{"ruleIndex": 0, "message": {"text": "m"}, "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": "file:///C:/repo/src/a.py"}, "region": {"startLine": 3}}}]}]}]}
    [f] = parse_sarif(data)
    assert f.rule_id == "py/sql-injection" and f.severity == "critical"
    assert f.file == "C:/repo/src/a.py" and f.end_line == 3


def test_semgrep_json(tmp_path):
    report = {"results": [{"check_id": "x.y.z", "path": "./src/b.py", "start": {"line": 5}, "end": {"line": 6},
                           "extra": {"message": "bad", "severity": "ERROR", "lines": "requires login",
                                     "metadata": {"cwe": ["CWE-78: OS Command Injection"]}}}]}
    p = tmp_path / "r.json"
    p.write_text(json.dumps(report))
    [f], _, fmt = load_report(p)
    assert fmt == "semgrep-json" and f.file == "src/b.py" and f.severity == "high" and f.snippet == ""
    assert f.cwe == ["CWE-78"]


def test_bad_reports(tmp_path):
    p = tmp_path / "x.json"
    p.write_text("[1, 2]")
    with pytest.raises(ReportError):
        load_report(p)
    p.write_text('{"foo": 1}')
    with pytest.raises(ReportError, match="unrecognized"):
        load_report(p)


def test_dedupe(example_sarif):
    findings, _, _ = load_report(example_sarif)
    assert len(dedupe(findings + findings)) == len(findings)
