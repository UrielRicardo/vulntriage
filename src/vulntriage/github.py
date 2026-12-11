"""Pull request integration.

Posts one PR review per run:
- inline comments on findings whose lines are part of the PR diff, with GitHub ```suggestion```
  blocks for patches (one click "Commit suggestion");
- the full Markdown report as a single PR comment, updated in place on re-runs (no comment spam).

Uses only the token GitHub Actions provides (``GITHUB_TOKEN`` with ``pull-requests: write``).
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass

import httpx

from .models import TriageResult
from .output import MARKER, PRIORITY_ICON

_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", re.M)
MAX_INLINE = 30


class GitHubError(RuntimeError):
    pass


@dataclass
class PRContext:
    repo: str
    number: int
    head_sha: str
    token: str
    api: str = "https://api.github.com"

    @classmethod
    def from_env(cls, pr_number: int | None = None) -> PRContext:
        token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
        repo = os.environ.get("GITHUB_REPOSITORY")
        if not token or not repo:
            raise GitHubError("GITHUB_TOKEN and GITHUB_REPOSITORY must be set (run inside GitHub Actions)")
        event = {}
        if os.environ.get("GITHUB_EVENT_PATH") and os.path.isfile(os.environ["GITHUB_EVENT_PATH"]):
            with open(os.environ["GITHUB_EVENT_PATH"], encoding="utf-8") as fh:
                event = json.load(fh)
        pr = event.get("pull_request") or {}
        number = pr_number or pr.get("number")
        if not number:
            raise GitHubError("not a pull_request event; pass --pr NUMBER")
        head = (pr.get("head") or {}).get("sha") or os.environ.get("GITHUB_SHA", "")
        return cls(repo, int(number), head, token, os.environ.get("GITHUB_API_URL", "https://api.github.com"))


def diff_lines(patch: str) -> list[range]:
    """RIGHT-side line ranges covered by each hunk of a unified diff patch."""
    out = []
    for m in _HUNK.finditer(patch or ""):
        start, length = int(m.group(1)), int(m.group(2) or 1)
        if length:
            out.append(range(start, start + length))
    return out


def _in_one_hunk(hunks: list[range], start: int, end: int) -> bool:
    return any(start in h and end in h for h in hunks)


def build_inline_comments(results: list[TriageResult], changed: dict[str, list[range]],
                          path_prefix: str = "") -> list[dict]:
    """``path_prefix``: where --repo sits inside the git checkout (e.g. ``services/api/``)."""
    comments = []
    for r in results:
        path = path_prefix + r.finding.file
        if not r.is_actionable or path not in changed:
            continue
        v, f = r.verdict, r.finding
        hunks = changed[path]
        body = [f"{PRIORITY_ICON[v.priority]} **{v.priority.upper()}** · `{f.rule_id}` · exploitable: {v.exploitable}",
                "", v.summary, "", f"<details><summary>Analysis</summary>\n\n{v.reasoning}\n</details>"]
        fix = v.fix
        if fix and _in_one_hunk(hunks, fix.start_line, fix.end_line):
            body += ["", f"**Suggested fix:** {fix.explanation}", "", "```suggestion", fix.replacement, "```"]
            comment = {"path": path, "line": fix.end_line, "side": "RIGHT", "body": "\n".join(body)}
            if fix.start_line != fix.end_line:
                comment.update(start_line=fix.start_line, start_side="RIGHT")
        elif any(f.start_line in h for h in hunks):
            comment = {"path": path, "line": f.start_line, "side": "RIGHT", "body": "\n".join(body)}
        else:
            continue
        comments.append(comment)
        if len(comments) >= MAX_INLINE:
            break
    return comments


class GitHubClient:
    def __init__(self, pr: PRContext):
        self.pr = pr
        self.http = httpx.Client(base_url=pr.api, timeout=30, headers={
            "Authorization": f"Bearer {pr.token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        })

    def _check(self, resp: httpx.Response) -> httpx.Response:
        if resp.status_code >= 400:
            raise GitHubError(f"GitHub API {resp.request.method} {resp.request.url.path}: "
                              f"{resp.status_code} {resp.text[:300]}")
        return resp

    def changed_lines(self) -> dict[str, list[range]]:
        files: dict[str, list[range]] = {}
        page = 1
        while True:
            resp = self._check(self.http.get(f"/repos/{self.pr.repo}/pulls/{self.pr.number}/files",
                                             params={"per_page": 100, "page": page}))
            batch = resp.json()
            for f in batch:
                if f.get("status") != "removed":
                    files[f["filename"]] = diff_lines(f.get("patch", ""))
            if len(batch) < 100:
                return files
            page += 1

    def upsert_summary_comment(self, markdown: str) -> None:
        comments = self._check(self.http.get(f"/repos/{self.pr.repo}/issues/{self.pr.number}/comments",
                                             params={"per_page": 100})).json()
        mine = next((c for c in comments if MARKER in (c.get("body") or "")), None)
        if mine:
            self._check(self.http.patch(f"/repos/{self.pr.repo}/issues/comments/{mine['id']}", json={"body": markdown}))
        else:
            self._check(self.http.post(f"/repos/{self.pr.repo}/issues/{self.pr.number}/comments", json={"body": markdown}))

    def post_review(self, comments: list[dict]) -> None:
        if not comments:
            return
        payload = {"commit_id": self.pr.head_sha, "event": "COMMENT", "comments": comments,
                   "body": f"vulntriage: {len(comments)} finding(s) on lines changed in this PR."}
        self._check(self.http.post(f"/repos/{self.pr.repo}/pulls/{self.pr.number}/reviews", json=payload))


def publish(results: list[TriageResult], markdown: str, pr: PRContext, path_prefix: str = "") -> tuple[int, bool]:
    """Returns (inline comments posted, summary posted)."""
    gh = GitHubClient(pr)
    comments = build_inline_comments(results, gh.changed_lines(), path_prefix)
    gh.post_review(comments)
    gh.upsert_summary_comment(markdown)
    return len(comments), True
