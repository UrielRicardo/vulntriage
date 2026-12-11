"""Pull the code an LLM needs to judge a finding: the enclosing function, a window around the
flagged lines, and the file's imports. Line numbers are kept so the model can point a patch at
exact lines.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from .models import Finding

_FUNC_START = re.compile(
    r"^\s*(async\s+def|def|class|function|func|public|private|protected|static|fn|sub)\b"
    r"|^\s*(export\s+)?(async\s+)?function\b"
    r"|^\s*(const|let|var)\s+\w+\s*=\s*(async\s*)?\(.*\)\s*=>"
    r"|^\s*@\w+"  # decorators belong to the function below them
)
_IMPORT = re.compile(r"^\s*(import|from\s+\S+\s+import|require\(|using|#include|package)\b|=\s*require\(")
_TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|spec|specs|fixtures?|testdata|mocks?|examples?)/"
                        r"|(_test|\.test|\.spec|_spec)\.\w+$"
                        r"|(^|/)test_[^/]+$")

MAX_WINDOW = 80


@dataclass
class CodeContext:
    file: str
    exists: bool
    language: str
    is_test: bool
    imports: str  # numbered
    window: str  # numbered, with ">>" on flagged lines
    window_start: int
    window_end: int
    lines: list[str]  # whole file, for patch validation

    def line_range_ok(self, start: int, end: int) -> bool:
        return self.window_start <= start <= end <= self.window_end


_EXT_LANG = {".py": "python", ".js": "javascript", ".ts": "typescript", ".tsx": "typescript", ".jsx": "javascript",
             ".go": "go", ".java": "java", ".kt": "kotlin", ".rb": "ruby", ".php": "php", ".cs": "csharp",
             ".rs": "rust", ".c": "c", ".cpp": "cpp", ".tf": "terraform", ".yaml": "yaml", ".yml": "yaml",
             ".json": "json", ".txt": "text", ".toml": "toml", ".xml": "xml", ".sh": "shell"}


def is_test_path(path: str) -> bool:
    return bool(_TEST_PATH.search(path.replace("\\", "/").lower()))


def _number(lines: list[str], start: int, end: int, marked: range | None = None) -> str:
    out = []
    for n in range(start, end + 1):
        mark = ">>" if marked and n in marked else "  "
        out.append(f"{mark}{n:>5} | {lines[n - 1]}")
    return "\n".join(out)


def _safe_resolve(repo_root: Path, rel: str) -> Path | None:
    """Refuse paths that escape the repository (a crafted report must not read /etc/passwd)."""
    root = repo_root.resolve()
    candidate = (root / rel).resolve()
    try:
        candidate.relative_to(root)
    except ValueError:
        return None
    return candidate


def extract_context(finding: Finding, repo_root: Path, radius: int = 12) -> CodeContext:
    lang = _EXT_LANG.get(Path(finding.file).suffix.lower(), "text")
    path = _safe_resolve(repo_root, finding.file)
    if path is None or not path.is_file():
        snippet = finding.snippet or "(file not available in the checkout)"
        return CodeContext(finding.file, False, lang, is_test_path(finding.file), "", snippet,
                           finding.start_line, finding.end_line, [])

    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    n = len(lines)
    start_line = min(max(1, finding.start_line), max(n, 1))
    end_line = min(max(start_line, finding.end_line), max(n, 1))

    # Walk up to the enclosing function/class (bounded), so the model sees where input comes from.
    lo = max(1, start_line - radius)
    for i in range(start_line, max(0, start_line - MAX_WINDOW // 2), -1):
        if _FUNC_START.match(lines[i - 1]):
            lo = i
            # include decorators stacked above
            while lo > 1 and lines[lo - 2].strip().startswith("@"):
                lo -= 1
            break
    hi = min(n, end_line + radius)
    if hi - lo + 1 > MAX_WINDOW:
        lo = max(1, start_line - MAX_WINDOW // 2)
        hi = min(n, lo + MAX_WINDOW - 1)

    import_lines = [i for i in range(1, min(n, 60) + 1) if _IMPORT.search(lines[i - 1])]
    imports = "\n".join(f"  {i:>5} | {lines[i - 1]}" for i in import_lines[:25] if i < lo)

    return CodeContext(
        file=finding.file,
        exists=True,
        language=lang,
        is_test=is_test_path(finding.file),
        imports=imports,
        window=_number(lines, lo, hi, range(start_line, end_line + 1)),
        window_start=lo,
        window_end=hi,
        lines=lines,
    )
