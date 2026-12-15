import argparse
import csv
import fnmatch
import hashlib
import io
import json
import logging
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple

try:
    import pathspec
except ImportError:
    pathspec = None

try:
    import tiktoken
except ImportError:
    tiktoken = None

APP_NAME = "ZipCode"
APP_VERSION = "6.6.0-prism"
AUTHOR_NAME = "Adnaan Shah"
AUTHOR_EMAIL = "adnaan.shah.dev@gmail.com"
AUTHOR_GITHUB = "adnaanzshah"
AUTHOR_LINKEDIN = "adnaanzshah"
END_SIGNAL = "~PKT_END"
MANIFEST_FILENAME = ".zipcode_manifest.json"
SESSION_FILENAME = ".zipcode_session.json"
MAX_STICKY_USECASE_RUNS = 5

USECASE_CATALOG: Dict[str, Dict[str, str]] = {
    "full-audit": {
        "id": "1",
        "key": "full-audit",
        "title": "Full Codebase Audit & Refactor",
        "desc": "Full code bodies, stripped comments, packed lines, complete context",
    },
    "architecture": {
        "id": "2",
        "key": "architecture",
        "title": "Architecture & System Map",
        "desc": "Signatures & structure first for rapid system comprehension",
    },
    "bug-hunt": {
        "id": "3",
        "key": "bug-hunt",
        "title": "Bug Hunt & Targeted Fix",
        "desc": "Focus-ranked files with full implementation bodies",
    },
    "data-science": {
        "id": "4",
        "key": "data-science",
        "title": "Data & Notebook Inspection",
        "desc": "Smart schema + sample extraction for CSV/TSV/JSONL/IPYNB",
    },
    "fast-context": {
        "id": "5",
        "key": "fast-context",
        "title": "Ultra-Compact Context Budget",
        "desc": "Tight token budget (~4k/pkt) + aggressive line & skeleton packing",
    },
    "custom": {
        "id": "6",
        "key": "custom",
        "title": "Custom / Manual Flags",
        "desc": "Honor exact CLI flags without preset overrides",
    },
}

USECASE_BY_ID: Dict[str, str] = {v["id"]: k for k, v in USECASE_CATALOG.items()}

PROTECTED_SYSTEM_PATHS = {
    "/",
    "c:\\",
    "d:\\",
    "e:\\",
    "f:\\",
    "c:/",
    "d:/",
    "e:/",
    "f:/",
    "c:\\windows",
    "c:\\windows\\system32",
    "c:\\windows\\syswow64",
    "c:\\program files",
    "c:\\program files (x86)",
    "c:\\programdata",
    "c:\\users",
    "/bin",
    "/sbin",
    "/usr",
    "/etc",
    "/var",
    "/dev",
    "/proc",
    "/sys",
    "/boot",
    "/root",
    "/home",
}

DEFAULT_HARD_IGNORES = {
    ".git",
    ".hg",
    ".svn",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "dist",
    "build",
    ".next",
    ".nuxt",
    "target",
    ".idea",
    ".vscode",
    "inputs",
    "outputs",
    "data_packets",
    "prompt_box",
    "prompt_out",
    "prompt_restored",
    "restored",
}

FONT_EXTENSIONS = {
    ".ttf",
    ".otf",
    ".woff",
    ".woff2",
    ".eot",
    ".pfb",
    ".pfm",
    ".afm",
    ".fon",
}

BINARY_EXTENSIONS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".ico",
    ".bmp",
    ".tiff",
    ".mp4",
    ".mkv",
    ".avi",
    ".mov",
    ".mp3",
    ".wav",
    ".flac",
    ".ogg",
    ".zip",
    ".tar",
    ".gz",
    ".bz2",
    ".7z",
    ".rar",
    ".exe",
    ".dll",
    ".so",
    ".dylib",
    ".bin",
    ".pt",
    ".pth",
    ".onnx",
    ".safetensors",
    ".pkl",
    ".pickle",
    ".db",
    ".sqlite",
    ".sqlite3",
    ".pdf",
} | FONT_EXTENSIONS

LOCKFILE_NAMES = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "Cargo.lock",
    "uv.lock",
    "composer.lock",
    "Gemfile.lock",
}

SMART_DATA_EXTENSIONS = {".csv", ".tsv", ".jsonl", ".ipynb"}

SECRET_FILENAME_PATTERNS = [
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "id_rsa*",
    "id_dsa*",
    "id_ecdsa*",
    "id_ed25519*",
    "*credentials*.json",
    "*secrets*.json",
    ".npmrc",
    ".pypirc",
]

SECRET_CONTENT_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub Token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b")),
    ("OpenAI / Anthropic Key", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b")),
    ("Slack Token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("Private Key Block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    (
        "Bearer / Password Assignment",
        re.compile(
            r"(?i)\b(?:api_key|apikey|secret_key|client_secret|password|passwd|auth_token)\b\s*[:=]\s*['\"][^'\"]{8,}['\"]"
        ),
    ),
]

COMMENT_STYLES: Dict[str, Tuple[List[str], List[Tuple[str, str]]]] = {
    ".py": (["#"], []),
    ".sh": (["#"], []),
    ".bash": (["#"], []),
    ".zsh": (["#"], []),
    ".ps1": (["#"], [("<#", "#>")]),
    ".yaml": (["#"], []),
    ".yml": (["#"], []),
    ".toml": (["#"], []),
    ".ini": (["#", ";"], []),
    ".cfg": (["#", ";"], []),
    ".conf": (["#"], []),
    ".c": (["//"], [("/*", "*/")]),
    ".h": (["//"], [("/*", "*/")]),
    ".cpp": (["//"], [("/*", "*/")]),
    ".cc": (["//"], [("/*", "*/")]),
    ".cxx": (["//"], [("/*", "*/")]),
    ".hpp": (["//"], [("/*", "*/")]),
    ".js": (["//"], [("/*", "*/")]),
    ".jsx": (["//"], [("/*", "*/")]),
    ".ts": (["//"], [("/*", "*/")]),
    ".tsx": (["//"], [("/*", "*/")]),
    ".java": (["//"], [("/*", "*/")]),
    ".go": (["//"], [("/*", "*/")]),
    ".rs": (["//"], [("/*", "*/")]),
    ".cs": (["//"], [("/*", "*/")]),
    ".php": (["//", "#"], [("/*", "*/")]),
    ".css": ([], [("/*", "*/")]),
    ".scss": (["//"], [("/*", "*/")]),
    ".sql": (["--"], [("/*", "*/")]),
    ".lua": (["--"], [("--[[", "]]")]),
    ".html": ([], [("<!--", "-->")]),
    ".xml": ([], [("<!--", "-->")]),
}

SIGNATURE_LINE_PATTERNS: Dict[str, re.Pattern[str]] = {
    ".py": re.compile(
        r"^\s*(?:async\s+def |def |class |@[\w.]+|from\s+\S+\s+import\s+|import\s+)"
    ),
    ".js": re.compile(
        r"^\s*(?:export\s+)?(?:async\s+function |function |class |const\s+\w+\s*=\s*(?:async\s*)?\([^)]*\)\s*=>|import\s+)"
    ),
    ".jsx": re.compile(
        r"^\s*(?:export\s+)?(?:async\s+function |function |class |const\s+\w+\s*=\s*(?:async\s*)?\([^)]*\)\s*=>|import\s+)"
    ),
    ".ts": re.compile(
        r"^\s*(?:export\s+)?(?:declare\s+)?(?:async\s+function |function |class |interface |type |enum |const\s+\w+\s*[:=]|import\s+)"
    ),
    ".tsx": re.compile(
        r"^\s*(?:export\s+)?(?:declare\s+)?(?:async\s+function |function |class |interface |type |enum |const\s+\w+\s*[:=]|import\s+)"
    ),
    ".java": re.compile(
        r"^\s*(?:public|private|protected|static|final|abstract|\s)*(?:class|interface|enum|record)\s+\w+|^\s*(?:public|private|protected)\s+(?:static\s+)?[\w<>[\], ?]+\s+\w+\s*\("
    ),
    ".go": re.compile(
        r"^\s*(?:package |import |func\s+(?:\([^)]+\)\s*)?\w+|type\s+\w+\s+(?:struct|interface)\b)"
    ),
    ".rs": re.compile(
        r"^\s*(?:pub\s+)?(?:async\s+)?(?:fn |struct |enum |trait |impl\b|mod |type |use )"
    ),
    ".c": re.compile(
        r"^\s*(?:#include|#define|typedef\b|struct\s+\w+\s*\{|[\w*\s]+\s+\w+\s*\([^;]*\)\s*\{?)"
    ),
    ".h": re.compile(
        r"^\s*(?:#include|#define|typedef\b|struct\s+\w+|[\w*\s]+\s+\w+\s*\([^;]*\)\s*[;{])"
    ),
    ".cpp": re.compile(
        r"^\s*(?:#include|#define|namespace |template\s*<|class |struct |[\w:*&<>\s]+\s+\w+\s*\([^;]*\)\s*(?:const\s*)?\{?)"
    ),
    ".hpp": re.compile(
        r"^\s*(?:#include|#define|namespace |template\s*<|class |struct |[\w:*&<>\s]+\s+\w+\s*\([^;]*\)\s*(?:const\s*)?\{?)"
    ),
    ".cs": re.compile(
        r"^\s*(?:namespace |using |(?:public|private|internal|protected|static|sealed|abstract|partial)\s+)*(?:class|interface|struct|enum|record)\b|^\s*(?:public|private|internal|protected)\s+(?:static\s+|async\s+|virtual\s+|override\s+)*[\w<>[\], ?]+\s+\w+\s*\("
    ),
}


class TerminalUI:
    """Modern terminal renderer with automatic TTY/NO_COLOR detection."""

    def __init__(self, quiet: bool = False) -> None:
        self.quiet = quiet
        self.color = (
            sys.stdout.isatty()
            and os.environ.get("NO_COLOR") is None
            and os.environ.get("TERM", "").lower() != "dumb"
        )

    def _s(self, code: str, text: str) -> str:
        if not self.color:
            return text
        return f"\033[{code}m{text}\033[0m"

    def cyan(self, text: str) -> str:
        return self._s("1;36", text)

    def violet(self, text: str) -> str:
        return self._s("1;35", text)

    def green(self, text: str) -> str:
        return self._s("1;32", text)

    def amber(self, text: str) -> str:
        return self._s("1;33", text)

    def dim(self, text: str) -> str:
        return self._s("2", text)

    def print_banner(self, subtitle: str) -> None:
        if self.quiet:
            return
        w = 66
        top = "╭" + "─" * (w - 2) + "╮"
        bot = "╰" + "─" * (w - 2) + "╯"
        title_line = f"  {APP_NAME} v{APP_VERSION}  ·  {subtitle}"
        print(self.cyan(top))
        print(self.cyan("│") + self.violet(title_line.ljust(w - 2)) + self.cyan("│"))
        print(self.cyan(bot))

    def print_section(self, title: str) -> None:
        if self.quiet:
            return
        print(f"\n{self.cyan('▸')} {self.violet(title)}")
        print(self.dim("  " + "─" * 60))

    def print_kv(self, key: str, value: str) -> None:
        if self.quiet:
            return
        print(f"  {self.dim(key.ljust(22))} {self.green(value)}")


def normalize_usecase(raw: Optional[str]) -> Optional[str]:
    if not raw:
        return None
    val = raw.strip().lower().replace("_", "-")
    if val in USECASE_BY_ID:
        return USECASE_BY_ID[val]
    if val in USECASE_CATALOG:
        return val
    aliases = {
        "audit": "full-audit",
        "full": "full-audit",
        "arch": "architecture",
        "map": "architecture",
        "bug": "bug-hunt",
        "debug": "bug-hunt",
        "fix": "bug-hunt",
        "data": "data-science",
        "notebook": "data-science",
        "csv": "data-science",
        "fast": "fast-context",
        "compact": "fast-context",
        "manual": "custom",
    }
    return aliases.get(val)


def load_usecase_session(session_path: Path) -> Dict[str, object]:
    if not session_path.is_file():
        return {}
    try:
        data = json.loads(session_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_usecase_session(
    session_path: Path, usecase_key: str, remaining_runs: int
) -> None:
    session_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "active_usecase": usecase_key,
        "remaining_runs": max(0, remaining_runs),
        "max_sticky_runs": MAX_STICKY_USECASE_RUNS,
        "updated_at": datetime.now().isoformat(timespec="seconds"),
    }
    session_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def prompt_usecase_switch(ui: TerminalUI) -> str:
    """Interactive switch-case prompt when no CLI flag or active 5-run session applies."""
    ui.print_banner("DYNAMIC USE-CASE SELECTOR")
    print(f"\n  {ui.amber('Select a workflow use case (applies for up to 5 runs):')}\n")
    for key in [
        "full-audit",
        "architecture",
        "bug-hunt",
        "data-science",
        "fast-context",
        "custom",
    ]:
        meta = USECASE_CATALOG[key]
        print(
            f"   {ui.cyan('[' + meta['id'] + ']')} {ui.violet(meta['title'].ljust(30))} "
            f"{ui.dim('— ' + meta['desc'])}"
        )

    default_key = "full-audit"
    if not sys.stdin or not sys.stdin.isatty():
        print(f"\n  {ui.dim('Non-interactive terminal detected; defaulting to full-audit.')}")
        return default_key

    while True:
        try:
            choice = input(f"\n  {ui.green('Switch choice [1-6 or name, Enter=1]:')} ").strip()
        except EOFError:
            return default_key
        if not choice:
            return default_key
        matched = normalize_usecase(choice)
        if matched:
            return matched
        print(f"  {ui.amber('Invalid selection. Choose 1-6 or a use-case name.')}")


def resolve_effective_usecase(
    args: argparse.Namespace, session_path: Path, ui: TerminalUI
) -> Tuple[str, str]:
    explicit_uc = normalize_usecase(args.usecase)
    if args.usecase and not explicit_uc:
        print(
            f"[✗] Unknown --usecase '{args.usecase}'. Valid options: {', '.join(USECASE_CATALOG.keys())} or 1-6.",
            file=sys.stderr,
        )
        sys.exit(1)

    session = load_usecase_session(session_path)
    saved_uc = normalize_usecase(str(session.get("active_usecase", "")))
    saved_rem = int(session.get("remaining_runs", 0) or 0)

    if explicit_uc:
        save_usecase_session(session_path, explicit_uc, MAX_STICKY_USECASE_RUNS - 1)
        return explicit_uc, f"flag --usecase (run 1/{MAX_STICKY_USECASE_RUNS} sticky)"

    if not args.switch_usecase and saved_uc and saved_rem > 0:
        run_num = (MAX_STICKY_USECASE_RUNS - saved_rem) + 1
        save_usecase_session(session_path, saved_uc, saved_rem - 1)
        return saved_uc, f"sticky session (run {run_num}/{MAX_STICKY_USECASE_RUNS})"

    chosen = prompt_usecase_switch(ui)
    save_usecase_session(session_path, chosen, MAX_STICKY_USECASE_RUNS - 1)
    reason = "switch-case prompt" if args.switch_usecase else "initial switch-case (run 1/5 sticky)"
    return chosen, reason


def apply_usecase_to_args(args: argparse.Namespace, usecase_key: str) -> None:
    """Switch-case dispatcher tailoring packing parameters to the active use case."""
    match usecase_key:
        case "full-audit":
            if not args.skeleton and args.auto_skeleton_chars == 60000:
                args.auto_skeleton_chars = 0
        case "architecture":
            if not getattr(args, "_explicit_skeleton", False):
                args.skeleton = True
        case "bug-hunt":
            if not args.skeleton and args.auto_skeleton_chars == 60000:
                args.auto_skeleton_chars = 0
            if not args.focus and sys.stdin and sys.stdin.isatty():
                try:
                    q = input("  Focus file or symbol name (Enter for all): ").strip()
                    if q:
                        args.focus = q
                except EOFError:
                    pass
        case "data-science":
            args.smart_data = True
        case "fast-context":
            if args.target_tokens is None:
                args.target_tokens = 4000
                args.max_chars = max(2000, args.target_tokens * 4)
                args.max_lines = max(80, args.target_tokens // 12)
        case "custom":
            pass
        case _:
            pass


def est_chars(n: int) -> int:
    return 0 if n <= 0 else max(1, (n + 3) // 4)


def estimate_tokens(text: str, encoding_name: str = "auto") -> int:
    if not text:
        return 0
    if encoding_name != "none" and tiktoken is not None:
        try:
            enc = (
                tiktoken.get_encoding("o200k_base")
                if encoding_name == "auto"
                else tiktoken.get_encoding(encoding_name)
            )
            return len(enc.encode(text))
        except Exception:
            pass
    return est_chars(len(text))


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def extract_code_skeleton(content: str, ext: str) -> str:
    ext_l = ext.lower()
    pat = SIGNATURE_LINE_PATTERNS.get(ext_l)
    lines = content.splitlines()
    if not pat:
        return "\n".join(lines[:40]) + (
            "\n# ... (truncated skeleton)" if len(lines) > 40 else ""
        )

    kept: List[str] = [f"# [SKELETON {ext_l} — {len(lines)} src lines]"]
    for idx, line in enumerate(lines, start=1):
        if pat.match(line):
            kept.append(f"L{idx}: {line.rstrip()}")
    if len(kept) == 1:
        return "\n".join(lines[:30])
    return "\n".join(kept)


def summarize_smart_data(rel_path: str, content: str, sample_rows: int = 5) -> str:
    ext = Path(rel_path).suffix.lower()
    if ext in {".csv", ".tsv"}:
        delim = "\t" if ext == ".tsv" else ","
        reader = csv.reader(io.StringIO(content), delimiter=delim)
        rows = list(reader)
        if not rows:
            return f"# [SMART-DATA {rel_path}: empty table]"
        headers = rows[0]
        data_rows = rows[1:]
        out = [
            f"# [SMART-DATA {rel_path}: {len(data_rows)} rows x {len(headers)} cols]",
            f"# Columns: {', '.join(str(h) for h in headers)}",
        ]
        for r in data_rows[:sample_rows]:
            out.append("# Sample: " + " | ".join(str(c)[:60] for c in r))
        if len(data_rows) > sample_rows:
            out.append(f"# ... ({len(data_rows) - sample_rows} more rows omitted)")
        return "\n".join(out)

    if ext == ".jsonl":
        lines = [ln for ln in content.splitlines() if ln.strip()]
        keys_seen: List[str] = []
        seen_set: Set[str] = set()
        samples: List[str] = []
        for ln in lines[: max(20, sample_rows)]:
            try:
                obj = json.loads(ln)
                if isinstance(obj, dict):
                    for k in obj.keys():
                        if k not in seen_set:
                            seen_set.add(k)
                            keys_seen.append(str(k))
                samples.append(ln[:140])
            except ValueError:
                samples.append(ln[:140])
        out = [
            f"# [SMART-DATA {rel_path}: {len(lines)} JSONL record(s)]",
            f"# Keys: {', '.join(keys_seen[:25])}"
            if keys_seen
            else "# Keys: (non-object records)",
        ]
        for s in samples[:sample_rows]:
            out.append(f"# Sample: {s}")
        return "\n".join(out)

    if ext == ".ipynb":
        try:
            nb = json.loads(content)
            cells = nb.get("cells", []) if isinstance(nb, dict) else []
            out = [
                f"# [SMART-DATA {rel_path}: Jupyter notebook with {len(cells)} cell(s)]"
            ]
            for idx, cell in enumerate(cells[:15], start=1):
                ctype = cell.get("cell_type", "unknown")
                src_lines = cell.get("source", [])
                src_txt = (
                    "".join(src_lines) if isinstance(src_lines, list) else str(src_lines)
                )
                first_line = next(
                    (l.strip() for l in src_txt.splitlines() if l.strip()), ""
                )
                out.append(f"# Cell {idx} [{ctype}]: {first_line[:110]}")
            if len(cells) > 15:
                out.append(f"# ... ({len(cells) - 15} more cells omitted)")
            return "\n".join(out)
        except ValueError:
            pass

    return content


def compute_focus_scores(
    items: List[Tuple[int, str, str, str]], focus_query: Optional[str]
) -> Dict[str, int]:
    if not focus_query or not focus_query.strip():
        return {}
    q = focus_query.strip().lower()
    q_stem = Path(q).stem.lower()
    scores: Dict[str, int] = {rp: 0 for _, _, rp, _ in items}
    for _, _, rp, content in items:
        rp_l = rp.lower()
        if q in rp_l or (q_stem and q_stem == Path(rp_l).stem):
            scores[rp] += 100
        elif q_stem and q_stem in rp_l:
            scores[rp] += 40
        if q in content.lower():
            scores[rp] += 25
    return scores


@dataclass
class ZipCodeReport:
    usecase_key: str = "full-audit"
    included_files: List[str] = field(default_factory=list)
    excluded_entries: List[Tuple[str, str]] = field(default_factory=list)
    unchanged_delta_files: List[str] = field(default_factory=list)
    auto_skeleton_files: List[str] = field(default_factory=list)
    original_code_lines: int = 0
    compressed_output_lines: int = 0
    packet_count: int = 0
    total_chars: int = 0
    manual_tokens: int = 0
    manual_files_count: int = 0
    manual_cont_prompts: int = 0
    file_tokens: Dict[str, int] = field(default_factory=dict)
    file_hashes: Dict[str, str] = field(default_factory=dict)
    packet_meta: List[Dict[str, object]] = field(default_factory=list)
    secret_warnings: List[Tuple[str, str]] = field(default_factory=list)

    @property
    def packet_tokens(self) -> int:
        return est_chars(self.total_chars)

    @property
    def saved_tokens(self) -> int:
        return max(0, self.manual_tokens - self.packet_tokens)

    @property
    def efficiency_pct(self) -> float:
        if self.manual_tokens <= 0:
            return 0.0
        return ((self.manual_tokens - self.packet_tokens) / self.manual_tokens) * 100.0

    @property
    def line_reduction_pct(self) -> float:
        if self.original_code_lines <= 0:
            return 0.0
        return (
            (self.original_code_lines - self.compressed_output_lines)
            / self.original_code_lines
        ) * 100.0


class DualLogger:
    def __init__(
        self, log_path: Path, backup_dir: Path, log_name: str, quiet: bool = False
    ) -> None:
        self.log_path = log_path
        self.backup_dir = backup_dir
        self.log_name = log_name
        self.quiet = quiet
        self._events: List[Tuple[str, bool]] = []
        self._rotate_logs_before_open()

        self._logger = logging.getLogger(f"zipcode_{id(self)}")
        self._logger.setLevel(logging.DEBUG)
        self._logger.propagate = False
        self._logger.handlers.clear()

        fh = logging.FileHandler(self.log_path, mode="w", encoding="utf-8")
        fh.setLevel(logging.DEBUG)
        fh.setFormatter(logging.Formatter("%(asctime)s | %(levelname)s | %(message)s"))
        self._logger.addHandler(fh)

        for msg, is_err in self._events:
            if not self.quiet or is_err:
                print(msg, file=sys.stderr if is_err else sys.stdout)
            (self._logger.error if is_err else self._logger.info)(msg)

    def _rotate_logs_before_open(self) -> None:
        try:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            self.backup_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            self._events.append(
                (
                    f"[✗] Log folder setup failed ({self.log_path.parent}, {self.backup_dir}): {exc}",
                    True,
                )
            )
            return

        backup_old_log = self.backup_dir / self.log_name
        try:
            if backup_old_log.exists() and backup_old_log.is_file():
                backup_old_log.unlink()
            self._events.append(
                (
                    f"[✓] Log Phase 1 (Delete Old Backup Log): cleared '{backup_old_log}' if present.",
                    False,
                )
            )
        except OSError as exc:
            self._events.append(
                (
                    f"[✗] Log Phase 1 failed deleting '{backup_old_log}': {exc} "
                    "| FIX: Close any process locking the backup log file.",
                    True,
                )
            )
            return

        try:
            if self.log_path.exists() and self.log_path.is_file():
                self.log_path.replace(backup_old_log)
                msg = f"[✓] Log Phase 2 (Move Current Log to Backup): moved '{self.log_name}' to '{backup_old_log}'."
            else:
                msg = f"[✓] Log Phase 2 (Move Current Log to Backup): no prior '{self.log_name}' to move."
            self._events.append((msg, False))
        except OSError as exc:
            self._events.append(
                (
                    f"[✗] Log Phase 2 failed moving '{self.log_path}' to '{backup_old_log}': {exc} "
                    f"| FIX: Close any editor/viewer holding '{self.log_name}' open.",
                    True,
                )
            )

    def dashboard_header(self, title: str) -> None:
        bar = "-" * 64
        self.info(bar)
        self.info(f"  {title}")
        self.info(bar)

    def metric(self, label: str, value: str) -> None:
        self.info(f"  {label:<26}: {value}")

    def info(self, msg: str, stream=sys.stdout) -> None:
        if not self.quiet:
            print(msg, file=stream)
        self._logger.info(msg)

    def warn(self, msg: str, stream=sys.stdout) -> None:
        if not self.quiet:
            print(msg, file=stream)
        self._logger.warning(msg)

    def error(self, msg: str, fix_hint: str = "") -> None:
        full = f"{msg} | FIX: {fix_hint}" if fix_hint else msg
        print(full, file=sys.stderr)
        self._logger.error(full)


def is_protected_system_path(path: Path) -> bool:
    resolved = path.resolve()
    if str(resolved.parent) == str(resolved):
        return True
    norm_back = str(resolved).rstrip("\\/").lower()
    norm_slash = norm_back.replace("\\", "/")
    if norm_back in PROTECTED_SYSTEM_PATHS or norm_slash in PROTECTED_SYSTEM_PATHS:
        return True
    for p in PROTECTED_SYSTEM_PATHS:
        p_clean = p.rstrip("\\/").lower().replace("\\", "/")
        if len(p_clean) > 3 and (
            norm_slash == p_clean or norm_slash.startswith(p_clean + "/")
        ):
            return True
    return False


def is_owned_packet_file(path: Path, prefix: str, log_name: str) -> bool:
    if not path.is_file():
        return False
    if path.name in {log_name, MANIFEST_FILENAME, SESSION_FILENAME}:
        return True
    if path.name.startswith(f"{prefix}_") and path.suffix == ".txt":
        return True
    return False


def is_font_path(rel_posix: str) -> bool:
    parts = [p.lower() for p in Path(rel_posix).parts]
    fname = parts[-1] if parts else ""
    ext = Path(fname).suffix.lower()
    if ext in FONT_EXTENSIONS or fname == "ofl.txt":
        return True
    if any(p in {"font", "fonts", "amiri"} or "font" in p for p in parts[:-1]):
        return True
    return "amiri" in fname and ext in {".txt", ".md"}


def load_ignore_matcher(root: Path, extra_ignore_file: str = ".packetignore"):
    patterns: List[str] = []
    for fname in (".gitignore", extra_ignore_file):
        p = root / fname
        if p.is_file():
            for raw in p.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = raw.strip()
                if line and not line.startswith("#"):
                    patterns.append(line)

    if pathspec is not None:
        spec = pathspec.PathSpec.from_lines("gitwildmatch", patterns)
        return lambda rel_posix, is_dir: spec.match_file(
            f"{rel_posix}/" if is_dir and not rel_posix.endswith("/") else rel_posix
        )

    compiled = []
    for pat in patterns:
        negated = pat.startswith("!")
        clean = pat[1:] if negated else pat
        dir_only = clean.endswith("/")
        clean = clean.strip("/")
        if clean:
            compiled.append((negated, dir_only, clean))

    def fallback_match(rel_posix: str, is_dir: bool) -> bool:
        ignored = False
        parts = rel_posix.split("/")
        for negated, dir_only, clean in compiled:
            if dir_only and not is_dir and len(parts) == 1:
                continue
            matched = (
                fnmatch.fnmatch(rel_posix, clean)
                or fnmatch.fnmatch(parts[-1], clean)
                or any(fnmatch.fnmatch(part, clean) for part in parts)
            )
            if matched:
                ignored = not negated
        return ignored

    return fallback_match


def is_binary_file(path: Path) -> bool:
    if path.suffix.lower() in BINARY_EXTENSIONS:
        return True
    try:
        with path.open("rb") as f:
            sample = f.read(2048)
        return b"\x00" in sample
    except OSError:
        return True


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def scan_secrets(rel_path: str, content: str) -> List[str]:
    findings: List[str] = []
    fname = Path(rel_path).name
    for pat in SECRET_FILENAME_PATTERNS:
        if fnmatch.fnmatch(fname, pat) or fnmatch.fnmatch(rel_path, pat):
            findings.append(f"sensitive filename '{pat}'")
            break
    for label, regex in SECRET_CONTENT_PATTERNS:
        if regex.search(content):
            findings.append(label)
    for m in re.finditer(r"[A-Za-z0-9+/=_-]{32,}", content):
        tok = m.group(0)
        if _shannon_entropy(tok) >= 4.6 and len(set(tok)) >= 12:
            findings.append("high-entropy token")
            break
    return findings


def _matches_any_glob(rel_posix: str, globs: List[str]) -> bool:
    if not globs:
        return True
    name = Path(rel_posix).name
    for pat in globs:
        p = pat.strip().replace("\\", "/")
        if not p:
            continue
        if fnmatch.fnmatch(rel_posix, p) or fnmatch.fnmatch(name, p):
            return True
    return False


def _collect_git_metadata(root: Path, max_commits: int = 100) -> Tuple[Dict[str, int], str]:
    change_counts: Dict[str, int] = {}
    diff_chunks: List[str] = []
    try:
        log_res = subprocess.run(
            [
                "git",
                "-C",
                str(root),
                "log",
                f"-n{max_commits}",
                "--name-only",
                "--pretty=format:",
            ],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if log_res.returncode == 0:
            for line in log_res.stdout.splitlines():
                rel = line.strip().replace("\\", "/")
                if rel:
                    change_counts[rel] = change_counts.get(rel, 0) + 1

        for label, args in [
            ("STAGED DIFF", ["git", "-C", str(root), "diff", "--cached"]),
            ("UNSTAGED DIFF", ["git", "-C", str(root), "diff"]),
        ]:
            d_res = subprocess.run(
                args, capture_output=True, text=True, timeout=10, check=False
            )
            if d_res.returncode == 0 and d_res.stdout.strip():
                diff_chunks.append(f"### {label}\n```diff\n{d_res.stdout.strip()}\n```")
    except (OSError, subprocess.SubprocessError):
        pass
    return change_counts, "\n\n".join(diff_chunks)


def _clone_remote_repo(repo_url: str, temp_parent: Path) -> Tuple[Path, str]:
    repo_name = repo_url.rstrip("/").split("/")[-1]
    if repo_name.endswith(".git"):
        repo_name = repo_name[:-4]
    repo_name = repo_name or "remote_repo"
    dest = temp_parent / repo_name
    res = subprocess.run(
        ["git", "clone", "--depth", "1", repo_url, str(dest)],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if res.returncode != 0 or not dest.is_dir():
        print(
            f"[✗] Failed cloning repository '{repo_url}': {res.stderr.strip()} | FIX: Check URL and git network access.",
            file=sys.stderr,
        )
        sys.exit(1)
    return dest.resolve(), repo_name


def build_directory_tree(
    rel_paths: Iterable[str],
    file_tokens: Optional[Dict[str, int]] = None,
    min_tokens: int = 0,
    changed_only_set: Optional[set] = None,
) -> str:
    tree: Dict[str, dict] = {}
    for rp in sorted(set(rel_paths)):
        parts = [p for p in rp.split("/") if p]
        node = tree
        for idx, part in enumerate(parts):
            if idx == len(parts) - 1:
                node[part] = {"__file__": rp}
            else:
                node = node.setdefault(part, {})

    lines: List[str] = []

    def _walk(curr: Dict[str, dict], prefix: str) -> None:
        entries = [k for k in curr.keys() if k != "__file__"]
        for idx, name in enumerate(entries):
            is_last = idx == len(entries) - 1
            connector = "└── " if is_last else "├── "
            child = curr[name]
            if "__file__" in child:
                rp = child["__file__"]
                tok = (file_tokens or {}).get(rp, 0)
                if tok >= min_tokens:
                    tok_tag = f" (~{tok:,} tok)" if file_tokens is not None else ""
                    delta_tag = (
                        " [DELTA]"
                        if changed_only_set is not None and rp in changed_only_set
                        else ""
                    )
                    lines.append(f"{prefix}{connector}{name}{tok_tag}{delta_tag}")
            else:
                lines.append(f"{prefix}{connector}{name}/")
                next_prefix = prefix + ("    " if is_last else "│   ")
                _walk(child, next_prefix)

    _walk(tree, "")
    return "\n".join(lines) if lines else "(empty)"


def _match_py_string_opener(text: str, idx: int) -> Optional[str]:
    low = text[idx : idx + 4].lower()
    for prefix in ("rf", "fr", "r", "f", "u", "b", "rb", "br"):
        plen = len(prefix)
        if low.startswith(prefix):
            after = text[idx + plen : idx + plen + 3]
            if after in ('"""', "'''"):
                return text[idx : idx + plen + 3]
            if after[:1] in ('"', "'"):
                return text[idx : idx + plen + 1]
    if text[idx : idx + 3] in ('"""', "'''"):
        return text[idx : idx + 3]
    if text[idx] in ('"', "'"):
        return text[idx]
    return None


def strip_comments_safe(text: str, ext: str) -> str:
    ext_l = ext.lower()
    style = COMMENT_STYLES.get(ext_l)
    if not style:
        return text

    line_prefixes, block_pairs = style
    out: List[str] = []
    i = 0
    n = len(text)
    in_quote: Optional[str] = None
    is_raw_quote = False

    while i < n:
        ch = text[i]
        if in_quote is not None:
            if not is_raw_quote and ch == "\\" and i + 1 < n:
                out.append(ch)
                out.append(text[i + 1])
                i += 2
                continue
            if text.startswith(in_quote, i):
                out.append(in_quote)
                i += len(in_quote)
                in_quote = None
                is_raw_quote = False
                continue
            out.append(ch)
            i += 1
            continue

        if ext_l == ".py":
            opener = _match_py_string_opener(text, i)
            if opener is not None:
                out.append(opener)
                i += len(opener)
                quote_tok = (
                    '"""'
                    if opener.endswith('"""')
                    else ("'''" if opener.endswith("'''") else opener[-1])
                )
                in_quote = quote_tok
                is_raw_quote = "r" in opener[: -len(quote_tok)].lower()
                continue
        elif ch in ("'", '"'):
            out.append(ch)
            i += 1
            in_quote = ch
            is_raw_quote = False
            continue

        matched_block = False
        for open_tok, close_tok in block_pairs:
            if text.startswith(open_tok, i):
                end_idx = text.find(close_tok, i + len(open_tok))
                if end_idx != -1:
                    nl_count = text[i : end_idx + len(close_tok)].count("\n")
                    if nl_count > 0:
                        out.append("\n" * nl_count)
                    i = end_idx + len(close_tok)
                    matched_block = True
                    break
        if matched_block:
            continue

        matched_line = False
        for prefix in line_prefixes:
            if text.startswith(prefix, i):
                nl_idx = text.find("\n", i)
                i = n if nl_idx == -1 else nl_idx
                matched_line = True
                break
        if matched_line:
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def _escape_codec_tokens(text: str, nl_token: str, indent_prefix: str) -> str:
    if (
        "\\" not in text
        and (not nl_token or nl_token not in text)
        and (not indent_prefix or indent_prefix not in text)
    ):
        return text
    escaped = text.replace("\\", "\\\\")
    if nl_token:
        escaped = escaped.replace(nl_token, f"\\{nl_token}")
    if indent_prefix:
        escaped = escaped.replace(indent_prefix, f"\\{indent_prefix}")
    return escaped


def _unescape_single_pass(text: str, nl_token: str, indent_prefix: str) -> str:
    if "\\" not in text:
        return text
    out: List[str] = []
    i = 0
    n = len(text)
    while i < n:
        if text[i] == "\\" and i + 1 < n:
            rest = text[i + 1 :]
            if nl_token and rest.startswith(nl_token):
                out.append(nl_token)
                i += 1 + len(nl_token)
                continue
            if indent_prefix and rest.startswith(indent_prefix):
                out.append(indent_prefix)
                i += 1 + len(indent_prefix)
                continue
            if rest.startswith("\\"):
                out.append("\\")
                i += 2
                continue
        out.append(text[i])
        i += 1
    return "".join(out)


def _split_escaped_stream(stream: str, nl_token: str) -> List[str]:
    if not nl_token:
        return [stream]
    parts: List[str] = []
    buf: List[str] = []
    i = 0
    n = len(stream)
    dlen = len(nl_token)
    while i < n:
        if stream[i] == "\\" and i + 1 < n:
            buf.append(stream[i : i + 2])
            i += 2
            continue
        if stream.startswith(nl_token, i):
            parts.append("".join(buf))
            buf = []
            i += dlen
            continue
        buf.append(stream[i])
        i += 1
    parts.append("".join(buf))
    return parts


def _looks_like_indent_marker(seg: str, indent_prefix: str) -> bool:
    if not indent_prefix or not seg.startswith(indent_prefix):
        return False
    after = seg[len(indent_prefix) :]
    if " " not in after:
        return False
    lvl_str, _ = after.split(" ", 1)
    return lvl_str.isdigit()


def encode_hybrid_line_stream(
    text: str,
    indent_width: int = 4,
    nl_token: str = "~",
    indent_prefix: str = "^",
    max_segment_chars: int = 1200,
) -> List[str]:
    segment_limit = max(80, max_segment_chars)
    indent_step = max(1, indent_width)
    encoded_lines: List[str] = []
    prev_was_blank = False

    for raw_line in text.splitlines():
        stripped_right = raw_line.rstrip()
        if not stripped_right.strip():
            if not prev_was_blank:
                encoded_lines.append("")
                prev_was_blank = True
            continue
        prev_was_blank = False
        trimmed = stripped_right.lstrip(" \t")
        leading = len(stripped_right) - len(trimmed)
        if leading == 0:
            level = 0
        else:
            spaces = 0
            for c in stripped_right[:leading]:
                spaces += indent_step if c == "\t" else 1
            level = spaces // indent_step

        body = _escape_codec_tokens(trimmed, nl_token, indent_prefix)
        if level > 0:
            encoded_lines.append(f"{indent_prefix}{level} {body}")
        elif _looks_like_indent_marker(body, indent_prefix):
            encoded_lines.append(f"{indent_prefix}0 {body}")
        else:
            encoded_lines.append(body)

    if not encoded_lines:
        return []

    chunked_lines: List[str] = []
    current_parts: List[str] = []
    current_len = 0
    sep_len = len(nl_token)

    for item in encoded_lines:
        added_len = (sep_len if current_parts else 0) + len(item)
        if current_parts and (current_len + added_len > segment_limit):
            chunked_lines.append(nl_token.join(current_parts))
            current_parts = [item]
            current_len = len(item)
        else:
            current_parts.append(item)
            current_len += added_len

    if current_parts:
        chunked_lines.append(nl_token.join(current_parts))

    return chunked_lines


def _decode_segment_line(
    seg: str, indent_width: int, nl_token: str, indent_prefix: str
) -> str:
    if not seg:
        return ""
    if indent_prefix and seg.startswith(indent_prefix):
        after_pref = seg[len(indent_prefix) :]
        if " " in after_pref:
            lvl_str, body = after_pref.split(" ", 1)
            if lvl_str.isdigit():
                lvl = int(lvl_str)
                clean_body = _unescape_single_pass(body, nl_token, indent_prefix)
                return (" " * (lvl * indent_width)) + clean_body
    return _unescape_single_pass(seg, nl_token, indent_prefix)


def _resolve_default_packet_file(script_root: Path, prefix: str) -> Path:
    candidates = [
        script_root / "outputs" / "packets",
        script_root / "inputs" / "codebase_packets",
        script_root / "inputs" / "codebase_packets" / f"{prefix}_01.txt",
        script_root / "outputs" / "packets" / f"{prefix}_01.txt",
    ]
    for c in candidates:
        if c.is_dir() or c.is_file():
            return c.resolve()
    return (script_root / "inputs" / "codebase_packets" / f"{prefix}_01.txt").resolve()


def _load_manifest_hashes(manifest_path: Path) -> Dict[str, str]:
    if not manifest_path.is_file():
        return {}
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        files = data.get("files", {})
        if isinstance(files, dict):
            return {str(k): str(v) for k, v in files.items()}
    except (OSError, ValueError):
        pass
    return {}


def _save_manifest_hashes(
    manifest_path: Path,
    project_name: str,
    file_hashes: Dict[str, str],
    packet_meta: Optional[List[Dict[str, object]]] = None,
    usecase_key: str = "full-audit",
) -> None:
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "app": f"{APP_NAME} v{APP_VERSION}",
        "project": project_name,
        "usecase": usecase_key,
        "updated_at": datetime.now().isoformat(timespec="seconds"),
        "files": dict(sorted(file_hashes.items())),
        "packets": packet_meta or [],
    }
    manifest_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def decode_packet_sources(
    packet_source: Path,
    out_dir: Path,
    prefix: str = "packet",
    indent_width: int = 4,
    nl_token: str = "~",
    indent_prefix: str = "^",
    verify_manifest: Optional[Path] = None,
) -> Tuple[int, Path]:
    if packet_source.is_dir():
        files = sorted(
            p
            for p in packet_source.iterdir()
            if p.is_file()
            and p.name.startswith(f"{prefix}_")
            and p.suffix == ".txt"
            and not p.name.endswith("_00.txt")
        )
    elif packet_source.is_file():
        files = [packet_source]
    else:
        print(
            f"[✗] Input packet not found: '{packet_source}' | FIX: Pass --input <file_or_dir> or place {prefix}_*.txt in outputs/packets/.",
            file=sys.stderr,
        )
        sys.exit(1)

    if not files:
        print(f"[✗] No packet files found in '{packet_source}'.", file=sys.stderr)
        sys.exit(1)

    manifest_hashes = (
        _load_manifest_hashes(verify_manifest)
        if verify_manifest is not None
        else _load_manifest_hashes(
            (packet_source if packet_source.is_dir() else packet_source.parent)
            / MANIFEST_FILENAME
        )
    )

    out_dir_resolved = out_dir.resolve()
    out_dir_resolved.mkdir(parents=True, exist_ok=True)

    current_rel: Optional[str] = None
    buf: List[str] = []
    written = 0
    verified_ok = 0
    verified_mismatch = 0

    for pf in files:
        for ln in pf.read_text(encoding="utf-8", errors="replace").splitlines():
            s = ln.strip()
            if (
                s == END_SIGNAL
                or s.startswith("# P:")
                or s.startswith("# PKT ")
                or s.startswith("# [CONT ")
                or s.startswith("# RULES:")
                or s.startswith("# TREE_")
                or s.startswith("# ├──")
                or s.startswith("# └──")
                or s.startswith("# │")
                or s.startswith("Format:")
                or s.startswith("STOP:")
                or s.startswith("CODE_EDIT:")
                or s.startswith("CRITICAL:")
                or s.startswith("~CODEC:")
            ):
                continue
            if ln.startswith("~F:"):
                current_rel = ln[len("~F:") :].strip()
                buf = []
            elif s == "~E" and current_rel:
                raw_stream = "".join(b.strip() for b in buf)
                segments = _split_escaped_stream(raw_stream, nl_token)
                decoded_lines = [
                    _decode_segment_line(
                        seg,
                        indent_width=indent_width,
                        nl_token=nl_token,
                        indent_prefix=indent_prefix,
                    )
                    for seg in segments
                ]
                target = (out_dir_resolved / current_rel).resolve()
                if not target.is_relative_to(out_dir_resolved):
                    print(
                        f"[✗] Blocked unsafe path traversal in packet: '{current_rel}'",
                        file=sys.stderr,
                    )
                    sys.exit(1)
                target.parent.mkdir(parents=True, exist_ok=True)
                restored_text = "\n".join(decoded_lines) + "\n"
                target.write_text(restored_text, encoding="utf-8")
                expected_hash = manifest_hashes.get(current_rel)
                if expected_hash:
                    if sha256_text(restored_text) == expected_hash:
                        verified_ok += 1
                    else:
                        verified_mismatch += 1
                written += 1
                current_rel = None
                buf = []
            elif current_rel is not None:
                buf.append(ln)

    print(f"[✓] Input (Read From) : '{packet_source}'")
    print(
        f"[✓] Output (Written To): '{out_dir_resolved}' ({written} file(s) restored cleanly)"
    )
    if manifest_hashes:
        print(
            f"[✓] SHA-256 Checksums  : {verified_ok} exact match(es), {verified_mismatch} transformed (e.g. comment-stripped/skeleton/smart-data)"
        )
    return written, out_dir_resolved


def apply_llm_response_to_project(
    response_file: Path,
    project_root: Path,
    backup_dir: Path,
    indent_width: int = 4,
    nl_token: str = "~",
    indent_prefix: str = "^",
    dry_run: bool = False,
) -> int:
    if not response_file.is_file():
        print(
            f"[✗] LLM response file not found: '{response_file}' | FIX: Save the LLM reply to '{response_file}' or pass --input <file>.",
            file=sys.stderr,
        )
        sys.exit(1)

    raw_text = response_file.read_text(encoding="utf-8", errors="replace")
    root_resolved = project_root.resolve()
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    patch_backup = backup_dir / f"applied_{stamp}"

    current_rel: Optional[str] = None
    buf: List[str] = []
    applied = 0

    for ln in raw_text.splitlines():
        s = ln.strip()
        if ln.startswith("~F:"):
            current_rel = ln[len("~F:") :].strip()
            buf = []
        elif s == "~E" and current_rel:
            raw_stream = "".join(b.strip() for b in buf)
            segments = _split_escaped_stream(raw_stream, nl_token)
            decoded_lines = [
                _decode_segment_line(
                    seg,
                    indent_width=indent_width,
                    nl_token=nl_token,
                    indent_prefix=indent_prefix,
                )
                for seg in segments
            ]
            target = (root_resolved / current_rel).resolve()
            if not target.is_relative_to(root_resolved):
                print(
                    f"[✗] Blocked unsafe path traversal in LLM response: '{current_rel}'",
                    file=sys.stderr,
                )
                sys.exit(1)
            if dry_run:
                print(f"[DRY-RUN] Would update: '{target}' ({len(decoded_lines)} lines)")
            else:
                if target.is_file():
                    b_target = patch_backup / current_rel
                    b_target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(target, b_target)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("\n".join(decoded_lines) + "\n", encoding="utf-8")
                print(f"[✓] Applied LLM update : '{target}'")
            applied += 1
            current_rel = None
            buf = []
        elif current_rel is not None:
            buf.append(ln)

    if applied == 0:
        print(
            f"[!] No ~F:<path> ... ~E blocks found in '{response_file}'.",
            file=sys.stderr,
        )
    elif not dry_run:
        print(f"[✓] Backed up replaced files to '{patch_backup}'")
    return applied


def _workspace_paths(
    target_root: Path, backup_dir_name: str, log_name: str
) -> Dict[str, Path]:
    inputs_root = target_root / "inputs"
    outputs_root = target_root / "outputs"
    return {
        "codebase_in": inputs_root / "codebase_packets",
        "text_in_dir": inputs_root / "text_drafts",
        "prompt_draft": inputs_root / "text_drafts" / "prompt_draft.txt",
        "llm_reply": inputs_root / "text_drafts" / "llm_response.txt",
        "packets_out": outputs_root / "packets",
        "backup_out": outputs_root / backup_dir_name,
        "text_comp_out": outputs_root / "text_compressed",
        "code_restored_out": outputs_root / "codebase_restored",
        "text_restored_out": outputs_root / "text_restored",
        "log_file": outputs_root / log_name,
    }


def create_workspace_dirs(
    target_root: Path,
    backup_dir_name: str = "backup",
    log_name: str = "zipcode.log",
    overwrite_draft: bool = False,
) -> Dict[str, Path]:
    paths = _workspace_paths(target_root, backup_dir_name, log_name)
    for key, p in paths.items():
        if key not in {"prompt_draft", "llm_reply", "log_file"}:
            p.mkdir(parents=True, exist_ok=True)
    draft = paths["prompt_draft"]
    if overwrite_draft or not draft.exists():
        draft.write_text("", encoding="utf-8")
    return paths


def start_fresh_workspace(
    target_root: Path,
    backup_dir_name: str = "backup",
    log_name: str = "zipcode.log",
) -> None:
    print("-" * 64)
    print(f"  {APP_NAME} v{APP_VERSION} — START FRESH RESET")
    print("-" * 64)
    print(f"  Target Root               : '{target_root}'")
    wipe_dirs = [
        target_root / "inputs",
        target_root / "outputs",
        target_root / "data_packets",
        target_root / "prompt_box",
        target_root / "prompt_out",
        target_root / "prompt_restored",
        target_root / "restored",
    ]
    for d in wipe_dirs:
        try:
            if d.exists():
                shutil.rmtree(d)
                print(f"[✓] Removed old workspace folder : '{d}'")
            else:
                print(f"[✓] Folder already absent        : '{d}'")
        except OSError as exc:
            print(
                f"[✗] Failed removing '{d}': {exc} | FIX: Close open files/terminals inside '{d}' and retry.",
                file=sys.stderr,
            )
            sys.exit(1)

    try:
        paths = create_workspace_dirs(
            target_root=target_root,
            backup_dir_name=backup_dir_name,
            log_name=log_name,
            overwrite_draft=True,
        )
        for label, key in [
            ("Codebase Packets", "codebase_in"),
            ("Text/Prompt Draft", "prompt_draft"),
            ("Codebase Packets", "packets_out"),
            ("Backup History", "backup_out"),
            ("Compressed Text", "text_comp_out"),
            ("Restored Codebase", "code_restored_out"),
            ("Restored Text", "text_restored_out"),
            ("Run Log", "log_file"),
        ]:
            role = (
                "[IN] "
                if key in {"codebase_in", "prompt_draft"}
                else ("[LOG]" if key == "log_file" else "[OUT]")
            )
            print(f"[✓] {role} {label:<18}: '{paths[key]}'")
        print("-" * 64)
    except OSError as exc:
        print(
            f"[✗] Failed creating fresh folders/files in '{target_root}': {exc} | FIX: Check folder write permissions.",
            file=sys.stderr,
        )
        sys.exit(1)


def ensure_clean_workspace(
    target_root: Path,
    backup_dir_name: str = "backup",
    log_name: str = "zipcode.log",
    wipe_existing: bool = False,
) -> None:
    if wipe_existing:
        start_fresh_workspace(
            target_root=target_root, backup_dir_name=backup_dir_name, log_name=log_name
        )
        return
    create_workspace_dirs(
        target_root=target_root,
        backup_dir_name=backup_dir_name,
        log_name=log_name,
        overwrite_draft=False,
    )


def init_prompt_draft_file(draft_path: Path) -> None:
    draft_path.parent.mkdir(parents=True, exist_ok=True)
    if not draft_path.exists():
        draft_path.write_text("", encoding="utf-8")
        print("[✓] Input (Read From) : none (created new empty draft)")
    else:
        print(f"[✓] Input (Read From) : '{draft_path}' (existing draft)")
    print(f"[✓] Output (Written To): '{draft_path}'")


def compress_text_file_to_folder(
    input_txt: Path,
    out_folder: Path,
    nl_token: str = "~",
    indent_prefix: str = "^",
    indent_width: int = 4,
    max_segment_chars: int = 1200,
) -> None:
    out_folder.mkdir(parents=True, exist_ok=True)
    out_file = out_folder / f"{input_txt.stem}.ztxt.txt"
    if not input_txt.is_file():
        print(
            f"[✗] Input text file not found: '{input_txt}' | FIX: Write your text into '{input_txt}' or pass --input <file>.",
            file=sys.stderr,
        )
        sys.exit(1)

    raw_text = input_txt.read_text(encoding="utf-8", errors="replace")
    if not raw_text.strip():
        print(f"[!] Input (Read From) : '{input_txt}' (empty — nothing compressed yet)")
        print(
            f"[!] Output (Written To): none (add prompt/text to '{input_txt}' and re-run)"
        )
        sys.exit(0)

    packed_stream = "\n".join(
        encode_hybrid_line_stream(
            raw_text,
            indent_width=indent_width,
            nl_token=nl_token,
            indent_prefix=indent_prefix,
            max_segment_chars=max_segment_chars,
        )
    )
    payload = (
        f"~ZTXT:NL={nl_token}|IND={indent_prefix}|W={indent_width}\n"
        f"{packed_stream}\n~ZTXT_END\n"
    )
    out_file.write_text(payload, encoding="utf-8")
    orig_tok = estimate_tokens(raw_text)
    comp_tok = estimate_tokens(payload)
    saved = max(0, orig_tok - comp_tok)
    eff = ((orig_tok - comp_tok) / orig_tok * 100.0) if orig_tok > 0 else 0.0
    print(f"[✓] Input (Read From) : '{input_txt}'")
    print(f"[✓] Output (Written To): '{out_file}'")
    print(
        f"    Stats              : Original ~{orig_tok:,} tokens | Compressed ~{comp_tok:,} tokens | Saved ~{saved:,} ({eff:.1f}%)"
    )


def decompress_text_file_to_folder(
    compressed_txt: Path,
    out_folder: Path,
    indent_width: int = 4,
) -> None:
    if not compressed_txt.is_file():
        print(
            f"[✗] Compressed text file not found: '{compressed_txt}' | FIX: Run --compress-text first or pass --input <ztxt_file>.",
            file=sys.stderr,
        )
        sys.exit(1)

    lines = compressed_txt.read_text(encoding="utf-8", errors="replace").splitlines()
    if len(lines) < 2:
        print(
            f"[✗] Invalid compressed text format in '{compressed_txt}'.",
            file=sys.stderr,
        )
        sys.exit(1)

    nl_token = "~"
    indent_prefix = "^"
    parsed_width = indent_width
    if lines[0].startswith("~ZTXT:"):
        for part in lines[0][len("~ZTXT:") :].split("|"):
            if part.startswith("NL="):
                nl_token = part[3:] or "~"
            elif part.startswith("IND="):
                indent_prefix = part[4:] or "^"
            elif part.startswith("W="):
                try:
                    parsed_width = max(1, int(part[2:]))
                except ValueError:
                    pass

    body_lines = [ln for ln in lines[1:] if ln.strip() not in ("~ZTXT_END", "~TXT_END")]
    stream = "".join(b.strip() for b in body_lines)
    restored_lines = [
        _decode_segment_line(
            seg,
            indent_width=parsed_width,
            nl_token=nl_token,
            indent_prefix=indent_prefix,
        )
        for seg in _split_escaped_stream(stream, nl_token)
    ]
    out_folder.mkdir(parents=True, exist_ok=True)
    clean_stem = compressed_txt.name.removesuffix(".ztxt.txt")
    if clean_stem.endswith(".txt"):
        clean_stem = clean_stem[:-4]
    out_file = out_folder / f"{clean_stem}_restored.txt"
    out_file.write_text("\n".join(restored_lines) + "\n", encoding="utf-8")
    print(f"[✓] Input (Read From) : '{compressed_txt}'")
    print(f"[✓] Output (Written To): '{out_file}'")


def format_file_block(
    rel_path: str,
    content: str,
    strip_comments: bool,
    pack_lines: bool,
    indent_width: int,
    nl_token: str,
    indent_prefix: str,
    max_segment_chars: int = 1200,
    skeleton_mode: bool = False,
    smart_data: bool = True,
    auto_skeleton_chars: int = 60000,
    auto_skeleton_out: Optional[List[str]] = None,
) -> List[str]:
    ext = Path(rel_path).suffix
    processed = content
    if smart_data and ext.lower() in SMART_DATA_EXTENSIONS:
        processed = summarize_smart_data(rel_path, processed)
    elif skeleton_mode:
        processed = extract_code_skeleton(processed, ext)
    elif auto_skeleton_chars > 0 and len(processed) > auto_skeleton_chars:
        processed = extract_code_skeleton(processed, ext)
        if auto_skeleton_out is not None:
            auto_skeleton_out.append(rel_path)
    elif strip_comments:
        processed = strip_comments_safe(processed, ext)

    if pack_lines:
        packed_lines = encode_hybrid_line_stream(
            processed,
            indent_width=indent_width,
            nl_token=nl_token,
            indent_prefix=indent_prefix,
            max_segment_chars=max_segment_chars,
        )
        return [f"~F:{rel_path}", *packed_lines, "~E"] if packed_lines else []

    clean_lines: List[str] = []
    prev_blank = False
    for raw in processed.splitlines():
        line = raw.rstrip()
        if not line:
            if not prev_blank:
                clean_lines.append("")
                prev_blank = True
            continue
        prev_blank = False
        clean_lines.append(line)
    return [f"~F:{rel_path}", *clean_lines, "~E"] if clean_lines else []


def collect_grouped_files(
    root: Path,
    excluded_abs_dirs: List[Path],
    excluded_abs_files: List[Path],
    max_file_bytes: int,
    extra_ignore_file: str,
    logger: DualLogger,
    include_globs: Optional[List[str]] = None,
    ignore_globs: Optional[List[str]] = None,
    include_fonts: bool = False,
    include_lockfiles: bool = False,
    scan_for_secrets: bool = True,
    block_secrets: bool = False,
    sort_by_git_changes: bool = False,
    focus_query: Optional[str] = None,
    encoding_name: str = "auto",
    secret_warnings: Optional[List[Tuple[str, str]]] = None,
    file_tokens_out: Optional[Dict[str, int]] = None,
    file_hashes_out: Optional[Dict[str, str]] = None,
    prior_hashes: Optional[Dict[str, str]] = None,
    unchanged_delta_out: Optional[List[str]] = None,
) -> Tuple[Dict[str, List[Tuple[str, str]]], List[str], List[Tuple[str, str]], int]:
    root_resolved = root.resolve()
    root_str = str(root_resolved)
    excluded_dir_strs = {str(p.resolve()) for p in excluded_abs_dirs}
    excluded_file_strs = {str(p.resolve()) for p in excluded_abs_files}

    matcher = load_ignore_matcher(root_resolved, extra_ignore_file=extra_ignore_file)
    git_changes, _ = (
        _collect_git_metadata(root_resolved) if sort_by_git_changes else ({}, "")
    )

    grouped: Dict[str, List[Tuple[str, str]]] = {}
    all_included_paths: List[str] = []
    excluded_entries: List[Tuple[str, str]] = []
    original_lines_total = 0
    collected_items: List[Tuple[int, str, str, str]] = []

    for current_root, dirnames, filenames in os.walk(root_str):
        cur_norm = current_root.replace("\\", "/")
        rel_base = (
            ""
            if cur_norm == root_str.replace("\\", "/")
            else cur_norm[len(root_str.replace("\\", "/")) + 1 :]
        )

        kept_dirs: List[str] = []
        for d in sorted(dirnames):
            rel_dir = f"{rel_base}/{d}" if rel_base else d
            cand_abs = f"{cur_norm}/{d}"
            if any(
                cand_abs == ex or cand_abs.startswith(ex + "/")
                for ex in excluded_dir_strs
            ):
                excluded_entries.append((f"{rel_dir}/", "packet-output/backup"))
                continue
            if d in DEFAULT_HARD_IGNORES:
                excluded_entries.append((f"{rel_dir}/", "ignored-dir"))
                continue
            if not include_fonts and is_font_path(rel_dir):
                excluded_entries.append((f"{rel_dir}/", "font-folder"))
                continue
            if matcher(rel_dir, True):
                excluded_entries.append((f"{rel_dir}/", "gitignore"))
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            rel_posix = f"{rel_base}/{fname}" if rel_base else fname
            cand_file_abs = f"{cur_norm}/{fname}"
            if cand_file_abs in excluded_file_strs:
                excluded_entries.append((rel_posix, "self-skipped(--self to include)"))
                continue
            if rel_posix.endswith(".ztxt.txt") or fname in {
                MANIFEST_FILENAME,
                SESSION_FILENAME,
            }:
                excluded_entries.append((rel_posix, "compressed/manifest-artifact"))
                continue
            if not include_lockfiles and fname in LOCKFILE_NAMES:
                excluded_entries.append((rel_posix, "lockfile"))
                continue
            if not include_fonts and is_font_path(rel_posix):
                excluded_entries.append((rel_posix, "font-file"))
                continue
            if matcher(rel_posix, False):
                excluded_entries.append((rel_posix, "gitignore"))
                continue
            if ignore_globs and _matches_any_glob(rel_posix, ignore_globs):
                excluded_entries.append((rel_posix, "cli-ignore"))
                continue
            if include_globs and not _matches_any_glob(rel_posix, include_globs):
                excluded_entries.append((rel_posix, "cli-include-mismatch"))
                continue

            file_path = Path(cand_file_abs)
            if is_binary_file(file_path):
                excluded_entries.append((rel_posix, "binary"))
                continue
            try:
                fsize = file_path.stat().st_size
                if max_file_bytes > 0 and fsize > max_file_bytes:
                    excluded_entries.append((rel_posix, f"oversized:{fsize}B"))
                    logger.warn(
                        f"[!] Skipped oversized file (> {max_file_bytes}B): {rel_posix}"
                    )
                    continue
                content = file_path.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                excluded_entries.append((rel_posix, "read-error"))
                logger.error(
                    f"[✗] Failed reading file '{rel_posix}': {exc}",
                    "Check file encoding and read permissions.",
                )
                continue

            if scan_for_secrets:
                findings = scan_secrets(rel_posix, content)
                if findings:
                    for fnd in findings:
                        if secret_warnings is not None:
                            secret_warnings.append((rel_posix, fnd))
                        logger.warn(f"[!] Potential secret in '{rel_posix}': {fnd}")
                    if block_secrets:
                        excluded_entries.append((rel_posix, "blocked-secret"))
                        continue

            digest = sha256_text(content)
            if file_hashes_out is not None:
                file_hashes_out[rel_posix] = digest

            if file_tokens_out is not None:
                file_tokens_out[rel_posix] = estimate_tokens(
                    content, encoding_name=encoding_name
                )

            all_included_paths.append(rel_posix)

            if prior_hashes is not None and prior_hashes.get(rel_posix) == digest:
                if unchanged_delta_out is not None:
                    unchanged_delta_out.append(rel_posix)
                excluded_entries.append((rel_posix, "unchanged-since-last-run"))
                continue

            parent_key = rel_base if rel_base else "."
            collected_items.append(
                (git_changes.get(rel_posix, 0), parent_key, rel_posix, content)
            )

    focus_scores = compute_focus_scores(collected_items, focus_query)
    if focus_scores:
        collected_items.sort(
            key=lambda item: (-focus_scores.get(item[2], 0), -item[0], item[2])
        )
    elif sort_by_git_changes:
        collected_items.sort(key=lambda item: (-item[0], item[2]))
    else:
        collected_items.sort(key=lambda item: item[2])

    for _, parent_key, rel_posix, content in collected_items:
        original_lines_total += len(content.splitlines())
        grouped.setdefault(parent_key, []).append((rel_posix, content))

    ordered: Dict[str, List[Tuple[str, str]]] = {}
    if "." in grouped:
        ordered["."] = grouped["."]
    for k in sorted(grouped.keys()):
        if k != ".":
            ordered[k] = grouped[k]
    return ordered, sorted(all_included_paths), excluded_entries, original_lines_total


def compute_manual_file_by_file_tokens(
    grouped_files: Dict[str, List[Tuple[str, str]]],
    usable_limit: int,
    encoding_name: str = "auto",
) -> Tuple[int, int, int]:
    total_tokens = 0
    files_count = 0
    continuation_prompts = 0
    per_chunk_line_budget = max(1, usable_limit - 3)
    for _, items in grouped_files.items():
        for rel_path, raw_content in items:
            files_count += 1
            header = f"File: {rel_path}\n"
            lines = raw_content.splitlines() or [""]
            chunks = max(
                1, (len(lines) + per_chunk_line_budget - 1) // per_chunk_line_budget
            )
            if chunks > 1:
                continuation_prompts += chunks - 1
            per_chunk_overhead = header + "continued next prompt\n"
            total_tokens += estimate_tokens(
                raw_content, encoding_name=encoding_name
            ) + chunks * estimate_tokens(per_chunk_overhead, encoding_name=encoding_name)
    return total_tokens, files_count, continuation_prompts


def build_rules_block(
    project_name: str,
    total_pkts: int,
    nl_token: str,
    indent_prefix: str,
    indent_width: int,
    end_signal: str = END_SIGNAL,
    template_text: str = "",
    usecase_key: str = "full-audit",
) -> str:
    prefix_tpl = f"{template_text.strip()}\n" if template_text.strip() else ""
    return (
        f"{prefix_tpl}"
        f"# RULES:{project_name}|USECASE={usecase_key}|PKTS={total_pkts:02d}\n"
        f"Format: ~F:<path> starts file, ~E ends file. Join lines with '{nl_token}' (escape \\{nl_token}). "
        f"'{indent_prefix}<lvl> ' = <lvl>*{indent_width} spaces; no prefix = 0 spaces; empty between '{nl_token}' = blank line.\n"
        f"STOP: STRICT LOCK — DO NOT emit analysis, explanations, code edits, or answers before '{end_signal}' is received on the LAST line of the final packet. "
        f"While packets are arriving without '{end_signal}', output ONLY the single token 'HOLD' on line 1 (no extra text, bullets, or code blocks). "
        f"Any early answer or code edit before '{end_signal}' is a PROTOCOL VIOLATION: immediately discard that response, state '[PROTOCOL VIOLATION — WAITING FOR {end_signal}]', and return to 'HOLD'. "
        f"If the user stops sending packets early without '{end_signal}', ask the user to type '{end_signal}' manually before running full analysis.\n"
        f"CODE_EDIT: When updating/editing existing code files, ALWAYS rewrite the ENTIRE file again with updated code; "
        f"NEVER remove existing functionality or code pieces—only optimize code without changing output/behavior."
    )


def build_minimal_packets(
    project_name: str,
    all_paths: List[str],
    grouped_files: Dict[str, List[Tuple[str, str]]],
    max_lines: int,
    reserve_lines: int,
    max_chars: int,
    strip_comments: bool,
    pack_lines: bool,
    indent_width: int,
    nl_token: str,
    indent_prefix: str,
    max_segment_chars: int,
    with_header: bool = True,
    end_signal: str = END_SIGNAL,
    embed_rules_in_pkt_01: bool = True,
    no_files: bool = False,
    include_tree_in_pkt_01: bool = True,
    changed_only_set: Optional[set] = None,
    file_tokens: Optional[Dict[str, int]] = None,
    encoding_name: str = "auto",
    skeleton_mode: bool = False,
    smart_data: bool = True,
    auto_skeleton_chars: int = 60000,
    auto_skeleton_out: Optional[List[str]] = None,
    template_text: str = "",
    usecase_key: str = "full-audit",
    packet_meta_out: Optional[List[Dict[str, object]]] = None,
) -> List[List[str]]:
    usable_lines = max(35, max_lines - max(0, reserve_lines))
    stream: List[Tuple[str, str]] = []

    if no_files:
        for line in build_directory_tree(
            all_paths, file_tokens=file_tokens, changed_only_set=changed_only_set
        ).splitlines():
            stream.append(("__tree__", f"# {line}"))
    else:
        for _, files in grouped_files.items():
            for rel_path, content in files:
                for ln in format_file_block(
                    rel_path=rel_path,
                    content=content,
                    strip_comments=strip_comments,
                    pack_lines=pack_lines,
                    indent_width=indent_width,
                    nl_token=nl_token,
                    indent_prefix=indent_prefix,
                    max_segment_chars=max_segment_chars,
                    skeleton_mode=skeleton_mode,
                    smart_data=smart_data,
                    auto_skeleton_chars=auto_skeleton_chars,
                    auto_skeleton_out=auto_skeleton_out,
                ):
                    stream.append((rel_path, ln))

    if not stream:
        stream.append(("__empty__", "# (no changed/packed lines)"))

    raw_packets: List[Tuple[List[str], Optional[str], Optional[str]]] = []
    idx = 0
    active_from_prev: Optional[str] = None

    while idx < len(stream):
        body: List[str] = []
        char_count = 0
        last_file: Optional[str] = active_from_prev

        while idx < len(stream) and len(body) < usable_lines - 4:
            kind, line_text = stream[idx]
            line_len = len(line_text) + 1
            if body and (char_count + line_len > max_chars):
                break
            body.append(line_text)
            char_count += line_len
            last_file = kind
            idx += 1

        cont_next: Optional[str] = None
        if (
            idx < len(stream)
            and last_file
            and not last_file.startswith("__")
            and stream[idx][0] == last_file
        ):
            cont_next = last_file
            active_from_prev = last_file
        else:
            active_from_prev = None

        raw_packets.append(
            (body, active_from_prev if len(raw_packets) > 0 else None, cont_next)
        )

    total_pkts = len(raw_packets)
    final_packets: List[List[str]] = []
    codec_line = (
        f"~CODEC:nl={nl_token}|ind={indent_prefix}<lvl>({indent_width}sp)|"
        f"blk=~F:<path>...~E|end={end_signal}|files={len(all_paths)}"
    )

    for pkt_idx, (body, prev_f, next_f) in enumerate(raw_packets, start=1):
        is_last = pkt_idx == total_pkts
        pkt: List[str] = []
        if pkt_idx == 1 and embed_rules_in_pkt_01:
            pkt.append(
                build_rules_block(
                    project_name=project_name,
                    total_pkts=total_pkts,
                    nl_token=nl_token,
                    indent_prefix=indent_prefix,
                    indent_width=indent_width,
                    end_signal=end_signal,
                    template_text=template_text,
                    usecase_key=usecase_key,
                )
            )
        if with_header and pkt_idx == 1:
            pkt.append(codec_line)
        if pkt_idx == 1 and include_tree_in_pkt_01 and not no_files:
            pkt.append("# TREE_START")
            for tln in build_directory_tree(
                all_paths, file_tokens=file_tokens, changed_only_set=changed_only_set
            ).splitlines():
                pkt.append(f"# {tln}")
            pkt.append("# TREE_END")
        if prev_f:
            pkt.append(f"# <{prev_f}")
        pkt.extend(body)
        if next_f:
            pkt.append(f"# >{next_f}")
        if is_last:
            pkt.append(end_signal)

        joined_pkt = "\n".join(pkt)
        body_chars = len(joined_pkt) + 1
        est_tok = estimate_tokens(joined_pkt, encoding_name=encoding_name) or est_chars(
            body_chars
        )
        state = "END" if is_last else f"HOLD>{total_pkts:02d}"
        header = (
            f"# P:{pkt_idx:02d}/{total_pkts:02d}|{project_name}|~{est_tok:,}t|{state}"
        )
        full_pkt = [header, *pkt]
        final_packets.append(full_pkt)

        if packet_meta_out is not None:
            pkt_text = "\n".join(full_pkt) + "\n"
            packet_meta_out.append(
                {
                    "index": pkt_idx,
                    "total": total_pkts,
                    "lines": len(full_pkt),
                    "chars": len(pkt_text),
                    "est_tokens": est_tok,
                    "state": state,
                    "sha256": sha256_text(pkt_text),
                }
            )

    return final_packets


def write_side_digest(
    digest_path: Path,
    project_name: str,
    all_paths: List[str],
    grouped_files: Dict[str, List[Tuple[str, str]]],
    file_tokens: Dict[str, int],
    style: str,
    no_files: bool = False,
    include_git_diff: bool = False,
    git_diff_text: str = "",
    top_files_len: int = 5,
) -> Path:
    digest_path.parent.mkdir(parents=True, exist_ok=True)
    total_tok = sum(file_tokens.get(p, 0) for p in all_paths)
    top_files = sorted(
        ((p, file_tokens.get(p, 0)) for p in all_paths),
        key=lambda kv: kv[1],
        reverse=True,
    )[: max(0, top_files_len)]
    tree_text = build_directory_tree(all_paths, file_tokens=file_tokens)

    if style == "json":
        payload = {
            "project": project_name,
            "generator": f"{APP_NAME} v{APP_VERSION}",
            "file_count": len(all_paths),
            "estimated_tokens": total_tok,
            "top_files": [{"path": p, "tokens": t} for p, t in top_files],
            "tree": tree_text,
            "files": []
            if no_files
            else [
                {"path": rp, "tokens": file_tokens.get(rp, 0), "content": c}
                for _, items in grouped_files.items()
                for rp, c in items
            ],
            "git_diff": git_diff_text if include_git_diff else "",
        }
        digest_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return digest_path

    if style == "xml":
        xml_lines = [
            '<?xml version="1.0" encoding="UTF-8"?>',
            f'<repository name="{project_name}" files="{len(all_paths)}" tokens="{total_tok}">',
            f"  <directory_structure><![CDATA[\n{tree_text}\n]]></directory_structure>",
        ]
        if not no_files:
            xml_lines.append("  <files>")
            for _, items in grouped_files.items():
                for rp, c in items:
                    safe_c = c.replace("]]>", "]]]]><![CDATA[>")
                    xml_lines.append(
                        f'    <file path="{rp}" tokens="{file_tokens.get(rp, 0)}"><![CDATA[\n{safe_c}\n]]></file>'
                    )
            xml_lines.append("  </files>")
        if include_git_diff and git_diff_text:
            safe_d = git_diff_text.replace("]]>", "]]]]><![CDATA[>")
            xml_lines.append(f"  <git_diff><![CDATA[\n{safe_d}\n]]></git_diff>")
        xml_lines.append("</repository>")
        digest_path.write_text("\n".join(xml_lines) + "\n", encoding="utf-8")
        return digest_path

    md_lines = [
        f"# {project_name} — Repository Digest ({APP_NAME} v{APP_VERSION})",
        "",
        f"- **Included files:** {len(all_paths)}",
        f"- **Estimated tokens:** ~{total_tok:,}",
    ]
    if top_files:
        md_lines.append(
            "- **Largest files:** " + ", ".join(f"`{p}` (~{t:,})" for p, t in top_files)
        )
    md_lines.extend(["", "## Directory Structure", "```text", tree_text, "```"])
    if not no_files:
        md_lines.extend(["", "## Files"])
        for _, items in grouped_files.items():
            for rp, c in items:
                ext = Path(rp).suffix.lstrip(".")
                md_lines.extend([f"### `{rp}`", f"```{ext}", c.rstrip(), "```", ""])
    if include_git_diff and git_diff_text:
        md_lines.extend(["", "## Git Diff", git_diff_text])
    digest_path.write_text("\n".join(md_lines).strip() + "\n", encoding="utf-8")
    return digest_path


def manage_directories_and_write(
    packets_out_dir: Path,
    backup_dir: Path,
    prefix: str,
    log_name: str,
    max_lines: int,
    reserve_lines: int,
    packets: List[List[str]],
    report: ZipCodeReport,
    delete_foreign_files: bool,
    logger: DualLogger,
    project_name: str = "project",
    nl_token: str = "~",
    indent_prefix: str = "^",
    indent_width: int = 4,
    split_rules_to_pkt_00: bool = False,
    style: str = "zipcode",
    no_files: bool = False,
    grouped_files: Optional[Dict[str, List[Tuple[str, str]]]] = None,
    include_git_diff: bool = False,
    git_diff_text: str = "",
    top_files_len: int = 5,
    token_count_tree_min: Optional[int] = None,
    selected_packet_indices: Optional[Set[int]] = None,
    template_text: str = "",
) -> bool:
    logger.dashboard_header("STORAGE & BACKUP ROTATION")
    try:
        packets_out_dir.mkdir(parents=True, exist_ok=True)
        backup_dir.mkdir(parents=True, exist_ok=True)
        logger.info(f"[✓] Packets folder : '{packets_out_dir}'")
        logger.info(f"[✓] Backup folder  : '{backup_dir}'")
    except OSError as exc:
        logger.error(
            f"[✗] Phase 0 (Folders) failed at '{packets_out_dir}' / '{backup_dir}': {exc}",
            "Check folder write permissions and ensure no regular file blocks the directory path.",
        )
        return False

    if delete_foreign_files:
        deleted_foreign = 0
        for folder in (packets_out_dir, backup_dir):
            try:
                for item in folder.iterdir():
                    if (
                        item.resolve() == backup_dir.resolve()
                        or item.resolve() == packets_out_dir.resolve()
                    ):
                        continue
                    if item.is_file() and not is_owned_packet_file(
                        item, prefix, log_name
                    ):
                        item.unlink()
                        deleted_foreign += 1
                        logger.info(
                            f"[✓] Deleted non-ZipCode file (-y --delete-files): '{item}'"
                        )
            except OSError as exc:
                logger.error(
                    f"[✗] Deleting non-ZipCode file in '{folder}' failed: {exc}",
                    "Close any process locking the file or check delete permissions.",
                )
                return False
        logger.info(
            f"[✓] Foreign-file cleanup complete: {deleted_foreign} non-ZipCode file(s) removed."
        )

    try:
        old_backup_packets = [
            p
            for p in backup_dir.iterdir()
            if p.is_file() and p.name.startswith(f"{prefix}_") and p.suffix == ".txt"
        ]
        for item in old_backup_packets:
            item.unlink()
        remaining_backup = [
            p
            for p in backup_dir.iterdir()
            if p.is_file() and p.name.startswith(f"{prefix}_") and p.suffix == ".txt"
        ]
        if remaining_backup:
            logger.error(
                f"[✗] Phase 1 (Delete Old Backup Packets) incomplete in '{backup_dir}': {len(remaining_backup)} left.",
                "Close any program holding a lock on files inside the backup folder and retry.",
            )
            return False
        logger.info(
            f"[✓] Phase 1 (Old Backup Cleared): {len(old_backup_packets)} old backup packet(s) removed."
        )
    except OSError as exc:
        logger.error(
            f"[✗] Phase 1 (Delete Old Backup Packets) failed in '{backup_dir}': {exc}",
            "Unlock or close programs using files in backup/ or check directory delete permissions.",
        )
        return False

    try:
        existing_packets = [
            f
            for f in packets_out_dir.iterdir()
            if f.is_file() and f.name.startswith(f"{prefix}_") and f.suffix == ".txt"
        ]
        for old_f in existing_packets:
            target = backup_dir / old_f.name
            if target.exists():
                target.unlink()
            old_f.replace(target)
        logger.info(
            f"[✓] Phase 2 (History Archived): {len(existing_packets)} previous packet(s) moved to backup."
        )
    except OSError as exc:
        logger.error(
            f"[✗] Phase 2 (Move to Backup) failed moving '{prefix}_*.txt' to '{backup_dir}': {exc}",
            "Ensure no program has an open handle on old packet files, then re-run.",
        )
        return False

    leftover = [
        f
        for f in packets_out_dir.iterdir()
        if f.is_file() and f.name.startswith(f"{prefix}_") and f.suffix == ".txt"
    ]
    if leftover:
        logger.error(
            f"[✗] Phase 3a (Verify Clean Output) failed: {len(leftover)} stale packet(s) remain in '{packets_out_dir}'.",
            "Check remaining files in output folder and confirm backup move completed.",
        )
        return False
    logger.info(
        "[✓] Phase 3a (Clean Output Verified): no stale packet files remain in packets folder."
    )

    logger.dashboard_header("PACKET GENERATION")
    try:
        total_chars = 0
        total_out_lines = 0
        written_packets = 0

        if split_rules_to_pkt_00:
            pkt00_file = packets_out_dir / f"{prefix}_00.txt"
            pkt00_payload = (
                build_rules_block(
                    project_name=project_name,
                    total_pkts=len(packets),
                    nl_token=nl_token,
                    indent_prefix=indent_prefix,
                    indent_width=indent_width,
                    end_signal=END_SIGNAL,
                    template_text=template_text,
                    usecase_key=report.usecase_key,
                )
                + "\n"
            )
            pkt00_file.write_text(pkt00_payload, encoding="utf-8")
            p00_lines = len(pkt00_payload.splitlines())
            total_out_lines += p00_lines
            total_chars += len(pkt00_payload)
            logger.info(
                f"  [✓] {pkt00_file.name:<15} | {p00_lines:>4} lines | {len(pkt00_payload):>9,} chars"
            )

        for idx, lines in enumerate(packets, start=1):
            if selected_packet_indices is not None and idx not in selected_packet_indices:
                continue
            out_file = packets_out_dir / f"{prefix}_{idx:02d}.txt"
            payload = "\n".join(lines).rstrip() + "\n"
            out_file.write_text(payload, encoding="utf-8")
            actual_lines = len(payload.splitlines())
            total_out_lines += actual_lines
            total_chars += len(payload)
            written_packets += 1
            logger.info(
                f"  [✓] {out_file.name:<15} | {actual_lines:>4} lines | {len(payload):>9,} chars"
            )

        manifest_path = packets_out_dir / MANIFEST_FILENAME
        _save_manifest_hashes(
            manifest_path,
            project_name,
            report.file_hashes,
            report.packet_meta,
            usecase_key=report.usecase_key,
        )
        logger.info(
            f"  [✓] {manifest_path.name:<15} | {len(report.file_hashes)} SHA-256 checksum(s)"
        )

        if style in {"markdown", "xml", "json"} and grouped_files is not None:
            ext_map = {"markdown": "md", "xml": "xml", "json": "json"}
            digest_file = (
                packets_out_dir.parent / f"{project_name}_digest.{ext_map[style]}"
            )
            if digest_file.exists():
                b_digest = backup_dir / digest_file.name
                if b_digest.exists():
                    b_digest.unlink()
                digest_file.replace(b_digest)
            write_side_digest(
                digest_path=digest_file,
                project_name=project_name,
                all_paths=report.included_files,
                grouped_files=grouped_files,
                file_tokens=report.file_tokens,
                style=style,
                no_files=no_files,
                include_git_diff=include_git_diff,
                git_diff_text=git_diff_text,
                top_files_len=top_files_len,
            )
            logger.info(f"  [✓] {digest_file.name:<15} | side digest ({style})")

        if token_count_tree_min is not None:
            logger.dashboard_header("TOKEN COUNT TREE")
            tree_str = build_directory_tree(
                report.included_files,
                file_tokens=report.file_tokens,
                min_tokens=token_count_tree_min,
            )
            for tline in tree_str.splitlines():
                logger.info(f"  {tline}")

        report.packet_count = written_packets
        report.total_chars = total_chars
        report.compressed_output_lines = total_out_lines
        usable_limit = max(35, max_lines - max(0, reserve_lines))
        logger.dashboard_header("SUMMARY & EFFICIENCY METRICS")
        logger.metric("Active Use Case", report.usecase_key)
        logger.metric(
            "Packets Created",
            f"{report.packet_count} (of {len(packets)} total) packet(s)"
            + (" + pkt_00" if split_rules_to_pkt_00 else " (rules in pkt 01)"),
        )
        if report.auto_skeleton_files:
            logger.metric(
                "Auto-Skeletonized",
                f"{len(report.auto_skeleton_files)} oversized file(s)",
            )
        if report.unchanged_delta_files:
            logger.metric(
                "Delta Mode Skipped",
                f"{len(report.unchanged_delta_files)} unchanged file(s)",
            )
        logger.metric(
            "Line Budget / Reserve",
            f"{usable_limit} usable / {max_lines} max ({reserve_lines} free lines for prompt)",
        )
        logger.metric("Original Code Lines", f"{report.original_code_lines:,}")
        logger.metric(
            "Compressed Output Lines",
            f"{report.compressed_output_lines:,} ({report.line_reduction_pct:.1f}% reduction)",
        )
        logger.metric(
            "Manual File-by-File Est.",
            f"~{report.manual_tokens:,} tokens ({report.manual_files_count} files, +{report.manual_cont_prompts} 'continued' prompts)",
        )
        logger.metric(
            "ZipCode Packet Tokens",
            f"~{report.packet_tokens:,} tokens ({report.packet_count + (1 if split_rules_to_pkt_00 else 0)} paste(s))",
        )
        logger.metric(
            "Tokens Saved",
            f"~{report.saved_tokens:,} tokens ({report.efficiency_pct:.1f}% efficiency gain)",
        )
        if report.secret_warnings:
            logger.metric("Secret Warnings", f"{len(report.secret_warnings)} match(es)")
        logger.info("-" * 64)
        return True
    except OSError as exc:
        logger.error(
            f"[✗] Phase 3b (Write Packets) failed in '{packets_out_dir}': {exc}",
            "Check disk space and write permissions on the output directory.",
        )
        return False


def print_author_info() -> None:
    print(
        f"""{APP_NAME} v{APP_VERSION} — Developer & Project Info
Developer : {AUTHOR_NAME}
Email     : {AUTHOR_EMAIL}
GitHub    : {AUTHOR_GITHUB}
LinkedIn  : {AUTHOR_LINKEDIN}
Note      : Keep any external API keys or credentials in .env or secrets."""
    )


def print_friendly_help() -> None:
    print(
        f"""{APP_NAME} v{APP_VERSION} — Prism Dynamic Use-Case Codebase & Text Packetizer
Usage:
  python zipcode.py [--folder <project_folder>] [--usecase <name|1-6>] [--switch-usecase]
  python zipcode.py --repo <git_url> [--usecase architecture]
  python zipcode.py --focus <file_or_symbol> [--usecase bug-hunt]
  python zipcode.py --decompress [--input <packet_file_or_dir>] [--output <restore_folder>]
  python zipcode.py --apply-response [--input <llm_reply_txt>] [--folder <project_folder>] [--dry-run]
  python zipcode.py --since-last-run [--folder <project_folder>]
  python zipcode.py --target-tokens 6000 [--folder <project_folder>]
  python zipcode.py --only-packets 1,3 [--folder <project_folder>]
  python zipcode.py --template <prompt_template.txt> [--folder <project_folder>]
  python zipcode.py --init-prompt-file [--draft-file <path>]
  python zipcode.py --compress-text [--input <txt_file>] [--output <out_folder>]
  python zipcode.py --decompress-text [--input <ztxt_file>] [--output <restore_folder>]
  python zipcode.py --fresh [--folder <project_folder>]
  python zipcode.py --author   (or --dev)
  python zipcode.py help       (or --help / -h)"""
    )


def parse_args() -> argparse.Namespace:
    if len(sys.argv) > 1 and sys.argv[1].lower() in {"help", "--help", "-h"}:
        print_friendly_help()
        sys.exit(0)

    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument(
        "--folder", type=Path, default=None, help="Target project folder path"
    )
    parser.add_argument(
        "--repo", type=str, default=None, help="Remote Git repository URL to clone & pack"
    )
    parser.add_argument(
        "--output", type=Path, default=None, help="Target output folder path"
    )
    parser.add_argument(
        "--input", type=Path, default=None, help="Input file/folder path"
    )
    parser.add_argument(
        "--usecase",
        "--use-case",
        dest="usecase",
        type=str,
        default=None,
        help="Use case (full-audit|architecture|bug-hunt|data-science|fast-context|custom or 1-6)",
    )
    parser.add_argument(
        "--switch-usecase",
        "--switch",
        dest="switch_usecase",
        action="store_true",
        help="Force interactive use-case switch menu and reset 5-run session",
    )
    parser.add_argument(
        "--decompress",
        nargs="?",
        const="__DEFAULT__",
        default=None,
        help="Decompress a packed codebase packet file or folder",
    )
    parser.add_argument(
        "--apply-response",
        action="store_true",
        help="Apply ~F:<path>...~E file updates from an LLM reply back to project files",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview --apply-response changes without modifying files",
    )
    parser.add_argument(
        "--since-last-run",
        action="store_true",
        help="Delta mode: pack only files added/modified since previous .zipcode_manifest.json",
    )
    parser.add_argument(
        "--target-tokens",
        type=int,
        default=None,
        help="Auto-tune --max-chars and --max-lines for a target token budget per packet",
    )
    parser.add_argument(
        "--focus",
        type=str,
        default=None,
        help="Prioritize files matching a target file or symbol name",
    )
    parser.add_argument(
        "--skeleton",
        action="store_true",
        help="Extract code declarations/signatures instead of full function bodies",
    )
    parser.add_argument(
        "--auto-skeleton-chars",
        type=int,
        default=60000,
        help="Auto-skeletonize single files larger than N chars (0 disables)",
    )
    parser.add_argument(
        "--smart-data",
        action="store_true",
        default=True,
        help="Summarize CSV/TSV/JSONL/IPYNB files with schema + samples (default: on)",
    )
    parser.add_argument(
        "--no-smart-data",
        dest="smart_data",
        action="store_false",
        help="Disable smart data/notebook summarization",
    )
    parser.add_argument(
        "--template",
        type=Path,
        default=None,
        help="Optional prompt/instruction file prepended to rules block",
    )
    parser.add_argument(
        "--only-packets",
        type=str,
        default=None,
        help="Comma-separated packet numbers to write (e.g. 1,3)",
    )
    parser.add_argument(
        "--with-tree",
        action="store_true",
        default=True,
        help="Embed directory tree header inside packet 01 (default: on)",
    )
    parser.add_argument(
        "--no-tree",
        dest="with_tree",
        action="store_false",
        help="Omit directory tree header from packet 01",
    )
    parser.add_argument(
        "--init-prompt-file", action="store_true", help="Create empty draft .txt"
    )
    parser.add_argument(
        "--draft-file", type=Path, default=None, help="Custom draft .txt path"
    )
    parser.add_argument(
        "--compress-text", action="store_true", help="Compress a .txt file"
    )
    parser.add_argument(
        "--decompress-text", action="store_true", help="Decompress a .ztxt.txt file"
    )
    parser.add_argument(
        "--fresh",
        "--start-fresh",
        dest="start_fresh",
        action="store_true",
        help="Reset workspace",
    )
    parser.add_argument(
        "--author",
        "--dev",
        dest="show_author",
        action="store_true",
        help="Show developer info",
    )
    parser.add_argument(
        "--self",
        "--include-self",
        dest="include_self",
        action="store_true",
        help="Include zipcode.py",
    )
    parser.add_argument(
        "--with-header",
        action="store_true",
        default=True,
        help="Include 1-line ~CODEC in packet 01 (default: on)",
    )
    parser.add_argument(
        "--no-header",
        dest="with_header",
        action="store_false",
        help="Omit 1-line ~CODEC from packet 01",
    )
    parser.add_argument(
        "--split-rules",
        action="store_true",
        help="Write rules to a separate <prefix>_00.txt instead of embedding in packet 01",
    )
    parser.add_argument(
        "--backup-dir", type=str, default="backup", help="Backup subfolder name"
    )
    parser.add_argument(
        "--prefix", type=str, default="packet", help="Packet filename prefix"
    )
    parser.add_argument(
        "--log-name", type=str, default="zipcode.log", help="Log filename"
    )
    parser.add_argument(
        "--max-lines", type=int, default=400, help="Max lines per packet"
    )
    parser.add_argument(
        "--reserve-lines", type=int, default=50, help="Lines reserved for prompt"
    )
    parser.add_argument(
        "--max-chars",
        type=int,
        default=24000,
        help="Max chars per packet (~6,000 tokens)",
    )
    parser.add_argument(
        "--max-segment-chars", type=int, default=1200, help="Max chars per packed line"
    )
    parser.add_argument(
        "--max-file-bytes",
        type=int,
        default=200000,
        help="Max single file size in bytes",
    )
    parser.add_argument(
        "--keep-comments", action="store_true", help="Keep comments instead of stripping"
    )
    parser.add_argument(
        "--no-pack-lines", action="store_true", help="Disable line packing"
    )
    parser.add_argument(
        "--indent-width", type=int, default=4, help="Spaces per indent level"
    )
    parser.add_argument(
        "--nl-token", type=str, default="~", help="Newline delimiter token"
    )
    parser.add_argument(
        "--indent-prefix", type=str, default="^", help="Indent level prefix token"
    )
    parser.add_argument(
        "--ignore-file", type=str, default=".packetignore", help="Extra ignore file"
    )
    parser.add_argument(
        "--include", nargs="*", default=[], help="Glob patterns to include"
    )
    parser.add_argument(
        "--ignore", nargs="*", default=[], help="Additional glob patterns to ignore"
    )
    parser.add_argument(
        "--include-fonts", action="store_true", help="Include font directories/files"
    )
    parser.add_argument(
        "--include-lockfiles", action="store_true", help="Include dependency lockfiles"
    )
    parser.add_argument(
        "--no-secret-scan", action="store_true", help="Disable secret/credential scan"
    )
    parser.add_argument(
        "--block-secrets",
        action="store_true",
        help="Exclude files flagged with potential secrets",
    )
    parser.add_argument(
        "--sort-by-git-changes",
        action="store_true",
        help="Sort files by git commit touch count",
    )
    parser.add_argument(
        "--include-git-diff",
        action="store_true",
        help="Include staged/unstaged git diff in side digest",
    )
    parser.add_argument(
        "--token-count-tree",
        nargs="?",
        const=0,
        type=int,
        default=None,
        help="Print directory token tree (optional min-token filter)",
    )
    parser.add_argument(
        "--top-files-len",
        type=int,
        default=5,
        help="Number of largest files in side digest summary",
    )
    parser.add_argument(
        "--style",
        choices=["zipcode", "markdown", "xml", "json"],
        default="zipcode",
        help="Optional side digest format alongside packets",
    )
    parser.add_argument(
        "--no-files",
        action="store_true",
        help="Emit tree/structure summary instead of file bodies",
    )
    parser.add_argument(
        "--encoding",
        type=str,
        default="auto",
        help="Tokenizer encoding (auto, o200k_base, cl100k_base, none)",
    )
    parser.add_argument(
        "--quiet", action="store_true", help="Suppress non-error console output"
    )
    parser.add_argument(
        "--delete-files",
        action="store_true",
        help="Delete non-ZipCode files (requires -y)",
    )
    parser.add_argument(
        "-y",
        "--yes",
        action="store_true",
        help="Confirm --delete-files non-interactively",
    )

    args = parser.parse_args()
    args._explicit_skeleton = bool(args.skeleton)
    if args.show_author:
        print_author_info()
        sys.exit(0)
    if args.delete_files and not args.yes:
        print(
            "[✗] --delete-files requires -y (--yes) to run without prompting. No files were deleted.",
            file=sys.stderr,
        )
        sys.exit(1)
    if args.target_tokens is not None and args.target_tokens >= 500:
        args.max_chars = max(2000, args.target_tokens * 4)
        args.max_lines = max(80, args.target_tokens // 12)
    return args


def _resolve_target_path(raw: Optional[Path], base: Path, fallback_rel: Path) -> Path:
    if raw is None or str(raw) in ("", "__DEFAULT__"):
        return (base / fallback_rel).resolve()
    return ((base / raw) if not raw.is_absolute() else raw).resolve()


def main() -> None:
    args = parse_args()
    script_path = Path(__file__).resolve()
    script_root = script_path.parent
    ui = TerminalUI(quiet=args.quiet)

    session_file = script_root / SESSION_FILENAME
    active_usecase, uc_reason = resolve_effective_usecase(args, session_file, ui)
    apply_usecase_to_args(args, active_usecase)
    pack_lines = not args.no_pack_lines

    if args.start_fresh:
        target_root = (
            args.folder if args.folder is not None else script_root
        ).resolve()
        if args.folder is None and is_protected_system_path(target_root):
            print(
                f"[✗] Blocked implicit --fresh fallback on protected/root path: '{target_root}'.",
                file=sys.stderr,
            )
            sys.exit(1)
        start_fresh_workspace(
            target_root=target_root,
            backup_dir_name=args.backup_dir,
            log_name=args.log_name,
        )
        return

    if args.init_prompt_file:
        draft_target = _resolve_target_path(
            args.draft_file, script_root, Path("inputs/text_drafts/prompt_draft.txt")
        )
        init_prompt_draft_file(draft_target)
        return

    if args.compress_text:
        in_txt = _resolve_target_path(
            args.input, script_root, Path("inputs/text_drafts/prompt_draft.txt")
        )
        out_txt_dir = _resolve_target_path(
            args.output, script_root, Path("outputs/text_compressed")
        )
        compress_text_file_to_folder(
            input_txt=in_txt,
            out_folder=out_txt_dir,
            nl_token=args.nl_token,
            indent_prefix=args.indent_prefix,
            indent_width=args.indent_width,
            max_segment_chars=args.max_segment_chars,
        )
        return

    if args.decompress_text:
        in_ztxt = _resolve_target_path(
            args.input,
            script_root,
            Path("outputs/text_compressed/prompt_draft.ztxt.txt"),
        )
        out_restored_dir = _resolve_target_path(
            args.output, script_root, Path("outputs/text_restored")
        )
        decompress_text_file_to_folder(
            compressed_txt=in_ztxt,
            out_folder=out_restored_dir,
            indent_width=args.indent_width,
        )
        return

    if args.apply_response:
        target_proj = (
            args.folder if args.folder is not None else script_root
        ).resolve()
        if is_protected_system_path(target_proj):
            print(
                f"[✗] Refusing to apply LLM response onto protected path: '{target_proj}'.",
                file=sys.stderr,
            )
            sys.exit(1)
        resp_path = _resolve_target_path(
            args.input, script_root, Path("inputs/text_drafts/llm_response.txt")
        )
        apply_llm_response_to_project(
            response_file=resp_path,
            project_root=target_proj,
            backup_dir=(target_proj / "outputs" / args.backup_dir).resolve(),
            indent_width=args.indent_width,
            nl_token=args.nl_token,
            indent_prefix=args.indent_prefix,
            dry_run=args.dry_run,
        )
        return

    if args.decompress is not None:
        if args.input is not None:
            pkt_source: Optional[Path] = args.input
        elif str(args.decompress) != "__DEFAULT__":
            pkt_source = Path(str(args.decompress))
        else:
            pkt_source = _resolve_default_packet_file(script_root, args.prefix)
        in_pkt = _resolve_target_path(
            pkt_source,
            script_root,
            Path(f"inputs/codebase_packets/{args.prefix}_01.txt"),
        )
        out_restore_dir = _resolve_target_path(
            args.output, script_root, Path("outputs/codebase_restored")
        )
        decode_packet_sources(
            packet_source=in_pkt,
            out_dir=out_restore_dir,
            prefix=args.prefix,
            indent_width=args.indent_width,
            nl_token=args.nl_token,
            indent_prefix=args.indent_prefix,
        )
        return

    temp_ctx: Optional[tempfile.TemporaryDirectory] = None
    remote_name: Optional[str] = None
    if args.repo:
        temp_ctx = tempfile.TemporaryDirectory(prefix="zipcode_repo_")
        root, remote_name = _clone_remote_repo(args.repo, Path(temp_ctx.name))
        explicit_folder = True
    else:
        explicit_folder = args.folder is not None
        root = (args.folder if explicit_folder else script_root).resolve()

    try:
        if not explicit_folder and is_protected_system_path(root):
            print(
                f"[✗] Blocked implicit --folder fallback on protected/root path: '{root}'.",
                file=sys.stderr,
            )
            print(
                "Pass --folder <project_path> explicitly if you intentionally want to target this directory.",
                file=sys.stderr,
            )
            sys.exit(1)

        if not explicit_folder:
            ensure_clean_workspace(
                target_root=script_root,
                backup_dir_name=args.backup_dir,
                log_name=args.log_name,
                wipe_existing=False,
            )

        project_name = remote_name or root.name

        if args.output is None:
            out_root = (
                (script_root / "outputs" / project_name).resolve()
                if args.repo
                else (root / "outputs").resolve()
            )
            packets_out_dir = (out_root / "packets").resolve()
        else:
            resolved_out = (
                (root / args.output) if not args.output.is_absolute() else args.output
            ).resolve()
            out_root = resolved_out
            packets_out_dir = resolved_out

        backup_dir = out_root / args.backup_dir
        log_path = out_root / args.log_name
        logger = DualLogger(
            log_path=log_path,
            backup_dir=backup_dir,
            log_name=args.log_name,
            quiet=args.quiet,
        )
        logger.dashboard_header(f"{APP_NAME} v{APP_VERSION} RUN DASHBOARD")
        logger.metric("Started At", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
        logger.metric("Use Case", f"{active_usecase} ({uc_reason})")
        logger.metric(
            "Input (Read From)",
            f"{args.repo or root} ({'remote' if args.repo else ('explicit' if explicit_folder else 'zipcode root')})",
        )
        logger.metric("Output (Written To)", f"{packets_out_dir}")
        logger.metric(
            "Include Self", "Yes (--self)" if args.include_self else "No (skipped)"
        )

        if not root.is_dir():
            logger.error(
                f"[✗] Invalid --folder directory: '{root}'",
                "Pass an existing project folder via --folder.",
            )
            sys.exit(1)

        prior_hashes = (
            _load_manifest_hashes(packets_out_dir / MANIFEST_FILENAME)
            if args.since_last_run
            else None
        )
        unchanged_delta: List[str] = []
        auto_skeleton_files: List[str] = []
        packet_meta: List[Dict[str, object]] = []
        secret_warnings: List[Tuple[str, str]] = []
        file_tokens_map: Dict[str, int] = {}
        file_hashes_map: Dict[str, str] = {}
        excluded_files: List[Path] = [] if args.include_self else [script_path]
        grouped, all_paths, excluded_entries, original_lines_total = (
            collect_grouped_files(
                root=root,
                excluded_abs_dirs=[
                    out_root.resolve(),
                    packets_out_dir.resolve(),
                    backup_dir.resolve(),
                    (root / "llm_packets").resolve(),
                ],
                excluded_abs_files=excluded_files,
                max_file_bytes=args.max_file_bytes,
                extra_ignore_file=args.ignore_file,
                logger=logger,
                include_globs=args.include,
                ignore_globs=args.ignore,
                include_fonts=args.include_fonts,
                include_lockfiles=args.include_lockfiles,
                scan_for_secrets=not args.no_secret_scan,
                block_secrets=args.block_secrets,
                sort_by_git_changes=args.sort_by_git_changes,
                focus_query=args.focus,
                encoding_name=args.encoding,
                secret_warnings=secret_warnings,
                file_tokens_out=file_tokens_map,
                file_hashes_out=file_hashes_map,
                prior_hashes=prior_hashes,
                unchanged_delta_out=unchanged_delta,
            )
        )
        if not grouped and not (args.since_last_run and unchanged_delta):
            logger.error(
                "[✗] No eligible project files found to pack.",
                "Add project files to --folder or pass --self to pack zipcode.py itself.",
            )
            sys.exit(1)

        usable_limit = max(35, args.max_lines - max(0, args.reserve_lines))
        manual_tokens, manual_files_count, manual_cont_prompts = (
            compute_manual_file_by_file_tokens(
                grouped_files=grouped,
                usable_limit=usable_limit,
                encoding_name=args.encoding,
            )
        )
        report = ZipCodeReport(
            usecase_key=active_usecase,
            included_files=all_paths,
            excluded_entries=excluded_entries,
            unchanged_delta_files=unchanged_delta,
            auto_skeleton_files=auto_skeleton_files,
            original_code_lines=original_lines_total,
            manual_tokens=manual_tokens,
            manual_files_count=manual_files_count,
            manual_cont_prompts=manual_cont_prompts,
            file_tokens=file_tokens_map,
            file_hashes=file_hashes_map,
            packet_meta=packet_meta,
            secret_warnings=secret_warnings,
        )

        _, git_diff_text = (
            _collect_git_metadata(root) if args.include_git_diff else ({}, "")
        )

        changed_only_set = (
            {rp for items in grouped.values() for rp, _ in items}
            if args.since_last_run
            else None
        )

        template_text = ""
        if args.template is not None:
            tpl_resolved = _resolve_target_path(
                args.template, script_root, args.template
            )
            if tpl_resolved.is_file():
                template_text = tpl_resolved.read_text(
                    encoding="utf-8", errors="replace"
                )
            else:
                logger.warn(f"[!] Template file not found: '{tpl_resolved}'")

        selected_pkts: Optional[Set[int]] = None
        if args.only_packets:
            parsed_ids = {
                int(x.strip())
                for x in args.only_packets.split(",")
                if x.strip().isdigit() and int(x.strip()) > 0
            }
            if parsed_ids:
                selected_pkts = parsed_ids

        embed_rules = not args.split_rules
        packets = build_minimal_packets(
            project_name=project_name,
            all_paths=all_paths,
            grouped_files=grouped,
            max_lines=args.max_lines,
            reserve_lines=args.reserve_lines,
            max_chars=args.max_chars,
            strip_comments=not args.keep_comments,
            pack_lines=pack_lines,
            indent_width=args.indent_width,
            nl_token=args.nl_token,
            indent_prefix=args.indent_prefix,
            max_segment_chars=args.max_segment_chars,
            with_header=args.with_header,
            end_signal=END_SIGNAL,
            embed_rules_in_pkt_01=embed_rules,
            no_files=args.no_files,
            include_tree_in_pkt_01=bool(args.with_tree or args.since_last_run),
            changed_only_set=changed_only_set,
            file_tokens=file_tokens_map,
            encoding_name=args.encoding,
            skeleton_mode=args.skeleton,
            smart_data=args.smart_data,
            auto_skeleton_chars=args.auto_skeleton_chars,
            auto_skeleton_out=auto_skeleton_files,
            template_text=template_text,
            usecase_key=active_usecase,
            packet_meta_out=packet_meta,
        )
        ok = manage_directories_and_write(
            packets_out_dir=packets_out_dir,
            backup_dir=backup_dir,
            prefix=args.prefix,
            log_name=args.log_name,
            max_lines=args.max_lines,
            reserve_lines=args.reserve_lines,
            packets=packets,
            report=report,
            delete_foreign_files=bool(args.delete_files and args.yes),
            logger=logger,
            project_name=project_name,
            nl_token=args.nl_token,
            indent_prefix=args.indent_prefix,
            indent_width=args.indent_width,
            split_rules_to_pkt_00=args.split_rules,
            style=args.style,
            no_files=args.no_files,
            grouped_files=grouped,
            include_git_diff=args.include_git_diff,
            git_diff_text=git_diff_text,
            top_files_len=args.top_files_len,
            token_count_tree_min=args.token_count_tree,
            selected_packet_indices=selected_pkts,
            template_text=template_text,
        )
        if not ok:
            logger.error(
                f"[✗] Run aborted. Check log file at '{log_path}' for exact error & fix.",
                "Resolve the failed phase above and re-run.",
            )
            sys.exit(1)
    finally:
        if temp_ctx is not None:
            temp_ctx.cleanup()


if __name__ == "__main__":
    main()
