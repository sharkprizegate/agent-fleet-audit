"""Shared helpers: config, file tree (working tree or git index), parsing, scoring."""
import datetime
import json
import os
import re
import subprocess
from collections import Counter

VERSION = "0.2.1"
BT = chr(96)


class ConfigError(Exception):
    """Raised for unusable configuration (exit code 2)."""


DEFAULTS = {
    "rule_files": [],
    "agent_files": None,
    "skills_dir": None,
    "skill_glob": "*/SKILL.md",
    "skill_name_required": True,
    "roster_file": None,
    "owners_file": None,
    "invariants_file": None,
    "hooks_dirs": [],
    "hook_files": [],
    "ci_files": [],
    "audit_script": None,
    "routines_export": None,
    "telemetry_file": None,
    "denylist_file": None,
    "publish_set": [],
    "leak_allow": [],
    "clock_sources": [],
    "lessons_heading": "## Lessons",
    "min_score": 8.0,
    "drift_ceiling": None,
    "max_age_days": {"telemetry": 1, "pending_decision": 3, "dated_rule": 14},
    "max_file_kb": 48,
    "today": None,
    "contradiction_pairs": [],
    "dead_systems": [],
    "shared_paths": [],
    "path_fallback_dirs": [],
    "provenance_patterns": [],
    "checker_patterns": [],
    "approvers": [],
    "proofs": [],
    "archive_pointer": r"^>\s*Archived? (?:to|from|at|in)\b",
    "owned_set": None,
    "roster_columns": None,
    "extra_owner_rules": [],
    "agent_aliases": {},
    "roster_only_agents": [],
    "path_aliases": [],
    "clock_check_agents": True,
}

STR_LIST = ("rule_files", "hooks_dirs", "hook_files", "ci_files", "publish_set", "clock_sources", "dead_systems",
            "shared_paths", "path_fallback_dirs", "provenance_patterns", "checker_patterns", "approvers",
            "roster_only_agents", "path_aliases")
OPT_STR = ("skills_dir", "roster_file", "owners_file", "invariants_file", "audit_script", "routines_export",
           "telemetry_file", "denylist_file", "lessons_heading", "archive_pointer")
STR_OR_LIST = ("agent_files", "owned_set", "skill_glob")
BOOLS = ("skill_name_required", "clock_check_agents")
LEAK_ID = re.compile(r"^LEAK-[A-Z0-9]+$")


def _fail(key, want):
    raise ConfigError("config key %r must be %s" % (key, want))


def _is_str_list(val):
    return isinstance(val, list) and all(isinstance(x, str) for x in val)


def _is_num(val):
    return isinstance(val, (int, float)) and not isinstance(val, bool)


def _regex(key, pattern, flags=0):
    try:
        return re.compile(pattern, flags)
    except (re.error, TypeError) as exc:
        raise ConfigError("config key %r has an invalid regex %r: %s" % (key, pattern, exc))


def validate(cfg):
    """Type-check every known key and pre-compile config regexes (ConfigError on any problem)."""
    if not isinstance(cfg.get("root"), str):
        _fail("root", "a string")
    for k in STR_LIST:
        if not _is_str_list(cfg[k]):
            _fail(k, "a list of strings")
    for k in OPT_STR:
        if cfg[k] is not None and not isinstance(cfg[k], str):
            _fail(k, "a string or null")
    for k in STR_OR_LIST:
        v = cfg[k]
        if v is not None and not isinstance(v, str) and not _is_str_list(v):
            _fail(k, "a string, a list of strings or null")
    for k in BOOLS:
        if not isinstance(cfg[k], bool):
            _fail(k, "true or false")
    if not _is_num(cfg["min_score"]):
        _fail("min_score", "a number")
    if cfg["drift_ceiling"] is not None and not _is_num(cfg["drift_ceiling"]):
        _fail("drift_ceiling", "a number or null")
    mk = cfg["max_file_kb"]
    if isinstance(mk, bool) or not isinstance(mk, int) or mk < 1:
        _fail("max_file_kb", "a positive integer")
    for k, v in cfg["max_age_days"].items():
        if isinstance(v, bool) or not isinstance(v, int) or v < 0:
            _fail("max_age_days." + str(k), "a non-negative integer")
    rc = cfg["roster_columns"]
    if rc is not None and (not isinstance(rc, dict) or any(
            k not in ("agent", "file", "writes") or (v is not None and not isinstance(v, str)) for k, v in rc.items())):
        _fail("roster_columns", "an object mapping agent/file/writes to header names")
    aa = cfg["agent_aliases"]
    if not isinstance(aa, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in aa.items()):
        _fail("agent_aliases", "an object of strings")
    eo = cfg["extra_owner_rules"]
    if not isinstance(eo, list) or not all(_is_str_list(r) and len(r) == 2 for r in eo):
        _fail("extra_owner_rules", "a list of [pattern, owner] pairs")
    pr = cfg["proofs"]
    if not isinstance(pr, list) or not all(
            isinstance(p, dict) and all(isinstance(p.get(k), str) for k in ("orig", "live", "archive")) for p in pr):
        _fail("proofs", "a list of {orig, live, archive} objects")
    cfg["_prov"] = [_regex("provenance_patterns", p) for p in cfg["provenance_patterns"]]
    cfg["_pointer"] = _regex("archive_pointer", cfg["archive_pointer"]) if cfg["archive_pointer"] else None
    pairs = cfg["contradiction_pairs"]
    if not isinstance(pairs, list):
        _fail("contradiction_pairs", "a list of {id, a, b} objects")
    cfg["_contra"] = []
    for i, pair in enumerate(pairs):
        if not isinstance(pair, dict) or not isinstance(pair.get("a"), str) or not isinstance(pair.get("b"), str) \
                or not isinstance(pair.get("id", ""), str):
            _fail("contradiction_pairs[%d]" % i, "an object with string 'a' and 'b' (and optional 'id')")
        cfg["_contra"].append((pair.get("id") or "pair-%d" % (i + 1),
                               _regex("contradiction_pairs[%d].a" % i, pair["a"], re.I),
                               _regex("contradiction_pairs[%d].b" % i, pair["b"], re.I)))
    allow = cfg["leak_allow"]
    if not isinstance(allow, list):
        _fail("leak_allow", "a list")
    cfg["_leak_allow"] = []
    for i, entry in enumerate(allow):
        if isinstance(entry, dict):
            check, pat = entry.get("check", entry.get("check_id")), entry.get("glob")
        elif _is_str_list(entry) and len(entry) == 2:
            check, pat = entry
        else:
            check = pat = None
        if not isinstance(check, str) or not LEAK_ID.match(check) or not isinstance(pat, str) or not pat:
            _fail("leak_allow[%d]" % i, "{check: LEAK-..., glob: <pattern>} or [LEAK-..., <pattern>]")
        cfg["_leak_allow"].append((check, pat))
    return cfg


def load_config(path):
    """Load and validate a fleet config; every path in it is relative to its root."""
    if not path or not os.path.isfile(path):
        raise ConfigError("config file not found: %s" % path)
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except ValueError as exc:
        raise ConfigError("config is not valid JSON: %s" % exc)
    except OSError as exc:
        raise ConfigError("config cannot be read: %s" % exc)
    if not isinstance(data, dict) or "root" not in data:
        raise ConfigError("config must be an object with a 'root' key")
    cfg = dict(DEFAULTS)
    cfg["max_age_days"] = dict(DEFAULTS["max_age_days"])
    for key, val in data.items():
        if key == "max_age_days":
            if not isinstance(val, dict):
                _fail("max_age_days", "an object")
            cfg["max_age_days"].update(val)
        else:
            cfg[key] = val
    validate(cfg)
    base = os.path.dirname(os.path.abspath(path))
    root = os.path.normpath(os.path.join(base, os.path.expanduser(cfg["root"])))
    if not os.path.isdir(root):
        raise ConfigError("root is not a directory: %s" % cfg["root"])
    cfg["root"] = root
    if cfg.get("today"):
        try:
            cfg["today"] = datetime.date.fromisoformat(str(cfg["today"]))
        except ValueError:
            raise ConfigError("today must be YYYY-MM-DD")
    else:
        cfg["today"] = datetime.date.today()
    return cfg


def as_list(val):
    if val is None:
        return []
    if isinstance(val, str):
        return [val]
    return list(val)


def norm_rel(path):
    """Normalise a root-relative path; None when absolute or escaping the root."""
    if path is None:
        return None
    p = str(path).strip().replace("\\", "/")
    if not p or p.startswith("/") or p.startswith("~") or re.match(r"^[A-Za-z]:", p):
        return None
    parts = []
    for part in p.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if not parts:
                return None
            parts.pop()
        else:
            parts.append(part)
    return "/".join(parts) if parts else None


_GLOB_CACHE = {}


def glob_re(pattern):
    """'*' matches within one path segment, '**' across segments."""
    if pattern in _GLOB_CACHE:
        return _GLOB_CACHE[pattern]
    out, i = [], 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
            continue
        if pattern.startswith("**", i):
            out.append(".*")
            i += 2
            continue
        c = pattern[i]
        out.append("[^/]*" if c == "*" else "[^/]" if c == "?" else re.escape(c))
        i += 1
    rx = re.compile("^" + "".join(out) + "$")
    _GLOB_CACHE[pattern] = rx
    return rx


class Tree:
    """Read-only view of the target: the working tree, or the git index with --staged.

    In staged mode both the file list and file contents come from the index (regular
    blobs only: modes 100644/100755); untracked files, symlinks and submodules are
    ignored. Paths are relative to the root even when the root is a subdirectory or a
    worktree. '.git/hooks' always resolves through 'git rev-parse --git-path hooks'.
    """

    def __init__(self, root, staged=False):
        self.root = root
        self.staged = staged
        self._files = None
        self._set = None
        self._blobs = {}
        self._hooks = None

    def _git(self, *args, check=True):
        try:
            res = subprocess.run(["git", "-C", self.root] + list(args), capture_output=True, check=False)
        except OSError as exc:
            if check:
                raise ConfigError("git unavailable: %s" % exc)
            return None
        if res.returncode != 0:
            if check:
                raise ConfigError("git %s failed: %s" % (args[0], res.stderr.decode("utf-8", "replace").strip()))
            return None
        return res.stdout

    def files(self):
        if self._files is None:
            files = []
            if self.staged:
                for entry in self._git("ls-files", "-s", "-z", "--cached").split(b"\0"):
                    if not entry or b"\t" not in entry:
                        continue
                    meta, path = entry.split(b"\t", 1)
                    mode, sha, stage = meta.split()
                    if mode in (b"100644", b"100755") and stage in (b"0", b"2"):
                        rel = path.decode("utf-8", "replace")
                        if rel not in self._blobs:
                            files.append(rel)
                        self._blobs[rel] = sha.decode()
            else:
                for dirpath, dirnames, filenames in os.walk(self.root):
                    dirnames[:] = sorted(d for d in dirnames if d != ".git")
                    rel = os.path.relpath(dirpath, self.root).replace(os.sep, "/")
                    for name in filenames:
                        files.append(name if rel == "." else rel + "/" + name)
            self._files = sorted(files)
            self._set = set(self._files)
        return self._files

    def hooks_dir(self):
        if self._hooks is None:
            local = os.path.join(self.root, ".git", "hooks")
            out = None if os.path.isdir(local) else self._git("rev-parse", "--git-path", "hooks", check=False)
            path = out.decode("utf-8", "replace").strip() if out else ""
            self._hooks = os.path.normpath(os.path.join(self.root, path)) if path else local
        return self._hooks

    @staticmethod
    def _is_meta(rel):
        return rel == ".git" or rel.startswith(".git/")

    def _disk(self, rel):
        if rel == ".git/hooks" or rel.startswith(".git/hooks/"):
            return os.path.join(self.hooks_dir(), *rel.split("/")[2:])
        return os.path.join(self.root, *rel.split("/"))

    def exists(self, rel):
        rel = norm_rel(rel)
        if rel is None:
            return False
        if self.staged and not self._is_meta(rel):
            self.files()
            return rel in self._set
        return os.path.isfile(self._disk(rel))

    def read(self, rel):
        """Text of a file, or None when it does not exist (never raises)."""
        rel = norm_rel(rel)
        if rel is None or not self.exists(rel):
            return None
        if self.staged and not self._is_meta(rel):
            return self._git("cat-file", "blob", self._blobs[rel]).decode("utf-8", "replace")
        try:
            with open(self._disk(rel), encoding="utf-8", errors="replace") as fh:
                return fh.read()
        except OSError:
            return None

    def size(self, rel):
        text = self.read(rel)
        return 0 if text is None else len(text.encode("utf-8"))

    def isdir(self, rel):
        if rel in (".", "", "./"):
            return True
        rel = norm_rel(rel)
        if rel is None:
            return False
        if self._is_meta(rel) or not self.staged:
            return os.path.isdir(self._disk(rel))
        prefix = rel + "/"
        return any(f.startswith(prefix) for f in self.files())

    def glob(self, pattern):
        rx = glob_re(pattern)
        return [f for f in self.files() if rx.match(f)]

    def glob_all(self, patterns):
        seen = []
        for pat in as_list(patterns):
            for f in self.glob(pat):
                if f not in seen:
                    seen.append(f)
        return seen


class Finding:
    __slots__ = ("check", "severity", "file", "line", "message", "fix")

    def __init__(self, check, severity, file, line, message, fix):
        self.check, self.severity, self.file = check, severity, file or ""
        self.line, self.message, self.fix = int(line or 0), message, fix

    def to_dict(self):
        return {k: getattr(self, k) for k in self.__slots__}


def maker(checks):
    """Return f(check, file, line, message) bound to a dimension's CHECKS table."""
    def make(check, file, line, message):
        severity, _explain, fix = checks[check]
        return Finding(check, severity, file, line, message, fix)
    return make


def score(findings):
    hard = sum(1 for f in findings if f.severity == "hard")
    soft = len(findings) - hard
    s = max(0, 10 - 3 * hard - soft)
    return min(s, 7) if hard else s


class Context:
    def __init__(self, cfg, tree):
        self.cfg, self.tree = cfg, tree
        self.today = cfg["today"]
        self.warnings = []


# ---- clocks -------------------------------------------------------------
_CLOCK = re.compile(r"(?<![\d:.])(\d{1,2}):(\d{2})(?:\s*([ap])\.?m\.?)?(?![\d:])", re.I)
_HOUR_AMPM = re.compile(r"(?<![\d:.])(\d{1,2})\s*([ap])\.?m\b\.?", re.I)
_BARE = re.compile(r"^\s*(\d{1,2})\s*$")


def to_24h(hour, minute, ampm):
    h, m = int(hour), int(minute)
    if ampm:
        if not 1 <= h <= 12:
            return None
        h = h % 12 + (12 if ampm.lower() == "p" else 0)
    if h > 23 or m > 59:
        return None
    return "%02d:%02d" % (h, m)


def parse_clocks(text, prose=True):
    """All clock times in text as 'HH:MM'. Handles H:MM, HH:MM and optional am/pm
    (12am -> 00:00). Prose mode skips bare hours; strict mode accepts a lone hour."""
    out, spans = [], []
    for m in _CLOCK.finditer(text):
        t = to_24h(m.group(1), m.group(2), m.group(3))
        if t:
            out.append(t)
        spans.append(m.span())
    for m in _HOUR_AMPM.finditer(text):
        if any(a <= m.start() < b for a, b in spans):
            continue
        t = to_24h(m.group(1), 0, m.group(2))
        if t:
            out.append(t)
    if not prose and not out:
        b = _BARE.match(text)
        if b:
            t = to_24h(b.group(1), 0, None)
            if t:
                out.append(t)
    return out


FENCE = re.compile(r"^\s{0,3}(" + BT * 3 + r"|~~~)")
TIME_COL = re.compile(r"(?i)\b(?:time|clock|schedule|when|cron|at)\b")
SEP_ROW = re.compile(r"^\|?\s*:?-{2,}:?\s*(?:\|\s*:?-{2,}:?\s*)*\|?\s*$")


def strip_fences(text):
    """Blank out fenced code blocks, keeping line numbers."""
    out, fence = [], None
    for line in text.splitlines():
        m = FENCE.match(line)
        if fence:
            if m and m.group(1) == fence:
                fence = None
            out.append("")
            continue
        if m:
            fence = m.group(1)
            out.append("")
            continue
        out.append(line)
    return "\n".join(out)


def clocks_in_doc(text):
    """Clocks with line numbers. Fenced code is skipped; table cells in time/clock/schedule
    columns parse in strict mode (a lone hour counts), every other cell and prose line in
    prose mode (bare integers never count)."""
    res = []
    lines = strip_fences(text).splitlines()
    time_cols = None
    for i, line in enumerate(lines):
        s = line.strip()
        if not s.startswith("|"):
            time_cols = None
            for t in parse_clocks(line, prose=True):
                res.append((i + 1, t))
            continue
        if SEP_ROW.match(s):
            continue
        cells = [c.strip() for c in s.strip("|").split("|")]
        nxt = lines[i + 1].strip() if i + 1 < len(lines) else ""
        if time_cols is None and SEP_ROW.match(nxt):
            time_cols = {j for j, c in enumerate(cells) if TIME_COL.search(c)}
            continue
        for j, cell in enumerate(cells):
            for t in parse_clocks(cell.strip(BT), prose=j not in (time_cols or set())):
                res.append((i + 1, t))
    return res


# ---- markdown structure -------------------------------------------------
def section_lines(text, heading):
    """Yield (lineno, line, inside_heading_section)."""
    level = len(heading) - len(heading.lstrip("#")) if heading else 0
    title = heading.lstrip("#").strip().lower() if heading else None
    inside = False
    for no, line in enumerate(text.splitlines(), 1):
        m = re.match(r"^(#{1,6})\s+(.*)$", line)
        if m and title is not None:
            lv = len(m.group(1))
            if m.group(2).strip().lower() == title and lv == level:
                inside = True
                yield no, line, True
                continue
            if inside and lv <= level:
                inside = False
        yield no, line, inside


def parse_table(text, key_col):
    """Rows of the first markdown table whose header has key_col, as lowercase-keyed dicts."""
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if not line.lstrip().startswith("|"):
            continue
        header = [c.strip().lower() for c in line.strip().strip("|").split("|")]
        if key_col not in header:
            continue
        rows = []
        for j in range(i + 1, len(lines)):
            row = lines[j].strip()
            if not row.startswith("|"):
                break
            cells = [c.strip() for c in row.strip("|").split("|")]
            if all(re.match(r"^:?-{2,}:?$", c) for c in cells if c):
                continue
            rows.append((j + 1, dict(zip(header, cells))))
        return rows
    return []


def split_paths(cell):
    """Split a table cell into (path, line_scoped) items; backticks and notes stripped."""
    out = []
    for raw in re.split(r",", cell or ""):
        item = raw.strip()
        if not item:
            continue
        scoped = bool(re.search(r"\(line[- ]scoped\)", item, re.I))
        item = re.sub(r"\([^)]*\)", "", item).strip().strip(BT).strip()
        if item:
            out.append((item, scoped))
    return out


# ---- owners and roster --------------------------------------------------
def parse_owners(text):
    """[(lineno, pattern, owner)]. Accepts 'pattern owner' lines or a Path|Owner table."""
    rules = []
    table = parse_table(text, "path")
    if table and any("owner" in r for _, r in table):
        for no, row in table:
            owner = re.sub(r"\(.*?\)", "", row.get("owner", "")).strip().split()
            if not owner:
                continue
            for path, _ in split_paths(row.get("path", "")):
                rules.append((no, path, owner[0].strip(BT)))
        return rules
    for no, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#") or s.startswith("|"):
            continue
        s = re.sub(r"^[-*]\s+", "", s)
        parts = s.replace(BT, "").split()
        if len(parts) >= 2:
            rules.append((no, parts[0], parts[1]))
    return rules


SELF_OWNERS = {"that", "self", "itself"}
PLACEHOLDER = re.compile(r"<[^<>/]+>")


def owner_rules(cfg, text):
    """Config extra_owner_rules ([pattern, owner] pairs, lowest precedence) + the owners file."""
    extra = [(0, str(r[0]), str(r[1])) for r in (cfg.get("extra_owner_rules") or []) if len(r) == 2]
    return extra + parse_owners(text or "")


def owner_of(path, rules):
    """Last matching rule wins (CODEOWNERS style); directory rules end with '/'.
    A '<name>' placeholder in a pattern matches one segment; an owner of 'self'/'that'
    resolves to that file's own stem (per-agent self-ownership)."""
    found = None
    p = path.rstrip("/")
    for _no, pat, owner in rules:
        hit = False
        if PLACEHOLDER.search(pat):
            hit = bool(glob_re(PLACEHOLDER.sub("*", pat)).match(p))
        elif pat.endswith("/"):
            base = pat.rstrip("/")
            hit = p == base or p.startswith(base + "/")
        else:
            hit = bool(glob_re(pat).match(p)) or pat.rstrip("/") == p
        if hit:
            found = p.rsplit("/", 1)[-1].rsplit(".", 1)[0] if owner.lower() in SELF_OWNERS else owner
    return found


def slug(name):
    """Lowercase, parentheticals dropped, spaces to dashes ('Night Owl (lead)' -> 'night-owl')."""
    return re.sub(r"\s+", "-", re.sub(r"\(.*?\)", "", name or "").strip().strip(BT).lower())


def path_like(item):
    return "/" in item or bool(re.search(r"\.[A-Za-z0-9]{1,5}$", item))


def parse_roster(text, columns=None):
    """[(lineno, agent, file, [(write_path, line_scoped)])] from the roster table.
    columns maps agent/file/writes to header names (default: the same names);
    only path-like write items are kept."""
    cols = {"agent": "agent", "file": "file", "writes": "writes"}
    cols.update({k: (v.lower() if v else None) for k, v in (columns or {}).items()})
    out = []
    for no, row in parse_table(text, cols["agent"]):
        agent = re.sub(r"\(.*?\)", "", row.get(cols["agent"], "")).strip().strip(BT)
        if not agent:
            continue
        file = row.get(cols["file"], "").strip().strip(BT) if cols["file"] else ""
        writes = [w for w in split_paths(row.get(cols["writes"], "")) if path_like(w[0])] if cols["writes"] else []
        out.append((no, agent, file, writes))
    return out


# ---- denylist, proofs ---------------------------------------------------
def load_denylist(cfg, override=None):
    """(terms, warning). Missing file is a warning, never a crash."""
    path = override or cfg.get("denylist_file")
    if not path:
        return [], None
    path = os.path.expanduser(path)
    if not os.path.isabs(path):
        path = os.path.join(cfg["root"], path)
    if not os.path.isfile(path):
        return [], "denylist file not found; denylist scan skipped"
    with open(path, encoding="utf-8") as fh:
        terms = [t.strip() for t in fh if t.strip() and not t.lstrip().startswith("#")]
    return terms, None


def proof_diff(orig, live, archive, pointer=DEFAULTS["archive_pointer"]):
    """Two-sided move proof: (lost, invented) line Counters, ignoring blank lines and
    only an explicit archive-pointer header."""
    prx = re.compile(pointer) if pointer else None

    def lines(text, strip_pointer):
        out = []
        for line in (text or "").splitlines():
            if not line.strip():
                continue
            if strip_pointer and prx and prx.search(line):
                continue
            out.append(line.rstrip())
        return Counter(out)

    o = lines(orig, False)
    moved = lines(live, True) + lines(archive, True)
    return o - moved, moved - o


ISO_DATE = re.compile(r"(?<!\d)(\d{4})-(\d{2})-(\d{2})(?!\d)")


def dates_in(text):
    out = []
    for m in ISO_DATE.finditer(text):
        try:
            out.append(datetime.date(int(m.group(1)), int(m.group(2)), int(m.group(3))))
        except ValueError:
            pass
    return out
