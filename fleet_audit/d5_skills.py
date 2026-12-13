"""Dimension 5: skill contracts and consistency."""
import posixpath
import re

from .common import BT, as_list, maker, norm_rel, parse_owners, parse_roster, strip_fences

ID, NAME = 5, "Skill contracts & consistency"
CHECKS = {
    "SK-NAME": ("hard", "Frontmatter 'name' is missing or differs from the skill slug.", "Set name: <slug>."),
    "SK-DESC": ("soft", "Frontmatter 'description' is shorter than 40 characters.", "Write a description of 40+ chars."),
    "SK-H1": ("soft", "The skill has no H1 heading outside code fences.", "Add a '# Title' line."),
    "SK-PATH": ("hard", "A referenced path does not exist under the root (or escapes it).",
                "Fix the path, or create the file it names."),
    "SK-VERIFY": ("soft", "No stop/verify criteria: a Verify/Stop/Checks/Gates heading or a 'Verify:' / 'Done when' line.",
                  "Add a Verify section."),
    "SK-OUTPUT": ("soft", "No output criteria: an Output/Deliverable/Reply/Report heading or an 'Output:' line.",
                  "Add an Output section."),
    "SK-DEAD": ("hard", "The skill mentions a configured dead system.", "Remove or replace the dead-system workflow."),
    "SK-DELETE": ("hard", "A delete step with no explicit gate.",
                  "Add 'never/do not delete' within two lines, '<owner> approves' / 'requires <owner> approval' "
                  "with a configured owner, or limit the delete line itself to junk/phishing/spam."),
    "SK-CONTRA": ("hard", "Two skills match the two sides of a configured contradiction pair.",
                  "Make the skills agree; both are flagged."),
    "SK-FIXTURE": ("hard", "The skill's 'validate' regex accepts a bad sample or rejects a good one.",
                   "Fix the validator or the samples."),
}
f = maker(CHECKS)

_LEAD = r"^\s*(?:[-*]\s+|\d+\.\s+)?(?:\*\*)?"
VERIFY_RE = re.compile(r"(?im)^\s{0,3}#{1,6}\s.*\b(?:verify|verification|stop|checks?|gates?|done when|acceptance|"
                       r"do not|not to do|failure)\b|" + _LEAD
                       + r"(?:verify|verification|stop when|stop if|checks?|acceptance)(?:\*\*)?\s*:|" + _LEAD + r"done when\b")
OUTPUT_RE = re.compile(r"(?im)^\s{0,3}#{1,6}\s.*\b(?:outputs?|reply|report|deliverables?|returns?)\b|" + _LEAD
                       + r"(?:outputs?|deliverables?|returns?|reply|report)(?:\*\*)?\s*:")
DELETE_RE = re.compile(r"(?i)\b(?:delete[sd]?|deleting|purge[sd]?|purging|wipe[sd]?|wiping)\b|\brm\s+-[a-z]*[rf][a-z]*\b")
PROHIBIT_RE = re.compile(r"(?i)\b(?:never|do not|don't|no hard)\s+(?:delete|purge|wipe|rm)\b")
JUNK_RE = re.compile(r"(?i)\b(?:junk|phishing|spam)\b")
PATH_TOKEN = re.compile(BT + r"([^" + BT + r"\s]+)" + BT)
PATH_EXT = re.compile(r"\.(?:md|mdc|py|json|jsonl|sh|txt|ya?ml|toml|csv|ini|cfg|js|ts|html)$")
YAML_EXT = (".yaml", ".yml")


def frontmatter(text, whole=False):
    """'---' frontmatter keys (folded '>-' / '|' values joined); whole=True parses a YAML file."""
    meta = {}
    if whole:
        body = text
    else:
        if not text.startswith("---"):
            return meta
        end = text.find("\n---", 3)
        if end < 0:
            return meta
        body = text[3:end]
    key = None
    for line in body.splitlines():
        m = re.match(r"^([A-Za-z_][\w-]*):\s*(.*)$", line)
        if m:
            key, val = m.group(1), m.group(2).strip()
            meta[key] = "" if val in (">", ">-", "|", "|-") else val.strip("'\"")
        elif key and line.startswith((" ", "\t")) and line.strip():
            meta[key] = (meta[key] + " " + line.strip()).strip()
    return meta


def skills(ctx):
    """[(slug, path)] for every file matching skill_glob under skills_dir. When the glob's
    last segment is a fixed name (SKILL.md) the slug is the folder; otherwise the file stem."""
    d = ctx.cfg.get("skills_dir")
    if d is None:
        return []
    d = d.strip().rstrip("/")
    prefix = "" if d in ("", ".") else d + "/"
    out = []
    for pat in as_list(ctx.cfg.get("skill_glob")) or ["*/SKILL.md"]:
        fixed = not any(c in pat.rsplit("/", 1)[-1] for c in "*?")
        for p in ctx.tree.glob(prefix + pat):
            parts = p.split("/")
            slug = (parts[-2] if len(parts) > 1 else "") if fixed else parts[-1].split(".")[0]
            if all(p != q for _, q in out):
                out.append((slug, p))
    return out


def repo_path(ctx, token):
    """Root-relative path for a token; None if it escapes the root; False when it is an
    absolute path outside every configured path_alias (not a repo reference)."""
    tok = token
    if tok.startswith(("/", "~")) or re.match(r"^[A-Za-z]:", tok):
        for alias in as_list(ctx.cfg.get("path_aliases")):
            base = alias.rstrip("/")
            if tok == base or tok.startswith(base + "/"):
                return norm_rel(tok[len(base):].lstrip("/")) or "."
        return False
    return norm_rel(tok)


def resolve(ctx, token, skill_dir):
    """Explicit relative paths resolve under root only; bare names may fall back to the
    skill folder and configured fallback dirs. Returns (ok, reason)."""
    rel = repo_path(ctx, token)
    if rel is False or rel == ".":
        return True, ""
    if "/" in token:
        if rel is None:
            return False, "escaping path"
        return ctx.tree.exists(rel) or ctx.tree.isdir(rel), "not found"
    for base in [skill_dir] + as_list(ctx.cfg.get("path_fallback_dirs")) + [""]:
        cand = posixpath.join(base, token) if base else token
        if ctx.tree.exists(cand):
            return True, ""
    return False, "not found"


def find_file(ctx, token, skill_dir=""):
    """Resolve a reference to a root-relative path (with bare-name fallback)."""
    rel = repo_path(ctx, token)
    if not rel:
        return None
    if "/" in token:
        return rel
    for base in ([skill_dir] if skill_dir else []) + as_list(ctx.cfg.get("path_fallback_dirs")) + [""]:
        cand = posixpath.join(base, rel) if base else rel
        if ctx.tree.exists(cand):
            return cand
    return rel


def _looks_like_path(tok, ctx=None):
    """A path needs a known extension, a trailing '/', or an existing parent directory
    (so prose such as 'pass/fail' is not a path)."""
    if tok.startswith(("http", "-", "$", "<")) or any(c in tok for c in "*<>{}|()=,;"):
        return False
    if re.search(r"YYYY|XXXX|\.\.\.", tok):
        return False
    if PATH_EXT.search(tok):
        return True
    if "/" not in tok:
        return False
    if tok.endswith("/"):
        return True
    if ctx is None:
        return False
    parent = repo_path(ctx, tok.rsplit("/", 1)[0] or "/")
    return parent is not None and parent is not False and ctx.tree.isdir(parent)


def approvers(ctx):
    """Configured owners: config approvers + owners-file owners + roster agents."""
    names = set(as_list(ctx.cfg.get("approvers")))
    if ctx.cfg.get("owners_file"):
        names.update(o for _, _, o in parse_owners(ctx.tree.read(ctx.cfg["owners_file"]) or ""))
    if ctx.cfg.get("roster_file"):
        names.update(r[1] for r in parse_roster(ctx.tree.read(ctx.cfg["roster_file"]) or "", ctx.cfg.get("roster_columns")))
    return {n for n in names if n and n.lower() not in ("self", "that", "itself")}


def approval_re(ctx):
    names = sorted(approvers(ctx), key=len, reverse=True)
    if not names:
        return None
    alt = "|".join(re.escape(n) for n in names)
    return re.compile(r"(?i)\b(?:%s) approves\b|\brequires (?:the )?(?:%s)(?:'s)? (?:approval|sign-?off|yes)\b" % (alt, alt))


def gated(lines, idx, approve_rx):
    """A delete line is gated by junk/phishing/spam on the line itself, or by a prohibition
    or a configured-owner approval phrase within two lines."""
    line = lines[idx]
    if JUNK_RE.search(line):
        return True
    window = "\n".join(lines[max(0, idx - 2):idx + 3])
    return bool(PROHIBIT_RE.search(window) or (approve_rx and approve_rx.search(window)))


def run(ctx):
    d = ctx.cfg.get("skills_dir")
    if d is None:
        return None
    if not ctx.tree.isdir(d):
        return [f("SK-PATH", d, 0, "skills_dir not found")]
    out, texts = [], {}
    dead = [t for t in as_list(ctx.cfg.get("dead_systems")) if t]
    approve_rx = approval_re(ctx)
    for slug, rel in skills(ctx):
        text = ctx.tree.read(rel) or ""
        texts[rel] = text
        is_yaml = rel.endswith(YAML_EXT)
        meta = frontmatter(text, whole=is_yaml)
        body = text if is_yaml else strip_fences(text)
        if meta.get("name") != slug and (meta.get("name") or ctx.cfg.get("skill_name_required", True)):
            out.append(f("SK-NAME", rel, 1, "name %r != slug %r" % (meta.get("name"), slug)))
        if len(meta.get("description", "")) < 40:
            out.append(f("SK-DESC", rel, 1, "description under 40 chars"))
        if not is_yaml and not re.search(r"(?m)^# \S", body):
            out.append(f("SK-H1", rel, 0, "no H1"))
        if not VERIFY_RE.search(body):
            out.append(f("SK-VERIFY", rel, 0, "no stop/verify criteria"))
        if not OUTPUT_RE.search(body):
            out.append(f("SK-OUTPUT", rel, 0, "no output criteria"))
        lines = body.splitlines()
        skill_dir = posixpath.dirname(rel)
        for no, line in enumerate(lines, 1):
            for tok in PATH_TOKEN.findall(line):
                if _looks_like_path(tok, ctx):
                    ok, why = resolve(ctx, tok, skill_dir)
                    if not ok:
                        out.append(f("SK-PATH", rel, no, "%s: %s" % (tok, why)))
            for term in dead:
                if re.search(r"(?i)\b" + re.escape(term) + r"\b", line):
                    out.append(f("SK-DEAD", rel, no, "dead system: %s" % term))
            if DELETE_RE.search(line) and not gated(lines, no - 1, approve_rx):
                out.append(f("SK-DELETE", rel, no, "ungated delete step"))
        out.extend(_fixtures(ctx, rel, meta, skill_dir))
    out.extend(contradictions(ctx, texts))
    return out


def contradictions(ctx, texts):
    """Symmetric: each pair is evaluated with every skill as the one under test, so a
    conflict is attributed to both skills. Pairs are validated in load_config."""
    out = []
    for pid, a, b in ctx.cfg.get("_contra") or []:
        side_a = {r for r, t in texts.items() if a.search(t)}
        side_b = {r for r, t in texts.items() if b.search(t)}
        for rel in sorted(side_a | side_b):
            others = (side_b if rel in side_a else set()) | (side_a if rel in side_b else set())
            partners = sorted(others - {rel}) or ([rel] if rel in side_a and rel in side_b else [])
            if partners:
                out.append(f("SK-CONTRA", rel, 0, "%s conflicts with %s" % (pid, ", ".join(partners))))
    return out


def _fixtures(ctx, rel, meta, skill_dir):
    pattern = meta.get("validate")
    if not pattern:
        return []
    try:
        rx = re.compile(pattern)
    except re.error:
        return [f("SK-FIXTURE", rel, 1, "validate regex does not compile")]
    good = ctx.tree.glob(skill_dir + "/samples/good/*")
    bad = ctx.tree.glob(skill_dir + "/samples/bad/*")
    out = []
    if not good or not bad:
        out.append(f("SK-FIXTURE", rel, 1, "validator needs samples/good and samples/bad"))
    for g in good:
        if not rx.search((ctx.tree.read(g) or "").strip()):
            out.append(f("SK-FIXTURE", g, 0, "validator rejects a good sample"))
    for b in bad:
        if rx.search((ctx.tree.read(b) or "").strip()):
            out.append(f("SK-FIXTURE", b, 0, "validator accepts a bad sample"))
    return out
