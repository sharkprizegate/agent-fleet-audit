"""Dimension 8: feature-map alignment (owners + clock sources + roster)."""
import re

from .common import BT, as_list, clocks_in_doc, maker, owner_of, owner_rules, parse_roster, strip_fences
from .d5_skills import PATH_TOKEN, _looks_like_path, find_file, skills

ID, NAME = 8, "Feature-map alignment"
CHECKS = {
    "FM-SKILL-OWNER": ("hard", "A repo path a skill references does not resolve to an owner.",
                       "Add an owner rule for the referenced path."),
    "FM-CLAIM": ("hard", "An '<agent> owns/writes <path>' claim disagrees with the owners file.",
                 "Fix the claim or the owners file so they agree."),
    "FM-ROSTER": ("hard", "A roster write path is owned by someone else in the owners file.",
                  "Align the roster row and the owners file."),
    "FM-CLOCK": ("soft", "A clock in an agent or skill file is not in the canonical clock sources.",
                 "Use a canonical clock or add it to a clock source."),
}
f = maker(CHECKS)
CLAIM_RE = re.compile(r"\b([A-Za-z][\w-]*)(?:'s)? (?:owns|writes)\b[^.\n]{0,60}?" + BT + r"([^" + BT + r"\s]+)" + BT)


def canonical(ctx):
    """One canonical map: owner rules, clock set, roster rows."""
    tree, cfg = ctx.tree, ctx.cfg
    rules = owner_rules(cfg, tree.read(cfg["owners_file"])) if cfg.get("owners_file") else []
    roster = parse_roster(tree.read(cfg["roster_file"]) or "", cfg.get("roster_columns")) if cfg.get("roster_file") else []
    clocks = set()
    for src in as_list(cfg.get("clock_sources")):
        text = tree.read(src)
        if text:
            clocks.update(t for _, t in clocks_in_doc(text))
    return rules, clocks, roster


def run(ctx):
    cfg, tree = ctx.cfg, ctx.tree
    if not cfg.get("owners_file") or tree.read(cfg["owners_file"]) is None:
        return None
    rules, clocks, roster = canonical(ctx)
    shared = set(as_list(cfg.get("shared_paths")))
    agents = {r[1].lower() for r in roster} | {o.lower() for _, _, o in rules}
    out = []
    sk = skills(ctx)
    for _slug, rel in sk:
        skill_dir = rel.rsplit("/", 1)[0]
        for no, line in enumerate(strip_fences(tree.read(rel) or "").splitlines(), 1):
            for tok in PATH_TOKEN.findall(line):
                if not _looks_like_path(tok, ctx):
                    continue
                path = find_file(ctx, tok, skill_dir)
                if not path or path.startswith(skill_dir + "/") or path == ".":
                    continue
                if tree.exists(path) and owner_of(path, rules) is None:
                    out.append(f("FM-SKILL-OWNER", rel, no, "%s has no owner" % path))
    for no, agent, _file, writes in roster:
        for path, scoped in writes:
            if scoped or path in shared:
                continue
            own = owner_of(path, rules)
            if own is not None and own.lower() != agent.lower():
                out.append(f("FM-ROSTER", cfg["roster_file"], no, "%s writes %s but owner is %s" % (agent, path, own)))
    skill_files = {rel for _, rel in sk}
    docs = tree.glob_all(cfg.get("agent_files")) + [rel for _, rel in sk]
    for rel in docs:
        text = tree.read(rel) or ""
        for no, line in enumerate(strip_fences(text).splitlines(), 1):
            for who, path in CLAIM_RE.findall(line):
                if who.lower() not in agents or path in shared or not _looks_like_path(path, ctx):
                    continue
                own = owner_of(find_file(ctx, path) or path, rules)
                if own is None or own.lower() != who.lower():
                    out.append(f("FM-CLAIM", rel, no, "%s claims %s; owner is %s" % (who, path, own)))
        if clocks and (cfg.get("clock_check_agents", True) or rel in skill_files):
            for no, t in clocks_in_doc(text):
                if t not in clocks:
                    out.append(f("FM-CLOCK", rel, no, "clock %s is not canonical" % t))
    return out
