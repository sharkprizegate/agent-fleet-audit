"""Dimension 4: single-writer and roster ownership."""
import os

from .common import as_list, maker, owner_of, owner_rules, parse_roster, slug

ID, NAME = 4, "Single-writer & roster ownership"
CHECKS = {
    "OWN-FILE": ("hard", "The roster or owners file is configured but missing.", "Restore the file."),
    "OWN-ROSTER": ("hard", "An agent file maps to zero or several roster rows.", "Give the agent exactly one roster row."),
    "OWN-ORPHAN": ("hard", "A roster row points to no existing agent file.", "Remove the row or restore the agent file."),
    "OWN-DUPWRITE": ("hard", "Two agents claim the same write path and it is not line-scoped shared.",
                     "Pick one writer, or mark the path '(line-scoped)' / list it in shared_paths."),
    "OWN-NOOWNER": ("hard", "A file in the owned set has no owner in the owners file.", "Add an owner rule."),
}
f = maker(CHECKS)


def owned_set(ctx):
    cfg = ctx.cfg
    pats = cfg.get("owned_set")
    if pats is None:
        pats = as_list(cfg.get("publish_set")) + as_list(cfg.get("agent_files")) + as_list(cfg.get("rule_files"))
    return ctx.tree.glob_all(pats)


def run(ctx):
    cfg, tree = ctx.cfg, ctx.tree
    roster_f, owners_f = cfg.get("roster_file"), cfg.get("owners_file")
    if not roster_f and not owners_f:
        return None
    out = []
    if roster_f:
        text = tree.read(roster_f)
        if text is None:
            out.append(f("OWN-FILE", roster_f, 0, "roster file not found"))
        else:
            out.extend(_roster(ctx, roster_f, parse_roster(text, cfg.get("roster_columns"))))
    if owners_f:
        text = tree.read(owners_f)
        if text is None:
            out.append(f("OWN-FILE", owners_f, 0, "owners file not found"))
        else:
            rules = owner_rules(cfg, text)
            for rel in owned_set(ctx):
                if owner_of(rel, rules) is None:
                    out.append(f("OWN-NOOWNER", rel, 0, "no owner rule"))
    return out


def _roster(ctx, roster_f, rows):
    out = []
    agents = ctx.tree.glob_all(ctx.cfg.get("agent_files"))
    aliases = {k.lower(): slug(v) for k, v in (ctx.cfg.get("agent_aliases") or {}).items()}
    stem = lambda p: os.path.splitext(os.path.basename(p))[0].lower()
    names = lambda p: {stem(p), aliases.get(stem(p), stem(p))}
    roster_only = {slug(a) for a in as_list(ctx.cfg.get("roster_only_agents"))}
    for rel in agents:
        hits = [r for r in rows if r[2] == rel or (not r[2] and slug(r[1]) in names(rel))]
        if len(hits) != 1:
            out.append(f("OWN-ROSTER", rel, 0, "agent file maps to %d roster rows" % len(hits)))
    for no, agent, file, _w in rows:
        if file and file not in agents:
            out.append(f("OWN-ORPHAN", roster_f, no, "row '%s' points to a missing agent file" % agent))
        elif not file and slug(agent) not in roster_only and not any(slug(agent) in names(a) for a in agents):
            out.append(f("OWN-ORPHAN", roster_f, no, "row '%s' has no agent file" % agent))
    shared = set(as_list(ctx.cfg.get("shared_paths")))
    claims = {}
    for no, agent, _file, writes in rows:
        for path, scoped in writes:
            if scoped or path in shared:
                continue
            claims.setdefault(path.rstrip("/"), []).append((no, agent))
    for path, who in sorted(claims.items()):
        names = sorted({a for _, a in who})
        if len(names) > 1:
            out.append(f("OWN-DUPWRITE", roster_f, who[0][0], "%s claimed by %s" % (path, ", ".join(names))))
    return out
