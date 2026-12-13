"""Dimension 7: routine hygiene (N/A without a routines export or telemetry file)."""
import datetime
import json
import re

from .common import maker

ID, NAME = 7, "Routine hygiene"
CHECKS = {
    "RT-EXPORT": ("hard", "The routines export is configured but missing or not a JSON list.", "Re-export routines."),
    "RT-UNTIL": ("hard", "A watch/monitor routine has no 'until'.", "Give every watch an end date."),
    "RT-ONESHOT": ("hard", "A one-shot routine already fired and sits paused.", "Delete or archive the fired one-shot."),
    "RT-DUPNAME": ("hard", "Two routines share a name.", "Rename or merge them."),
    "RT-DUPSCHED": ("soft", "Two routines share a schedule.", "Stagger or merge them."),
    "RT-TELEMETRY": ("soft", "Telemetry is missing or its newest row is older than max_age_days.telemetry.",
                     "Fix the telemetry writer."),
}
f = maker(CHECKS)
WATCH = re.compile(r"(?i)watch|monitor")
ONESHOT = {"once", "one-shot", "oneshot", "one_shot"}
STAMP = re.compile(r"(\d{4})-(\d{2})-(\d{2})")


def run(ctx):
    exp = ctx.cfg.get("routines_export")
    if not exp and not ctx.cfg.get("telemetry_file"):
        return None
    out = []
    if exp:
        out.extend(_routines(ctx, exp))
    out.extend(_telemetry(ctx))
    return out


def _routines(ctx, exp):
    text = ctx.tree.read(exp)
    try:
        items = json.loads(text) if text is not None else None
    except ValueError:
        items = None
    if not isinstance(items, list):
        return [f("RT-EXPORT", exp, 0, "routines export missing or not a JSON list")]
    out, names, scheds = [], {}, {}
    for i, r in enumerate(items):
        if not isinstance(r, dict):
            continue
        name, kind = str(r.get("name", "")), str(r.get("kind", "")).lower()
        tag = "%s[%d] %s" % (exp, i, name)
        if (kind in ("watch", "monitor") or WATCH.search(name)) and not r.get("until"):
            out.append(f("RT-UNTIL", exp, 0, "%s: watch without until" % name))
        if kind in ONESHOT and str(r.get("state", "")).lower() == "paused" and r.get("last_fired"):
            out.append(f("RT-ONESHOT", exp, 0, "%s: fired one-shot left paused" % name))
        names.setdefault(name, []).append(tag)
        if r.get("schedule"):
            scheds.setdefault(str(r["schedule"]), []).append(name)
    for name, tags in names.items():
        if len(tags) > 1:
            out.append(f("RT-DUPNAME", exp, 0, "duplicate name: %s" % name))
    for sched, who in scheds.items():
        if len(who) > 1:
            out.append(f("RT-DUPSCHED", exp, 0, "schedule %s shared by %s" % (sched, ", ".join(who))))
    return out


def _telemetry(ctx):
    tf = ctx.cfg.get("telemetry_file")
    if not tf:
        return []
    text = ctx.tree.read(tf)
    if text is None:
        return [f("RT-TELEMETRY", tf, 0, "telemetry file missing")]
    newest = None
    for m in STAMP.finditer(text):
        try:
            d = datetime.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
        except ValueError:
            continue
        newest = d if newest is None or d > newest else newest
    limit = ctx.cfg["max_age_days"]["telemetry"]
    if newest is None or (ctx.today - newest).days > limit:
        return [f("RT-TELEMETRY", tf, 0, "newest row %s is older than %s day(s)" % (newest, limit))]
    return []
