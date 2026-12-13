"""Run dimensions, score them, and render the terminal scorecard or JSON."""
import json

from . import (d1_invariants, d2_leaks, d3_artifacts, d4_ownership, d5_skills,
               d6_enforcement, d7_routines, d8_featuremap)
from .common import VERSION, Context, ConfigError, Tree, score

DIMENSIONS = [d1_invariants, d2_leaks, d3_artifacts, d4_ownership, d5_skills,
              d6_enforcement, d7_routines, d8_featuremap]


def all_checks():
    out = {}
    for mod in DIMENSIONS:
        for cid, (sev, explain, fix) in mod.CHECKS.items():
            out[cid] = (mod.ID, mod.NAME, sev, explain, fix)
    return out


def select(only):
    if not only:
        return DIMENSIONS
    wanted = [w.strip().lower() for w in only.split(",") if w.strip()]
    picked = [m for m in DIMENSIONS if str(m.ID) in wanted or m.NAME.lower() in wanted
              or m.__name__.rsplit(".", 1)[-1].lower() in wanted]
    if not picked:
        raise ConfigError("--only matched no dimension: %s" % only)
    return picked


def evaluate(cfg, staged=False, only=None, min_score=None):
    ctx = Context(cfg, Tree(cfg["root"], staged=staged))
    min_score = float(cfg.get("min_score", 8.0) if min_score is None else min_score)
    dims = []
    for mod in select(only):
        findings = mod.run(ctx)
        if findings is None:
            dims.append({"id": mod.ID, "name": mod.NAME, "score": None, "status": "n/a", "findings": []})
            continue
        s = score(findings)
        status = "fail" if s < 6 else ("pass" if s >= min_score else "warn")
        dims.append({"id": mod.ID, "name": mod.NAME, "score": s, "status": status,
                     "findings": [x.to_dict() for x in findings]})
    scored = [d["score"] for d in dims if d["score"] is not None]
    overall = round(sum(scored) / len(scored), 2) if scored else None
    hard = sum(1 for d in dims for fd in d["findings"] if fd["severity"] == "hard")
    passed = bool(scored) and overall >= min_score and min(scored) >= 6 and hard == 0
    return {"version": VERSION, "overall": overall, "pass": passed, "min_score": min_score, "hard": hard,
            "dimensions": dims, "warnings": ctx.warnings}


def verdict_line(report):
    """'overall X  PASS|FAIL vs --min-score N', with every reason for a FAIL."""
    ov = "N/A" if report["overall"] is None else "%.2f" % report["overall"]
    reasons = []
    if report["overall"] is None:
        reasons.append("no dimension had evidence to score")
    else:
        if report["overall"] < report["min_score"]:
            reasons.append("overall below --min-score")
        low = [str(d["id"]) for d in report["dimensions"] if d["score"] is not None and d["score"] < 6]
        if low:
            reasons.append("dimension%s %s below 6" % ("" if len(low) == 1 else "s", ",".join(low)))
    if report.get("hard"):
        reasons.append("%d hard finding(s)" % report["hard"])
    verdict = "PASS" if report["pass"] else "FAIL" + (" (%s)" % "; ".join(reasons) if reasons else "")
    return "overall %s  %s vs --min-score %.1f" % (ov, verdict, report["min_score"])


def remediations(report):
    rows = []
    for d in report["dimensions"]:
        for fd in d["findings"]:
            rows.append((0 if fd["severity"] == "hard" else 1, d["id"], fd["file"], fd["line"], fd))
    rows.sort(key=lambda r: r[:4])
    return [r[4] for r in rows]


def render_text(report, limit=25):
    lines = []
    for d in report["dimensions"]:
        hard = sum(1 for x in d["findings"] if x["severity"] == "hard")
        soft = len(d["findings"]) - hard
        sc = "N/A" if d["score"] is None else "%d/10" % d["score"]
        lines.append("%d. %-34s %6s  hard=%d soft=%d" % (d["id"], d["name"], sc, hard, soft))
    lines.append(verdict_line(report))
    for w in report.get("warnings", []):
        lines.append("warning: " + w)
    rem = remediations(report)
    if rem:
        lines.append("remediation (hard first):")
        for fd in rem[:limit]:
            loc = "%s:%d" % (fd["file"] or "<config>", fd["line"])
            lines.append("  [%s] %s %s - %s -> %s" % (fd["severity"], loc, fd["check"], fd["message"], fd["fix"]))
        if len(rem) > limit:
            lines.append("  ... and %d more" % (len(rem) - limit))
    return "\n".join(lines) + "\n"


def render_json(report):
    return json.dumps(report, indent=2, sort_keys=False) + "\n"
