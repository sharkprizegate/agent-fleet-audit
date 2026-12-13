"""Dimension 3: artifact cleanliness of rule and agent files."""
import re

from .common import as_list, dates_in, maker, proof_diff, section_lines

ID, NAME = 3, "Artifact cleanliness"
CHECKS = {
    "ART-MISSING": ("soft", "A configured rule file does not exist.", "Fix the rule_files path."),
    "ART-PROV": ("soft", "Chat/thread ids or dated provenance in rule text (outside the Lessons section).",
                 "Move provenance to the commit message or the Lessons section."),
    "ART-LESSON": ("soft", "A Lessons id contains an 8-digit run; use L-YYYY-MM-DD-<agent>-<n>.",
                   "Rewrite the id as L-YYYY-MM-DD-<agent>-<n>."),
    "ART-STALE": ("soft", "A hard-coded date older than max_age_days.dated_rule near 'default', 'or later' or 'taught'.",
                  "Replace the stale date with a rolling rule or refresh it."),
    "ART-PENDING": ("soft", "A pending decision older than max_age_days.pending_decision.",
                    "Resolve the decision or drop the line."),
    "ART-SIZE": ("soft", "A rule or agent file is larger than max_file_kb.", "Split or roll the file over."),
    "ART-PROOF": ("hard", "A rollover/move proof lost lines or invented/duplicated lines.",
                  "Restore lost lines and remove invented ones so orig == live + archive."),
}
f = maker(CHECKS)

DEFAULT_PROV = [
    r"(?i)\b(?:thread|chat|conversation|message|msg)[ _-]?id\s*[:=#]\s*\S+",
    r"(?i)\((?=[^)]*\d{4}-\d{2}-\d{2})(?=[^)]*\b(?:per|via|added|learned|decided|asked|said)\b)[^)]*\)",
]
STALE_CTX = re.compile(r"(?i)\b(?:default|or later|taught)\b")
PENDING_CTX = re.compile(r"(?i)\bpending\b")
LESSON_DIGITS = re.compile(r"\d{8}")


def _files(ctx):
    rules, missing = [], []
    for rel in as_list(ctx.cfg.get("rule_files")):
        (rules if ctx.tree.exists(rel) else missing).append(rel)
    agents = ctx.tree.glob_all(ctx.cfg.get("agent_files"))
    return [r for r in rules] + [a for a in agents if a not in rules], missing


def run(ctx):
    cfg = ctx.cfg
    files, missing = _files(ctx)
    if not files and not missing and not as_list(cfg.get("proofs")):
        return None  # no evidence: N/A, never an evidence-free 10
    out = [f("ART-MISSING", m, 0, "rule file not found") for m in missing]
    prov = [re.compile(p) for p in DEFAULT_PROV] + list(cfg.get("_prov") or [])
    ages = cfg["max_age_days"]
    limit = int(cfg.get("max_file_kb") or 48) * 1024
    for rel in files:
        text = ctx.tree.read(rel)
        if text is None:
            continue
        if len(text.encode("utf-8")) > limit:
            out.append(f("ART-SIZE", rel, 0, "file is over %d KB" % (limit // 1024)))
        for no, line, in_lessons in section_lines(text, cfg.get("lessons_heading")):
            if in_lessons:
                if LESSON_DIGITS.search(line):
                    out.append(f("ART-LESSON", rel, no, "lesson id has an 8-digit run"))
                continue
            if any(rx.search(line) for rx in prov):
                out.append(f("ART-PROV", rel, no, "provenance in rule text"))
            old = [d for d in dates_in(line)]
            if old and STALE_CTX.search(line) and any((ctx.today - d).days > ages["dated_rule"] for d in old):
                out.append(f("ART-STALE", rel, no, "stale hard-coded date"))
            if old and PENDING_CTX.search(line) and any((ctx.today - d).days > ages["pending_decision"] for d in old):
                out.append(f("ART-PENDING", rel, no, "pending decision is overdue"))
    for proof in as_list(cfg.get("proofs")):
        out.extend(_proof(ctx, proof))
    return out


def _proof(ctx, proof):
    names = [proof.get(k) for k in ("orig", "live", "archive")]
    texts = [ctx.tree.read(n) if n else None for n in names]
    for n, t in zip(names, texts):
        if t is None:
            return [f("ART-PROOF", n or "", 0, "proof file missing")]
    lost, invented = proof_diff(*texts, pointer=ctx.cfg.get("archive_pointer"))
    out = []
    if lost:
        out.append(f("ART-PROOF", names[1], 0, "%d line(s) lost in the move" % sum(lost.values())))
    if invented:
        out.append(f("ART-PROOF", names[1], 0, "%d line(s) invented or duplicated" % sum(invented.values())))
    return out
