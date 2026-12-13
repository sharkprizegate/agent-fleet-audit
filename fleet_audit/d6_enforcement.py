"""Dimension 6: mechanical enforcement (N/A when nothing enforcement-related is configured)."""
import posixpath
import re

from .common import as_list, maker

ID, NAME = 6, "Mechanical enforcement"
CHECKS = {
    "ENF-HOOK": ("hard", "No pre-commit hook, hook file or CI file invokes the checker (comment lines do not count).",
                 "Add a hook or CI step that runs the checker."),
    "ENF-DUP": ("soft", "Pre-commit hooks with different content exist in more than one hooks dir.",
                "Keep one hook (identical installed copies are fine)."),
    "ENF-AUDIT": ("hard", "The configured audit_script does not exist.", "Add the audit script or fix the path."),
    "ENF-GATE": ("soft", "The audit script has no non-zero exit path, so its gates cannot fail.",
                 "Exit non-zero when a gate fails."),
    "ENF-DRIFT": ("soft", "No drift_ceiling is configured.", "Set drift_ceiling in the config."),
}
f = maker(CHECKS)

GATE_EXIT = re.compile(r"(?:sys\.exit|SystemExit|os\._exit)\s*\(\s*(?!0\s*\))\S|\bexit\s+[1-9]")


def active_text(text):
    """Text without blank and comment lines ('#', '//', 'rem')."""
    keep = []
    for line in (text or "").splitlines():
        s = line.strip()
        if s and not s.startswith(("#", "//", "rem ", "REM ", "::")):
            keep.append(line)
    return "\n".join(keep)


def normalized(text):
    return "\n".join(l.rstrip() for l in (text or "").replace("\r\n", "\n").strip().splitlines())


def run(ctx):
    cfg, tree = ctx.cfg, ctx.tree
    hooks_dirs, hook_files, ci_files = (as_list(cfg.get(k)) for k in ("hooks_dirs", "hook_files", "ci_files"))
    audit, drift = cfg.get("audit_script"), cfg.get("drift_ceiling")
    if not (hooks_dirs or hook_files or ci_files or audit) and drift is None:
        return None
    out = []
    patterns = as_list(cfg.get("checker_patterns")) or ["eval.py"]
    if audit:
        patterns = patterns + [posixpath.basename(audit)]
    hooks = [d.rstrip("/") + "/pre-commit" for d in hooks_dirs if tree.exists(d.rstrip("/") + "/pre-commit")]
    carriers = hooks + [p for p in hook_files + ci_files if tree.exists(p)]
    if not any(any(pt in active_text(tree.read(c)) for pt in patterns) for c in carriers):
        out.append(f("ENF-HOOK", carriers[0] if carriers else "", 0, "nothing invokes the checker"))
    if len(hooks) > 1 and len({normalized(tree.read(h)) for h in hooks}) > 1:
        out.append(f("ENF-DUP", hooks[1], 0, "%d different pre-commit hooks" % len(hooks)))
    if audit:
        text = tree.read(audit)
        if text is None:
            out.append(f("ENF-AUDIT", audit, 0, "audit script missing"))
        elif not GATE_EXIT.search(text):
            out.append(f("ENF-GATE", audit, 0, "no non-zero exit"))
    if drift is None:
        out.append(f("ENF-DRIFT", "", 0, "drift_ceiling not set"))
    return out
