"""Dimension 1: invariant preservation."""
import json

from .common import maker

ID, NAME = 1, "Invariant preservation"
CHECKS = {
    "INV-FILE": ("hard", "The invariants file is configured but missing or not valid JSON.",
                 "Restore the invariants file or fix its JSON."),
    "INV-MISSING": ("hard", "A file named in the invariants file does not exist.",
                    "Restore the file or remove its entry after review."),
    "INV-ANCHOR": ("hard", "An invariant anchor is no longer a literal substring of its file.",
                   "Put the anchor text back verbatim (or update the anchor through review)."),
}
f = maker(CHECKS)


def _pairs(data):
    """Accepts {file: anchor|[anchors]}, [{file, anchor|pattern}] or {"invariants": [...]}."""
    if isinstance(data, dict) and isinstance(data.get("invariants"), list):
        data = data["invariants"]
    if isinstance(data, dict):
        for file, anchors in data.items():
            for a in ([anchors] if isinstance(anchors, str) else anchors if isinstance(anchors, list) else []):
                if isinstance(a, str):
                    yield file, a
    elif isinstance(data, list):
        for item in data:
            if isinstance(item, dict) and isinstance(item.get("file"), str):
                anchor = item.get("anchor", item.get("pattern"))
                if isinstance(anchor, str):
                    yield item["file"], anchor


def run(ctx):
    inv = ctx.cfg.get("invariants_file")
    if not inv:
        return None
    text = ctx.tree.read(inv)
    if text is None:
        return [f("INV-FILE", inv, 0, "invariants file not found")]
    try:
        data = json.loads(text)
    except ValueError:
        return [f("INV-FILE", inv, 0, "invariants file is not valid JSON")]
    out, missing = [], set()
    for file, anchor in _pairs(data):
        body = ctx.tree.read(file)
        if body is None:
            if file not in missing:
                missing.add(file)
                out.append(f("INV-MISSING", file, 0, "file named in invariants is missing"))
            continue
        if str(anchor) not in body:
            out.append(f("INV-ANCHOR", file, 0, "anchor not found: %.60s" % anchor))
    return out
