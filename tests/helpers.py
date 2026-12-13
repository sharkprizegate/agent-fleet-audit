"""Test helpers: copy a fixture fleet to a temp dir, mutate it, evaluate it."""
import json
import os
import shutil
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, "fixtures"))

from fleet_audit.common import load_config  # noqa: E402
from fleet_audit.engine import evaluate  # noqa: E402

EXAMPLE = os.path.join(REPO, "fixtures", "example-fleet")
BROKEN = os.path.join(REPO, "fixtures", "broken-fleet")


def read(base, rel):
    with open(os.path.join(base, rel), encoding="utf-8") as fh:
        return fh.read()


def write(base, rel, text):
    path = os.path.join(base, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def apply(base, ops):
    cfg_path = os.path.join(base, "fleet.json")
    for op in ops:
        kind = op[0]
        if kind == "set":
            write(base, op[1], op[2] if isinstance(op[2], str) else json.dumps(op[2]))
        elif kind == "del":
            os.remove(os.path.join(base, op[1]))
        elif kind == "app":
            write(base, op[1], read(base, op[1]) + op[2] + "\n")
        elif kind == "rep":
            text = read(base, op[1])
            assert op[2] in text, "fixture text not found: %r" % op[2]
            write(base, op[1], text.replace(op[2], op[3]))
        elif kind == "cfg":
            cfg = json.loads(read(base, "fleet.json"))
            cfg[op[1]] = op[2]
            write(base, "fleet.json", json.dumps(cfg))
        else:
            raise ValueError(kind)
    return cfg_path


class Fleet:
    """Context manager: a mutable temp copy of a fixture fleet."""

    def __init__(self, src=EXAMPLE, ops=()):
        self.src, self.ops = src, ops

    def __enter__(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = os.path.join(self._tmp.name, "fleet")
        shutil.copytree(self.src, self.root)
        self.config = apply(self.root, self.ops)
        return self

    def __exit__(self, *exc):
        self._tmp.cleanup()

    def report(self, **kw):
        return evaluate(load_config(self.config), **kw)


def checks(report):
    return {fd["check"] for d in report["dimensions"] for fd in d["findings"]}


def findings(report, check):
    return [fd for d in report["dimensions"] for fd in d["findings"] if fd["check"] == check]


# ---- synthetic values, assembled at runtime ----
def luhn_number():
    from seed import luhn_complete
    return luhn_complete("4" + "0" * 14)


def secret():
    return "AK" + "IA" + "Q" * 16


def email():
    return "alpha" + "@" + "example" + ".com"


def money_word():
    return "sal" + "ary"
