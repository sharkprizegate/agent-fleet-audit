"""No-PII gate: scans the working tree AND every blob reachable in git history
(plus commit metadata) for personal or private data.

Patterns are generic regexes (assembled from fragments so this file passes its own
scan) plus an optional runtime denylist that is never committed:
  AFA_DENYLIST=/path/to/terms.txt   or   ~/.config/agent-fleet-audit/denylist.txt
Reserved example values are allowed: example.com/.org/.net emails, 555-01xx phone
numbers and RFC 5737 documentation addresses.
"""
import os
import re
import subprocess
import unittest

from tests.helpers import REPO
from fleet_audit.d2_leaks import SECRET_PREFIX_RES, luhn_ok


def _j(*p):
    return "".join(p)


SKIP_DIRS = {".git", "__pycache__"}
EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})\b")
RESERVED_DOMAINS = re.compile(r"(?i)^(?:[\w-]+\.)*example\.(?:com|org|net)$")
PHONE = re.compile(r"(?<![\d-])(?:\+?1[ .-]?)?\(?(\d{3})\)?[ .-](\d{3})[ .-](\d{4})(?![\d-])")
STREET = re.compile(r"\b\d{1,5}\s+(?:[A-Z][a-z]+\s+){1,3}(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|"
                    r"Lane|Ln|Drive|Dr|Pike|Court|Ct|Way|Terrace|Place)\b")
TERMS = [_j("ta", "x"), _j("ta", "xes"), _j("ten", "ant"), _j("ten", "ants"), _j("le", "ase"), _j("le", "ases"),
         _j("land", "lord"), _j("mort", "gage"), _j("sal", "ary"), _j("pay", "roll"), _j("re", "nt"),
         _j("ren", "tal"), _j("ren", "tals"), _j("i", "rs"), _j("10", "99"), _j("ban", "k account"),
         _j("rout", "ing number"), _j("net wo", "rth"), _j("medi", "cal"), _j("diag", "nosis")]
TERMS_RE = re.compile(r"(?i)\b(?:" + "|".join(re.escape(t) for t in TERMS) + r")\b")
REPO_URL = re.compile(_j("git", r"hub\.com") + r"[/:][\w.-]+/[\w.-]+")
HOSTS = re.compile(r"(?i)\b[\w-]+\.(?:" + _j("lo", "cal") + "|lan|" + _j("inter", "nal") + r"|home\.arpa|ts\.net)\b")
PRIVATE_IP = re.compile(r"(?<![\d.])(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01])|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7]))"
                        r"\.\d{1,3}\.\d{1,3}(?![\d.])")
ABS_PATH = re.compile("(?:" + "|".join([_j("/ho", "me/"), _j("/Us", "ers/"), _j("/sr", "v/"), _j("/ro", "ot/"),
                                       _j("/work", "space/"), _j("/mn", "t/"), r"[A-Za-z]:\\" + _j("Us", "ers") + r"\\"]) + r")\w")
SSN = re.compile(r"(?<![\d-])\d{3}-\d{2}-\d{4}(?![\d-])")
CARD = re.compile(r"(?<![\d-])(?:\d[ -]?){12,18}\d(?![\d-])")


def load_denylist():
    path = os.environ.get("AFA_DENYLIST") or os.path.expanduser("~/.config/agent-fleet-audit/denylist.txt")
    if not os.path.isfile(path):
        return []
    with open(path, encoding="utf-8") as fh:
        return [t.strip() for t in fh if t.strip() and not t.startswith("#")]


def scan_text(text, deny_res=()):
    """[(lineno, category)] for one text."""
    hits = []
    for no, line in enumerate(text.splitlines(), 1):
        cats = []
        for m in EMAIL.finditer(line):
            if not RESERVED_DOMAINS.match(m.group(1)):
                cats.append("email")
                break
        for m in PHONE.finditer(line):
            if not (m.group(2) == "555" and m.group(3).startswith("01")):
                cats.append("phone")
                break
        for name, rx in (("street address", STREET), ("private term", TERMS_RE), ("repo url", REPO_URL),
                         ("internal host", HOSTS), ("private ip", PRIVATE_IP), ("absolute path", ABS_PATH),
                         ("id number", SSN)):
            if rx.search(line):
                cats.append(name)
        if any(rx.search(line) for rx in SECRET_PREFIX_RES):
            cats.append("secret")
        for m in CARD.finditer(line):
            d = re.sub(r"\D", "", m.group(0))
            if 13 <= len(d) <= 19 and luhn_ok(d):
                cats.append("card")
                break
        for i, rx in enumerate(deny_res, 1):
            if rx.search(line):
                cats.append("denylist #%d" % i)
                break
        hits.extend((no, c) for c in cats)
    return hits


def deny_patterns(terms):
    return [re.compile(r"(?i)(?<![A-Za-z0-9])" + re.escape(t) + r"(?![A-Za-z0-9])") for t in terms]


def working_tree():
    for dirpath, dirnames, filenames in os.walk(REPO):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            path = os.path.join(dirpath, name)
            with open(path, "rb") as fh:
                data = fh.read()
            if b"\0" in data:
                continue
            yield os.path.relpath(path, REPO), data.decode("utf-8", "replace")


def git(*args, data=None):
    res = subprocess.run(["git", "-C", REPO] + list(args), input=data, capture_output=True, check=False)
    return res.stdout if res.returncode == 0 else None


def history():
    """Every blob reachable from any ref, plus commit metadata."""
    listing = git("rev-list", "--objects", "--all")
    if listing is None:
        return
    shas, names = [], {}
    for line in listing.decode("utf-8", "replace").splitlines():
        parts = line.split(" ", 1)
        if len(parts) == 2:
            shas.append(parts[0])
            names[parts[0]] = parts[1]
    if shas:
        out = git("cat-file", "--batch", data=("\n".join(shas) + "\n").encode())
        pos = 0
        while out and pos < len(out):
            nl = out.index(b"\n", pos)
            sha, kind, size = out[pos:nl].decode().split()
            body = out[nl + 1:nl + 1 + int(size)]
            pos = nl + 1 + int(size) + 1
            if kind == "blob" and b"\0" not in body:
                yield "git:%s:%s" % (sha[:8], names.get(sha, "?")), body.decode("utf-8", "replace")
    meta = git("log", "--all", "--format=%an%n%ae%n%cn%n%ce%n%B")
    if meta:
        yield "git:commit-metadata", meta.decode("utf-8", "replace")


class NoPii(unittest.TestCase):
    def test_no_pii(self):
        deny = deny_patterns(load_denylist())
        hits = []
        for source in (working_tree(), history()):
            for name, text in source:
                hits.extend("%s:%d %s" % (name, no, cat) for no, cat in scan_text(text, deny))
        self.assertEqual(hits, [], "PII/private hits:\n" + "\n".join(hits[:50]))

    def test_scanner_catches_samples(self):
        samples = [
            ("email", "x " + "someone" + "@" + "mail" + "corp.io"),
            ("phone", "call " + "212" + "-867-" + "5309"),
            ("street address", "at " + "12 Maple" + " Street"),
            ("private term", "the " + _j("ten", "ant") + " list"),
            ("absolute path", "see " + _j("/ho", "me/") + "user"),
            ("private ip", "host " + "192" + ".168.1.20"),
            ("internal host", "host " + "nas." + _j("lo", "cal")),
            ("absolute path", "C:" + chr(92) + "Us" + "ers" + chr(92) + "bob"),
        ]
        for cat, text in samples:
            self.assertIn(cat, [c for _, c in scan_text(text)], cat)
        self.assertEqual(scan_text("reach " + "alpha" + "@" + "example" + ".com or 202-555-0142"), [])
        self.assertEqual([c for _, c in scan_text("a codename here", deny_patterns(["codename"]))], ["denylist #1"])


if __name__ == "__main__":
    unittest.main()
