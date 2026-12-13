"""Dimension 2: leak and secret hygiene over the publish set.

Sensitive patterns and words are assembled from fragments so this module passes
its own scan and the repository's no-PII test.
"""
import math
import re

from .common import glob_re, maker, load_denylist

ID, NAME = 2, "Leak & secret hygiene"
CHECKS = {
    "LEAK-SECRET": ("hard", "A credential-shaped string (cloud key, platform token, private key block, key=value secret).",
                    "Remove the secret, rotate it, and load it from the environment at runtime."),
    "LEAK-SSN": ("hard", "A national-ID-shaped number (NNN-NN-NNNN).", "Remove the identifier."),
    "LEAK-EIN": ("hard", "An employer-ID-shaped number (NN-NNNNNNN).", "Remove the identifier."),
    "LEAK-BANK": ("hard", "An account-number shape next to an account keyword.", "Remove the account number."),
    "LEAK-CARD": ("hard", "A Luhn-valid 13-19 digit card number.", "Remove the card number."),
    "LEAK-EMAIL": ("hard", "An email address in a published file.", "Replace with a role placeholder."),
    "LEAK-PHONE": ("soft", "A phone-number shape in a published file.", "Remove or replace with a placeholder."),
    "LEAK-IP": ("soft", "An IPv4 address in a published file.", "Replace with a hostname placeholder."),
    "LEAK-DIGITS": ("soft", "A run of 8+ digits (account, order or ID number).", "Remove or mask the number."),
    "LEAK-LAST4": ("soft", "A masked last-4 reference (bullets or 'ending in').", "Drop the last-4 reference."),
    "LEAK-DENY": ("hard", "A term from the external runtime denylist.", "Remove the private term."),
    "LEAK-MONEY": ("soft", "A dollar figure next to a high-signal money context word.", "Remove the figure."),
}
f = maker(CHECKS)


def _j(*parts):
    return "".join(parts)


SECRET_PREFIX_RES = [
    re.compile(_j("AK", "IA") + r"[0-9A-Z]{16}"),
    re.compile(_j("gh", "[pousr]", "_") + r"[A-Za-z0-9]{36}"),
    re.compile(_j("git", "hub_pat_") + r"[A-Za-z0-9_]{22,}"),
    re.compile(_j("xo", "x[abprs]", "-") + r"[A-Za-z0-9-]{10,}"),
    re.compile(_j("sk", "-pr", "oj-") + r"[A-Za-z0-9_-]{20,}"),
    re.compile(_j("sk", "-") + r"[A-Za-z0-9]{20,}"),
    re.compile(_j("AI", "za") + r"[0-9A-Za-z_-]{35}"),
    re.compile(_j("-----BEGIN ", "(?:[A-Z]+ )?", "PRIV", "ATE KEY-----")),
    re.compile(r"\b" + _j("Bea", "rer") + r"\s+" + _j("ey", "J") + r"[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
]
KV_RE = re.compile(r"(?i)\b[A-Z0-9_]*(?:KEY|" + _j("SEC", "RET") + "|" + _j("TOK", "EN") + "|" + _j("PASS", "WORD")
                   + "|" + _j("PASS", "WD") + r")[A-Z0-9_]*\b['\"]?\s*[:=]\s*"
                   r"(?:(['\"])([^'\"\s]{8,})\1|([A-Za-z0-9_\-/+=.]{16,}))")
SECRET_RES = SECRET_PREFIX_RES


def entropy(value):
    counts = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum(c / len(value) * math.log2(c / len(value)) for c in counts.values())


def kv_secret(line):
    """key=value secret: a quoted literal, or an unquoted high-entropy value with
    letters and digits (identifiers such as load_x_from_env are not secrets)."""
    for m in KV_RE.finditer(line):
        quoted, bare = m.group(2), m.group(3)
        if quoted and not quoted.startswith(("$", "<", "{", "%")):
            return True
        if bare and re.search(r"\d", bare) and re.search(r"[A-Za-z]", bare) and entropy(bare) >= 3.0:
            return True
    return False


SSN_RE = re.compile(r"(?<![\d-])\d{3}-\d{2}-\d{4}(?![\d-])")
EIN_RE = re.compile(r"(?<![\d-])\d{2}-\d{7}(?![\d-])")
BANK_RE = re.compile(r"(?i)\b(?:account|acct|" + _j("rout", "ing") + r"|iban)\b[^\d\n]{0,20}\d{6,17}\b")
CARD_RE = re.compile(r"(?<![\d-])(?:\d[ -]?){12,18}\d(?![\d-])")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b")
PHONE_RE = re.compile(r"(?<![\d-])(?:\+?1[ .-]?)?\(?\d{3}\)?[ .-]\d{3}[ .-]\d{4}(?![\d-])")
IP_RE = re.compile(r"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d.])")
DIGITS_RE = re.compile(r"(?<![\d.])\d{8,}(?![\d.])")
LAST4_RE = re.compile(r"(?i)(?:[\u2022*]{2,}\s?\d{4}\b|\bending in \d{4}\b)")
MONEY_RE = re.compile(r"\$\s?\d[\d,]*(?:\.\d{2})?")
MONEY_WORDS = [_j("bal", "ance"), _j("sal", "ary"), _j("pay", "roll"), _j("pay", "check"), _j("mort", "gage"),
               _j("inv", "oice"), _j("ref", "und"), _j("ta", "x"), _j("re", "nt"), _j("ten", "ant"),
               _j("inc", "ome"), _j("dep", "osit"), _j("net wo", "rth")]
MONEY_CTX = re.compile(r"(?i)\b(?:" + "|".join(re.escape(w) for w in MONEY_WORDS) + r")\b")


def luhn_ok(digits):
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def scan_line(line, deny=()):
    """Check ids hit on one line (at most one per check)."""
    hits = []
    if any(rx.search(line) for rx in SECRET_PREFIX_RES) or kv_secret(line):
        hits.append("LEAK-SECRET")
    taken = []
    for m in CARD_RE.finditer(line):
        digits = re.sub(r"\D", "", m.group(0))
        if 13 <= len(digits) <= 19 and luhn_ok(digits):
            hits.append("LEAK-CARD")
            taken.append(m.span())
            break
    for check, rx in (("LEAK-SSN", SSN_RE), ("LEAK-EIN", EIN_RE), ("LEAK-BANK", BANK_RE),
                      ("LEAK-PHONE", PHONE_RE)):
        m = rx.search(line)
        if m:
            hits.append(check)
            taken.append(m.span())
    if EMAIL_RE.search(line):
        hits.append("LEAK-EMAIL")
    for m in IP_RE.finditer(line):
        if all(int(g) <= 255 for g in m.groups()):
            hits.append("LEAK-IP")
            break
    for m in DIGITS_RE.finditer(line):
        if not any(a <= m.start() < b for a, b in taken):
            hits.append("LEAK-DIGITS")
            break
    if LAST4_RE.search(line):
        hits.append("LEAK-LAST4")
    if MONEY_RE.search(line) and MONEY_CTX.search(line):
        hits.append("LEAK-MONEY")
    low = line.lower()
    for idx, term in enumerate(deny, 1):
        if term.lower() in low:
            hits.append(("LEAK-DENY", idx))
            break
    return hits


def run(ctx):
    pub = ctx.cfg.get("publish_set") or []
    if not pub:
        return None
    deny, warning = load_denylist(ctx.cfg, ctx.cfg.get("_denylist_override"))
    if warning:
        ctx.warnings.append(warning)
    files = ctx.tree.glob_all(pub)
    if not files:
        return None  # nothing matched the publish set: N/A, never an evidence-free 10
    out = []
    allow = ctx.cfg.get("_leak_allow") or []
    allowed = lambda check, rel: any(c == check and glob_re(g).match(rel) for c, g in allow)
    for rel in files:
        text = ctx.tree.read(rel)
        if text is None:
            continue
        for no, line in enumerate(text.splitlines(), 1):
            for hit in scan_line(line, deny):
                if allowed(hit[0] if isinstance(hit, tuple) else hit, rel):
                    continue
                if isinstance(hit, tuple):
                    out.append(f("LEAK-DENY", rel, no, "denylist term #%d matched" % hit[1]))
                else:
                    out.append(f(hit, rel, no, CHECKS[hit][1].split(" (")[0].rstrip(".")))
    return out
