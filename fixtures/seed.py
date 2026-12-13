#!/usr/bin/env python3
"""Materialise the broken fleet plus its leak-shaped faults.

Leak-shaped values (credential, IDs, card, email, money line) are assembled from
parts at runtime so no such value is ever committed. Usage: seed.py OUTDIR
"""
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BROKEN = os.path.join(HERE, "broken-fleet")


def luhn_complete(prefix):
    """Append the check digit that makes prefix Luhn-valid."""
    for d in "0123456789":
        cand = prefix + d
        total, alt = 0, False
        for ch in reversed(cand):
            n = int(ch)
            if alt:
                n = n * 2 - 9 if n * 2 > 9 else n * 2
            total += n
            alt = not alt
        if total % 10 == 0:
            return cand
    raise ValueError(prefix)


def parts():
    """Synthetic leak values keyed by the check they should trigger."""
    return {
        "LEAK-SECRET": "cloud key " + "AK" + "IA" + "Q" * 16,
        "LEAK-SSN": "id " + "-".join(["123", "45", "6789"]),
        "LEAK-EIN": "org id " + "-".join(["12", "3456789"]),
        "LEAK-BANK": "acct no " + "000" + "1234567",
        "LEAK-CARD": "test number " + luhn_complete("4" + "0" * 14),
        "LEAK-EMAIL": "contact " + "alpha" + "@" + "example" + ".com",
        "LEAK-MONEY": "monthly " + "sal" + "ary" + " $" + "5,000",
    }


def materialize(dst):
    shutil.copytree(BROKEN, dst, dirs_exist_ok=True)
    with open(os.path.join(dst, "rules", "leaks.md"), "w", encoding="utf-8") as fh:
        fh.write("# Seeded leaks (synthetic)\n\n" + "\n".join("- " + v for v in parts().values()) + "\n")
    return dst


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.stderr.write("usage: seed.py OUTDIR\n")
        sys.exit(2)
    print(materialize(sys.argv[1]))
