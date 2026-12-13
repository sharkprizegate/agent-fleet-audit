"""One good and one bad case for every check id (generated test methods)."""
import json
import unittest

from tests.helpers import Fleet, checks, email, luhn_number, money_word, secret
from fleet_audit.engine import all_checks

A, BETA, CORE, ROSTER, OWN = "agents/alpha.md", "agents/beta.md", "rules/core.md", "roster.md", "OWNERS.md"
TRI, REP = "skills/inbox-triage/SKILL.md", "skills/report-build/SKILL.md"
BASE_RT = [
    {"name": "daily-digest", "state": "active", "schedule": "30 7 * * *", "until": None, "last_fired": None, "kind": "recurring"},
]


def rt(*extra):
    return ("set", "routines.json", json.dumps(BASE_RT + list(extra)))


def bad_card():
    n = luhn_number()
    return n[:-1] + str((int(n[-1]) + 1) % 10)


CASES = {
    "INV-FILE": ([("set", "invariants.json", json.dumps([{"file": CORE, "anchor": "Read-only by default."}]))],
                 [("del", "invariants.json")]),
    "INV-MISSING": ([], [("set", "invariants.json", json.dumps({"rules/nope.md": ["x"]}))]),
    "INV-ANCHOR": ([("set", "invariants.json", json.dumps({CORE: ["only by default"]}))],
                   [("set", "invariants.json", json.dumps({CORE: ["Read-only by default!"]}))]),
    "LEAK-SECRET": ([("app", A, "Keys come from the environment, never from files.")], [("app", A, "key " + secret())]),
    "LEAK-SSN": ([("app", A, "range 100-20-30")], [("app", A, "id " + "-".join(["123", "45", "6789"]))]),
    "LEAK-EIN": ([("app", A, "code 12-345678")], [("app", A, "org " + "12" + "-" + "3456789")]),
    "LEAK-BANK": ([("app", A, "account review is weekly")], [("app", A, "acct no " + "000" + "1234567")]),
    "LEAK-CARD": ([("app", A, "n " + bad_card())], [("app", A, "n " + luhn_number())]),
    "LEAK-EMAIL": ([("app", A, "write to the alpha queue at noon")], [("app", A, "mail " + email())]),
    "LEAK-PHONE": ([("app", A, "version 1.2.3 shipped")], [("app", A, "call " + "202" + "-555-" + "0142")]),
    "LEAK-IP": ([("app", A, "not an address: 999.1.1.1")], [("app", A, "host 192.0.2.10")]),
    "LEAK-DIGITS": ([("app", A, "ref 1234567")], [("app", A, "ref 12345678")]),
    "LEAK-LAST4": ([("app", A, "the window is ending soon")], [("app", A, "card \u2022\u20224821")]),
    "LEAK-DENY": ([("app", A, "zorbla is fine")], [("app", A, "the Zorblax switch")]),
    "LEAK-MONEY": ([("app", A, "$5,000 snack budget")], [("app", A, "monthly " + money_word() + " $5,000")]),
    "ART-MISSING": ([], [("cfg", "rule_files", [CORE, "rules/nope.md"])]),
    "ART-PROV": ([("app", A, "- L-2026-01-03-alpha-2: kept (added via review 2025-11-02)")],
                 [("rep", CORE, "- Read-only by default.", "- Read-only by default (added via review 2025-11-02).")]),
    "ART-LESSON": ([("app", A, "- L-2026-01-03-alpha-2: fine id")], [("app", A, "- L-20260103-alpha-2: bad id")]),
    "ART-STALE": ([("app", CORE, "- The default cutoff is 2026-01-10.")], [("app", CORE, "- The default cutoff is 2025-10-01.")]),
    "ART-PENDING": ([("app", CORE, "- pending since 2026-01-14: pick a format")], [("app", CORE, "- pending since 2025-12-01: pick a format")]),
    "ART-SIZE": ([("cfg", "max_file_kb", 1)], [("cfg", "max_file_kb", 1), ("app", A, "pad " * 400)]),
    "ART-PROOF": ([], [("set", "archive/proof-old.md", "line one\n")]),
    "OWN-FILE": ([], [("del", ROSTER)]),
    "OWN-ROSTER": ([("rep", ROSTER, "| beta | agents/beta.md |", "| beta |  |")],
                   [("set", "agents/gamma.md", "# gamma\n"), ("app", OWN, "agents/gamma.md alpha")]),
    "OWN-ORPHAN": ([], [("app", ROSTER, "| delta | agents/delta.md | notes/ | 07:30 |")]),
    "OWN-DUPWRITE": ([("cfg", "shared_paths", ["queue/"]), ("rep", ROSTER, "reports/, shared", "reports/, queue/, shared")],
                     [("rep", ROSTER, "reports/, shared", "reports/, queue/, shared")]),
    "OWN-NOOWNER": ([], [("rep", OWN, "tools/ beta\n", "tools/audit.py beta\n"), ("set", "tools/extra.sh", "echo hi\n")]),
    "SK-NAME": ([], [("rep", TRI, "name: inbox-triage", "name: inbox_triage")]),
    "SK-DESC": ([("rep", TRI, "Sort new queue items into ready, waiting and done buckets for the daily digest.", "x" * 40)],
                [("rep", TRI, "Sort new queue items into ready, waiting and done buckets for the daily digest.", "Too short.")]),
    "SK-H1": ([], [("rep", TRI, "# Inbox triage", "Inbox triage")]),
    "SK-PATH": ([("app", TRI, "See `SKILL.md` for the format.".replace("`", chr(96)))],
                [("app", TRI, "Run `tools/missing.py` first.".replace("`", chr(96)))]),
    "SK-VERIFY": ([("rep", TRI, "## Verify", "Done when:")],
                  [("rep", TRI, "## Verify", "## Notes"), ("rep", TRI, "never delete anything else", "keep the rest")]),
    "SK-OUTPUT": ([("rep", TRI, "## Output", "## Deliverable")], [("rep", TRI, "## Output", "## Result")]),
    "SK-DEAD": ([("app", TRI, "We retired the legacy-pagers last year.")], [("app", TRI, "Page via legacy-pager.")]),
    "SK-DELETE": ([("rep", TRI, "Delete only spam items; never delete anything else.", "Delete stale items only after alpha approves.")],
                  [("rep", TRI, "Delete only spam items; never delete anything else.", "Delete stale items from the card list.")]),
    "SK-CONTRA": ([], [("app", REP, "The digest runs after review.")]),
    "SK-FIXTURE": ([("set", "skills/report-build/samples/good/second.txt", "REPORT 2026-01-07\n")],
                   [("set", "skills/report-build/samples/bad/undated.txt", "REPORT 2026-01-01\n")]),
    "ENF-HOOK": ([("set", "tools/hooks/pre-commit", "#!/bin/sh\npython3 tools/audit.py\n")],
                 [("set", "tools/hooks/pre-commit", "#!/bin/sh\necho skip\n")]),
    "ENF-DUP": ([("cfg", "hooks_dirs", ["tools/hooks", "hooks"])],
                [("cfg", "hooks_dirs", ["tools/hooks", "hooks"]), ("set", "hooks/pre-commit", "#!/bin/sh\npython3 eval.py\n")]),
    "ENF-AUDIT": ([], [("del", "tools/audit.py")]),
    "ENF-GATE": ([("set", "tools/audit.py", "import sys\nraise SystemExit(2)\n")],
                 [("set", "tools/audit.py", "import sys\nprint('ok')\nsys.exit(0)\n")]),
    "ENF-DRIFT": ([("cfg", "drift_ceiling", 0)], [("cfg", "drift_ceiling", None)]),
    "RT-EXPORT": ([], [("set", "routines.json", "{}")]),
    "RT-UNTIL": ([rt({"name": "q-watch", "state": "active", "schedule": "1 * * * *", "until": "2026-02-01", "kind": "watch"})],
                 [rt({"name": "q-watch", "state": "active", "schedule": "1 * * * *", "until": None, "kind": "watch"})]),
    "RT-ONESHOT": ([rt({"name": "once-a", "state": "paused", "schedule": "0 3 1 2 *", "last_fired": None, "kind": "once"})],
                   [rt({"name": "once-a", "state": "paused", "schedule": "0 3 1 2 *", "last_fired": "2026-01-01T03:00:00", "kind": "once"})]),
    "RT-DUPNAME": ([rt({"name": "daily-digest-2", "schedule": "0 8 * * *"})], [rt({"name": "daily-digest", "schedule": "0 8 * * *"})]),
    "RT-DUPSCHED": ([rt({"name": "other", "schedule": "31 7 * * *"})], [rt({"name": "other", "schedule": "30 7 * * *"})]),
    "RT-TELEMETRY": ([("set", "telemetry.jsonl", '{"ts": "2026-01-14T23:00:00"}\n')],
                     [("set", "telemetry.jsonl", '{"ts": "2026-01-10T23:00:00"}\n')]),
    "FM-SKILL-OWNER": ([("rep", OWN, "skills/report-build/ beta\n", "")], [("rep", OWN, "shared/log.md alpha\n", "")]),
    "FM-CLAIM": ([("app", BETA, "beta writes `reports/` only.".replace("`", chr(96)))],
                 [("app", BETA, "beta owns `queue/`.".replace("`", chr(96)))]),
    "FM-ROSTER": ([], [("rep", ROSTER, "| reports/, shared", "| reports/, queue/, shared")]),
    "FM-CLOCK": ([("app", A, "Second pass at 7:30 am.")], [("app", A, "Second pass at 9:15.")]),
}


class CheckCases(unittest.TestCase):
    def test_every_check_has_cases(self):
        self.assertEqual(sorted(CASES), sorted(all_checks()))


def _make(check, ops, expect):
    def test(self):
        with Fleet(ops=ops) as fl:
            got = checks(fl.report())
        if expect:
            self.assertIn(check, got)
        else:
            self.assertNotIn(check, got)
    return test


for _cid, (_good, _bad) in CASES.items():
    _name = _cid.lower().replace("-", "_")
    setattr(CheckCases, "test_%s_good" % _name, _make(_cid, _good, False))
    setattr(CheckCases, "test_%s_bad" % _name, _make(_cid, _bad, True))


if __name__ == "__main__":
    unittest.main()
