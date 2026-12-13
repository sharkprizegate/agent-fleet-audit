"""Fixture verdicts, CLI, schema, helpers and the maker-checker calibration items."""
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout

from tests.helpers import BROKEN, EXAMPLE, REPO, Fleet, checks, findings, write
import eval as cli
from fleet_audit import common
from fleet_audit.common import (Tree, norm_rel, owner_of, parse_clocks, parse_owners, proof_diff,
                                score, Finding, glob_re)
from fleet_audit.engine import all_checks, render_text
import seed

ROSTER_PATH = "roster.md"
EXCLUSIVE = {"INV-FILE", "OWN-FILE", "ENF-AUDIT", "RT-EXPORT"}


def run_cli(*args):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(list(args))
    return code, out.getvalue(), err.getvalue()


class SchemaCheck:
    """Minimal JSON-schema subset: type, required, properties, items, enum."""
    TYPES = {"object": dict, "array": list, "string": str, "boolean": bool, "null": type(None)}

    @classmethod
    def ok(cls, value, schema, path="$"):
        types = schema.get("type")
        if types:
            types = types if isinstance(types, list) else [types]
            if not any(cls._is(value, t) for t in types):
                raise AssertionError("%s: %r is not %s" % (path, value, types))
        if "enum" in schema and value not in schema["enum"]:
            raise AssertionError("%s: %r not in enum" % (path, value))
        if isinstance(value, dict):
            for key in schema.get("required", []):
                if key not in value:
                    raise AssertionError("%s: missing %s" % (path, key))
            for key, sub in schema.get("properties", {}).items():
                if key in value:
                    cls.ok(value[key], sub, path + "." + key)
        if isinstance(value, list) and "items" in schema:
            for i, item in enumerate(value):
                cls.ok(item, schema["items"], "%s[%d]" % (path, i))

    @classmethod
    def _is(cls, v, t):
        if t == "integer":
            return isinstance(v, int) and not isinstance(v, bool)
        if t == "number":
            return isinstance(v, (int, float)) and not isinstance(v, bool)
        return isinstance(v, cls.TYPES[t])


class FixtureVerdicts(unittest.TestCase):
    def test_example_fleet_scores_10(self):
        with Fleet() as fl:
            rep = fl.report()
        self.assertEqual(rep["overall"], 10)
        self.assertTrue(rep["pass"])
        self.assertEqual([d["score"] for d in rep["dimensions"]], [10] * 8)
        self.assertEqual(rep["warnings"], [])

    def test_committed_broken_fleet_fails(self):
        with Fleet(src=BROKEN) as fl:
            rep = fl.report()
        self.assertLess(rep["overall"], 8)
        self.assertFalse(rep["pass"])

    def test_seeded_broken_fleet_lists_every_fault(self):
        with tempfile.TemporaryDirectory() as tmp:
            dst = seed.materialize(os.path.join(tmp, "bf"))
            rep = cli_report(os.path.join(dst, "fleet.json"))
        missing = set(all_checks()) - EXCLUSIVE - checks(rep)
        self.assertEqual(missing, set())
        self.assertLess(rep["overall"], 8)

    def test_seed_values_trigger_their_checks(self):
        from fleet_audit.d2_leaks import scan_line
        for check, line in seed.parts().items():
            self.assertIn(check, scan_line(line), check)


def cli_report(config):
    code, out, _ = run_cli("--config", config, "--json")
    return json.loads(out)


class Cli(unittest.TestCase):
    def test_exit_0_on_example(self):
        self.assertEqual(run_cli("--config", os.path.join(EXAMPLE, "fleet.json"))[0], 0)

    def test_exit_1_on_broken(self):
        self.assertEqual(run_cli("--config", os.path.join(BROKEN, "fleet.json"))[0], 1)

    def test_exit_2_missing_config(self):
        code, _, err = run_cli("--config", os.path.join(REPO, "no-such.json"))
        self.assertEqual(code, 2)
        self.assertIn("config error", err)

    def test_exit_2_bad_json_and_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "a.json", "{not json")
            write(tmp, "b.json", json.dumps({"root": "missing-dir"}))
            write(tmp, "c.json", json.dumps({"rule_files": []}))
            for name in ("a.json", "b.json", "c.json"):
                self.assertEqual(run_cli("--config", os.path.join(tmp, name))[0], 2, name)

    def test_explain(self):
        code, out, _ = run_cli("--explain", "sk-delete")
        self.assertEqual(code, 0)
        self.assertIn("SK-DELETE", out)
        self.assertEqual(run_cli("--explain", "NOPE")[0], 2)

    def test_only(self):
        rep = json.loads(run_cli("--config", os.path.join(EXAMPLE, "fleet.json"), "--json", "--only", "2,routine hygiene")[1])
        self.assertEqual([d["id"] for d in rep["dimensions"]], [2, 7])
        self.assertEqual(run_cli("--config", os.path.join(EXAMPLE, "fleet.json"), "--only", "99")[0], 2)

    def test_json_matches_schema(self):
        with open(os.path.join(REPO, "schema.json"), encoding="utf-8") as fh:
            schema = json.load(fh)
        for fleet in (EXAMPLE, BROKEN):
            SchemaCheck.ok(cli_report(os.path.join(fleet, "fleet.json")), schema)

    def test_out_file_and_subprocess_resourcewarning(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "r.json")
            res = subprocess.run([sys.executable, "-W", "error::ResourceWarning", os.path.join(REPO, "eval.py"),
                                  "--config", os.path.join(BROKEN, "fleet.json"), "--json", "--out", out],
                                 capture_output=True, text=True, cwd=REPO)
            self.assertEqual(res.returncode, 1, res.stderr)
            self.assertEqual(res.stdout, "")
            with open(out, encoding="utf-8") as fh:
                self.assertFalse(json.load(fh)["pass"])

    def test_cli_does_not_modify_target(self):
        def snapshot(root):
            snap = {}
            for d, _, fs in os.walk(root):
                for n in fs:
                    p = os.path.join(d, n)
                    snap[p] = os.stat(p).st_mtime_ns
            return snap
        with Fleet(src=BROKEN) as fl:
            before = snapshot(fl.root)
            run_cli("--config", fl.config)
            self.assertEqual(before, snapshot(fl.root))


class Helpers(unittest.TestCase):
    def test_clock_normalisation(self):
        self.assertEqual(parse_clocks("at 12am and 12pm"), ["00:00", "12:00"])
        self.assertEqual(parse_clocks("7:05 PM, 07:30, 4:00 pm"), ["19:05", "07:30", "16:00"])
        self.assertEqual(parse_clocks("at 9 sharp"), [])
        self.assertEqual(parse_clocks("9", prose=False), ["09:00"])
        self.assertEqual(parse_clocks("version 1.10:30x"), [])

    def test_norm_rel(self):
        self.assertEqual(norm_rel("a/./b/../c.md"), "a/c.md")
        self.assertIsNone(norm_rel("../x"))
        self.assertIsNone(norm_rel("/abs/x"))
        self.assertIsNone(norm_rel("~/x"))

    def test_glob(self):
        self.assertTrue(glob_re("tools/*").match("tools/a.py"))
        self.assertFalse(glob_re("tools/*").match("tools/hooks/pre-commit"))
        self.assertTrue(glob_re("**/*.md").match("a/b/c.md"))

    def test_score(self):
        mk = lambda sev: Finding("X", sev, "", 0, "", "")
        self.assertEqual(score([]), 10)
        self.assertEqual(score([mk("hard")]), 7)
        self.assertEqual(score([mk("soft")] * 4), 6)
        self.assertEqual(score([mk("hard")] * 5), 0)

    def test_owner_table_format(self):
        text = "| Path | Owner | Others |\n|---|---|---|\n| a.md, docs/ | alpha (lead) | read |\n"
        rules = parse_owners(text)
        self.assertEqual(owner_of("docs/x.md", rules), "alpha")
        self.assertEqual(owner_of("a.md", rules), "alpha")
        self.assertIsNone(owner_of("b.md", rules))

    def test_invariants_wrapped_format(self):
        inv = {"version": 1, "note": "x", "invariants": [
            {"id": "A", "file": "rules/core.md", "pattern": "Read-only by default."},
            {"id": "B", "file": "rules/core.md", "pattern": "Not in the file."}]}
        with Fleet(ops=[("set", "invariants.json", json.dumps(inv))]) as fl:
            got = findings(fl.report(), "INV-ANCHOR")
        self.assertEqual(len(got), 1)

    def test_roster_columns_and_slugs(self):
        roster = ("| Bot | Owns |\n|---|---|\n| Alpha (lead) | §queue/§, shared/log.md (line-scoped), digests |\n"
                  "| Beta | §reports/§, shared/log.md (line-scoped) |\n").replace("§", chr(96))
        ops = [("set", "roster.md", roster), ("cfg", "roster_columns", {"agent": "bot", "file": None, "writes": "owns"})]
        with Fleet(ops=ops) as fl:
            got = checks(fl.report())
        self.assertFalse(got & {"OWN-ROSTER", "OWN-ORPHAN", "OWN-DUPWRITE", "FM-ROSTER"}, got)

    def test_extra_owner_rules_and_prov_separator(self):
        ops = [("rep", "OWNERS.md", "tools/ beta\n", ""), ("cfg", "extra_owner_rules", [["tools/", "beta"]]),
               ("app", "rules/core.md", "- Cite the message id or miss id in the proposal.")]
        with Fleet(ops=ops) as fl:
            got = checks(fl.report())
        self.assertFalse(got & {"OWN-NOOWNER", "ART-PROV"}, got)
        with Fleet(ops=[("app", "rules/core.md", "- Source: thread id: abc123")]) as fl:
            self.assertIn("ART-PROV", checks(fl.report()))

    def test_missing_denylist_warns(self):
        with Fleet(ops=[("cfg", "denylist_file", "nope.txt")]) as fl:
            rep = fl.report()
        self.assertTrue(rep["pass"])
        self.assertTrue(any("denylist" in w for w in rep["warnings"]))

    def test_routines_na_excluded_from_mean(self):
        with Fleet(ops=[("cfg", "routines_export", None), ("cfg", "telemetry_file", None), ("cfg", "drift_ceiling", None)]) as fl:
            rep = fl.report()
        d7 = [d for d in rep["dimensions"] if d["id"] == 7][0]
        self.assertEqual((d7["score"], d7["status"]), (None, "n/a"))
        self.assertAlmostEqual(rep["overall"], round(69 / 7, 2))

    def test_escaping_skill_path_flagged(self):
        ops = [("app", "skills/inbox-triage/SKILL.md", "See " + chr(96) + "../../outside.md" + chr(96))]
        with Fleet(ops=ops) as fl:
            got = findings(fl.report(), "SK-PATH")
        self.assertTrue(any("escaping" in fd["message"] for fd in got))

    def test_path_aliases_and_placeholders(self):
        bt = chr(96)
        ops = [("cfg", "path_aliases", ["/data/fleet"]),
               ("app", "skills/inbox-triage/SKILL.md", "Read " + bt + "/data/fleet/rules/core.md" + bt + ", " + bt + "/opt/elsewhere" + bt
                + ", " + bt + "reports/YYYY-MM-DD.md" + bt + "."),
               ("app", "skills/report-build/SKILL.md", "Bad: " + bt + "/data/fleet/rules/none.md" + bt)]
        with Fleet(ops=ops) as fl:
            got = findings(fl.report(), "SK-PATH")
        self.assertEqual([(fd["file"], "none.md" in fd["message"]) for fd in got], [("skills/report-build/SKILL.md", True)])

    def test_multiline_frontmatter_and_self_owner(self):
        from fleet_audit.d5_skills import frontmatter
        meta = frontmatter("---\nname: x\ndescription: >-\n  first part\n  second part\n---\n")
        self.assertEqual(meta["description"], "first part second part")
        rules = parse_owners("| Path | Owner |\n|---|---|\n| agents/<agent>.md | that agent |\n")
        self.assertEqual(owner_of("agents/beta.md", rules), "beta")

    def test_agent_aliases_and_roster_only(self):
        ops = [("rep", ROSTER_PATH, "| beta | agents/beta.md |", "| Reporter |  |"),
               ("app", ROSTER_PATH, "| gamma |  |  | 07:30 |"),
               ("cfg", "agent_aliases", {"beta": "Reporter"}), ("cfg", "roster_only_agents", ["gamma"])]
        with Fleet(ops=ops) as fl:
            got = checks(fl.report())
        self.assertFalse(got & {"OWN-ROSTER", "OWN-ORPHAN"}, got)

    def test_performance_50_files(self):
        ops = [("set", "agents/gen%02d.md" % i, "# gen%02d\n" % i + "Runs at 07:30.\n" * 40) for i in range(45)]
        with Fleet(ops=ops) as fl:
            t0 = time.perf_counter()
            fl.report()
            self.assertLess(time.perf_counter() - t0, 1.0)

    def test_no_socket_or_write_calls_in_package(self):
        pkg = os.path.join(REPO, "fleet_audit")
        for name in os.listdir(pkg):
            if name.endswith(".py"):
                with open(os.path.join(pkg, name), encoding="utf-8") as fh:
                    src = fh.read()
                self.assertIsNone(re.search(r"^\s*(?:import|from)\s+(?:socket|urllib|http|ftplib|smtplib)", src, re.M), name)
                self.assertIsNone(re.search(r"open\([^)]*['\"][wa]", src), name)


class Calibration(unittest.TestCase):
    """Maker-checker items 1-6 (docs/CHECKLISTS.md)."""

    def test_1_staged_index_parity(self):
        with Fleet() as fl:
            git = lambda *a: subprocess.run(["git", "-C", fl.root] + list(a), capture_output=True, check=True)
            git("init", "-q")
            git("add", ".")
            # working tree diverges from the index after staging
            write(fl.root, "agents/alpha.md", "# alpha\nkey " + "AK" + "IA" + "Q" * 16 + "\n")
            write(fl.root, "agents/untracked.md", "# untracked\n")
            tree = Tree(fl.root, staged=True)
            self.assertNotIn("agents/untracked.md", tree.files())
            self.assertNotIn("Q" * 16, tree.read("agents/alpha.md"))
            self.assertFalse(tree.exists("agents/untracked.md"))
            staged = fl.report(staged=True)
            work = fl.report()
        self.assertNotIn("LEAK-SECRET", checks(staged))
        self.assertIn("LEAK-SECRET", checks(work))

    def test_2_existence_guards(self):
        tree = Tree(EXAMPLE)
        self.assertIsNone(tree.read("no/such/file.md"))
        self.assertIsNone(tree.read("../escape.md"))
        with Fleet(ops=[("del", "OWNERS.md"), ("del", "invariants.json"), ("del", "tools/audit.py"),
                        ("del", "routines.json"), ("del", "telemetry.jsonl")]) as fl:
            rep = fl.report()
        self.assertTrue({"OWN-FILE", "INV-FILE", "ENF-AUDIT", "RT-EXPORT"} <= checks(rep))

    def test_3_no_silent_truncation(self):
        with Fleet(src=BROKEN) as fl:
            rep = fl.report()
        total = sum(len(d["findings"]) for d in rep["dimensions"])
        text = render_text(rep, limit=3)
        self.assertIn("... and %d more" % (total - 3), text)
        self.assertGreater(total, 3)

    def test_4_tight_delete_gate(self):
        from fleet_audit.d5_skills import DELETE_RE, gated
        rx = re.compile(r"(?i)\b(?:alpha) approves\b|\brequires (?:the )?(?:alpha)(?:'s)? (?:approval|sign-?off|yes)\b")
        ok = [["Delete it; never delete the rest."], ["Delete old items.", "alpha approves first."],
              ["Delete stale items; requires alpha approval."], ["Delete spam messages."],
              ["Never purge the archive."], ["Do not wipe the disk."]]
        bad = [["Delete items from the card list."], ["Delete items after nobody approves."],
               ["Move junk to the bin.", "Delete old files."], ["Delete stale items; requires care."],
               ["Run rm -fr build weekly."]]
        idx = lambda lines: next(i for i, l in enumerate(lines) if DELETE_RE.search(l))
        for lines in ok:
            self.assertTrue(gated(lines, idx(lines), rx), lines)
        for lines in bad:
            self.assertFalse(gated(lines, idx(lines), rx), lines)

    def test_5_symmetric_contradictions(self):
        with Fleet(ops=[("app", "skills/report-build/SKILL.md", "The digest runs after review.")]) as fl:
            got = findings(fl.report(), "SK-CONTRA")
        self.assertEqual(sorted(fd["file"] for fd in got),
                         ["skills/inbox-triage/SKILL.md", "skills/report-build/SKILL.md"])

    def test_6_two_sided_proofs(self):
        orig = "a\nb\nc\n"
        self.assertEqual(proof_diff(orig, "> Archived to old.md\nc\n", "a\nb\n"), ({}, {}))
        lost, inv = proof_diff(orig, "c\n", "a\n")
        self.assertEqual((dict(lost), dict(inv)), ({"b": 1}, {}))
        lost, inv = proof_diff(orig, "c\nc\n", "a\nb\n")
        self.assertEqual((dict(lost), dict(inv)), ({}, {"c": 1}))
        lost, inv = proof_diff(orig, "> not a pointer\nc\n", "a\nb\n")
        self.assertEqual(dict(inv), {"> not a pointer": 1})


if __name__ == "__main__":
    unittest.main()
