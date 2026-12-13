"""Regression tests for the maker-checker challenge items D1-D5, P1-P4 and the two polish items."""
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from tests.helpers import EXAMPLE, REPO, Fleet, checks, findings, read, secret, write
import eval as cli
from fleet_audit.common import DEFAULTS, Tree, load_config
from fleet_audit.d2_leaks import scan_line
from fleet_audit.engine import evaluate

BT = chr(96)
TRI = "skills/inbox-triage/SKILL.md"


def run_cli(*args):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(list(args))
    return code, out.getvalue(), err.getvalue()


def git(cwd, *args):
    return subprocess.run(["git", "-C", cwd, "-c", "user.name=Test", "-c", "user.email=test@example.com",
                           "-c", "init.defaultBranch=main"] + list(args),
                          capture_output=True, check=True)


def dims(report):
    return {d["id"]: d for d in report["dimensions"]}


class D1Staged(unittest.TestCase):
    def test_d1_subdir_root_staged_leak_symlink_and_hooks(self):
        with tempfile.TemporaryDirectory() as top:
            sub = os.path.join(top, "nested", "fleet")
            shutil.copytree(EXAMPLE, sub)
            cfg = json.loads(read(sub, "fleet.json"))
            cfg["hooks_dirs"] = [".git/hooks"]
            write(sub, "fleet.json", json.dumps(cfg))
            git(top, "init", "-q")
            clean = read(sub, "agents/alpha.md")
            write(sub, "agents/alpha.md", clean + "key " + secret() + "\n")
            os.symlink("agents/alpha.md", os.path.join(sub, "link.md"))
            git(top, "add", ".")
            write(sub, "agents/alpha.md", clean)  # working tree is clean, index has the leak
            write(top, ".git/hooks/pre-commit", "#!/bin/sh\npython3 eval.py --staged\n")
            config = os.path.join(sub, "fleet.json")
            staged = evaluate(load_config(config), staged=True)
            work = evaluate(load_config(config))
            self.assertIn("LEAK-SECRET", checks(staged))
            self.assertNotIn("LEAK-SECRET", checks(work))
            self.assertNotIn("ENF-HOOK", checks(staged))
            self.assertNotIn("link.md", Tree(sub, staged=True).files())
            self.assertIn("agents/alpha.md", Tree(sub, staged=True).files())
            code, out, err = run_cli("--config", config, "--staged", "--json")
            self.assertEqual((code, err), (1, ""))  # one hard leak fails even though the overall is above 8
            self.assertIn("LEAK-SECRET", out)

    def test_d1_worktree_hooks_via_git_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            main = os.path.join(tmp, "main")
            shutil.copytree(EXAMPLE, main)
            cfg = json.loads(read(main, "fleet.json"))
            cfg["hooks_dirs"] = [".git/hooks"]
            write(main, "fleet.json", json.dumps(cfg))
            git(main, "init", "-q")
            git(main, "add", ".")
            git(main, "commit", "-q", "-m", "fixture")
            wt = os.path.join(tmp, "wt")
            git(main, "worktree", "add", "-q", wt)
            write(main, ".git/hooks/pre-commit", "#!/bin/sh\npython3 eval.py --staged\n")
            self.assertTrue(os.path.isfile(os.path.join(wt, ".git")))
            rep = evaluate(load_config(os.path.join(wt, "fleet.json")), staged=True)
            self.assertNotIn("ENF-HOOK", checks(rep))
            self.assertEqual(rep["overall"], 10)


class D2ConfigErrors(unittest.TestCase):
    BAD = [("rule_files", 5), ("proofs", ["x"]), ("provenance_patterns", ["("]), ("archive_pointer", "("),
           ("contradiction_pairs", [{"id": "x", "a": "(", "b": "y"}]), ("leak_allow", [{"check": "NOPE", "glob": "*"}]),
           ("max_age_days", {"telemetry": "1"}), ("agent_files", 3), ("min_score", "8"), ("skill_glob", 7),
           ("hook_files", "ci.yml"), ("roster_columns", {"agent": 1}), ("extra_owner_rules", [["a"]])]

    def test_d2_bad_types_and_regexes_exit_2(self):
        for key, val in self.BAD:
            with Fleet(ops=[("cfg", key, val)]) as fl:
                code, _, err = run_cli("--config", fl.config)
            self.assertEqual(code, 2, key)
            self.assertIn("config error", err, key)
            self.assertNotIn("Traceback", err, key)

    def test_d2_subprocess_has_no_traceback(self):
        with Fleet(ops=[("cfg", "rule_files", 5)]) as fl:
            res = subprocess.run([sys.executable, "-W", "error::ResourceWarning", os.path.join(REPO, "eval.py"),
                                  "--config", fl.config], capture_output=True, text=True)
        self.assertEqual(res.returncode, 2)
        self.assertNotIn("Traceback", res.stderr)

    def test_d2_unwritable_out_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, _, err = run_cli("--config", os.path.join(EXAMPLE, "fleet.json"), "--out",
                                   os.path.join(tmp, "missing-dir", "r.txt"))
        self.assertEqual(code, 2)
        self.assertIn("cannot write --out", err)


class D3NoSilentSkips(unittest.TestCase):
    def test_d3_invalid_pair_exit_2(self):
        for pair in ({"id": "x", "a": "only a"}, "not-an-object", {"a": 1, "b": "y"}):
            with Fleet(ops=[("cfg", "contradiction_pairs", [pair])]) as fl:
                self.assertEqual(run_cli("--config", fl.config)[0], 2, pair)

    def test_d3_telemetry_without_routines_export(self):
        ops = [("cfg", "routines_export", None), ("set", "telemetry.jsonl", '{"ts": "2025-12-01T07:30:00"}\n')]
        with Fleet(ops=ops) as fl:
            rep = fl.report()
        self.assertIn("RT-TELEMETRY", checks(rep))
        self.assertEqual(dims(rep)[7]["score"], 9)
        with Fleet(ops=[("cfg", "routines_export", None)]) as fl:
            self.assertEqual(dims(fl.report())[7]["score"], 10)


class D4TightRegexes(unittest.TestCase):
    def test_d4_verify_needs_heading_or_label(self):
        bare = [("rep", TRI, "## Verify", "## Notes"),
                ("rep", TRI, "- Every item sits in exactly one bucket.", "- Stop if unsure and never guess.")]
        with Fleet(ops=bare) as fl:
            self.assertIn("SK-VERIFY", checks(fl.report()))
        label = [("rep", TRI, "## Verify", "## Notes"),
                 ("rep", TRI, "- Every item sits in exactly one bucket.", "Verify: every item sits in one bucket.")]
        with Fleet(ops=label) as fl:
            self.assertNotIn("SK-VERIFY", checks(fl.report()))

    def test_d4_output_needs_heading_or_label(self):
        bare = [("rep", TRI, "## Output", "## Notes"),
                ("rep", TRI, "- One count per bucket, posted to the digest.", "- Commit, then reply with counts.")]
        with Fleet(ops=bare) as fl:
            self.assertIn("SK-OUTPUT", checks(fl.report()))
        label = [("rep", TRI, "## Output", "## Notes"),
                 ("rep", TRI, "- One count per bucket, posted to the digest.", "**Output:** one count per bucket.")]
        with Fleet(ops=label) as fl:
            self.assertNotIn("SK-OUTPUT", checks(fl.report()))

    def test_d4_junk_gate_only_on_delete_line(self):
        line = "3. Delete only spam items; never delete anything else."
        with Fleet(ops=[("rep", TRI, line, "3. Move junk to the bin.\n   Delete old files weekly.")]) as fl:
            self.assertIn("SK-DELETE", checks(fl.report()))
        with Fleet(ops=[("rep", TRI, line, "3. Delete phishing mail on sight.")]) as fl:
            self.assertNotIn("SK-DELETE", checks(fl.report()))

    def test_d4_approval_needs_configured_owner(self):
        line = "3. Delete only spam items; never delete anything else."
        with Fleet(ops=[("rep", TRI, line, "3. Delete stale items after nobody approves.")]) as fl:
            self.assertIn("SK-DELETE", checks(fl.report()))
        ops = [("rep", TRI, line, "3. Delete stale items after ops-lead approves."), ("cfg", "approvers", ["ops-lead"])]
        with Fleet(ops=ops) as fl:
            self.assertNotIn("SK-DELETE", checks(fl.report()))

    def test_d4_purge_wipe_rm_fr(self):
        line = "3. Delete only spam items; never delete anything else."
        for bad in ("3. Run rm -fr build weekly.", "3. Purge temp files nightly.", "3. Wipe the cache."):
            with Fleet(ops=[("rep", TRI, line, bad)]) as fl:
                self.assertIn("SK-DELETE", checks(fl.report()), bad)
        with Fleet(ops=[("rep", TRI, line, "3. Never purge or wipe the archive.")]) as fl:
            self.assertNotIn("SK-DELETE", checks(fl.report()))

    def test_d4_hook_comment_does_not_count(self):
        with Fleet(ops=[("set", "tools/hooks/pre-commit", "#!/bin/sh\n# eval.py\necho skip\n")]) as fl:
            self.assertIn("ENF-HOOK", checks(fl.report()))
        with Fleet(ops=[("set", "tools/hooks/pre-commit", "#!/bin/sh\n# run the checker\npython3 eval.py\n")]) as fl:
            self.assertNotIn("ENF-HOOK", checks(fl.report()))


class D5FalsePositivesAndLeaks(unittest.TestCase):
    def test_d5_prose_slash_is_not_a_path(self):
        with Fleet(ops=[("app", TRI, "Record " + BT + "pass/fail" + BT + " per item.")]) as fl:
            self.assertNotIn("SK-PATH", checks(fl.report()))
        for tok in ("queue/missing.md", "queue/nothere"):
            with Fleet(ops=[("app", TRI, "Open " + BT + tok + BT + ".")]) as fl:
                self.assertIn("SK-PATH", checks(fl.report()), tok)

    def test_d5_claim_needs_a_path(self):
        with Fleet(ops=[("app", "agents/beta.md", "beta writes " + BT + "JSON" + BT + " reports.")]) as fl:
            self.assertNotIn("FM-CLAIM", checks(fl.report()))
        with Fleet(ops=[("app", "agents/beta.md", "beta writes " + BT + "queue/" + BT + " too.")]) as fl:
            self.assertIn("FM-CLAIM", checks(fl.report()))

    def test_d5_table_integers_only_in_time_columns(self):
        with Fleet(ops=[("app", "agents/alpha.md", "\n| runs | retries |\n|---|---|\n| 5 | 3 |")]) as fl:
            self.assertNotIn("FM-CLOCK", checks(fl.report()))
        with Fleet(ops=[("app", "agents/alpha.md", "\n| job | time |\n|---|---|\n| recap | 9 |")]) as fl:
            got = findings(fl.report(), "FM-CLOCK")
        self.assertEqual([fd["message"] for fd in got], ["clock 09:00 is not canonical"])

    def test_d5_fenced_code_is_skipped(self):
        fence = BT * 3
        block = "\n" + fence + "\n# Not a title\nrm -rf /tmp/x\nsee " + BT + "tools/none.py" + BT + " at 9:15\n" + fence
        with Fleet(ops=[("rep", TRI, "# Inbox triage", "Inbox triage"), ("app", TRI, block)]) as fl:
            got = checks(fl.report())
        self.assertIn("SK-H1", got)
        self.assertFalse(got & {"SK-PATH", "SK-DELETE", "FM-CLOCK"}, got)

    def test_d5_leak_scanner_shapes(self):
        bad = [
            "SECRET_KEY = '" + "abcd" + "1234efgh" + "'",
            "DB_PASS" + "WORD=" + "Zx9kQ2mP7vL4nR8t",
            '"api_key": "' + "Zx9kQ2mP7vL4nR8t" + '"',
            "Authorization: " + "Bea" + "rer " + "ey" + "JhbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiIxMjM0In0",
            "key " + "sk-" + "proj-" + "A1b2" * 6,
            "pat " + "github" + "_pat_" + "11AB" * 6,
            "maps " + "AI" + "za" + "Sy" + "A1b2C3d4" * 4 + "x",
        ]
        good = ["token = load_token_from_environment_var", "password: <set in env>",
                "api_key = os.environ['API_KEY']", "token: '" + "$" + "{TOKEN}'", "monkey = banana_split_value_here"]
        for line in bad:
            self.assertIn("LEAK-SECRET", scan_line(line), line)
        for line in good:
            self.assertNotIn("LEAK-SECRET", scan_line(line), line)


class PlatformAgnostic(unittest.TestCase):
    def _bare(self, cfg, files=None):
        tmp = tempfile.TemporaryDirectory()
        for rel, text in (files or {}).items():
            write(tmp.name, rel, text)
        write(tmp.name, "fleet.json", json.dumps(cfg))
        return tmp, os.path.join(tmp.name, "fleet.json")

    def test_p1_root_only_is_all_na(self):
        tmp, config = self._bare({"root": "."})
        with tmp:
            rep = evaluate(load_config(config))
            code, out, _ = run_cli("--config", config)
        self.assertEqual({d["status"] for d in rep["dimensions"]}, {"n/a"})
        self.assertIsNone(dims(rep)[6]["score"])
        self.assertIsNone(dims(rep)[3]["score"])
        self.assertIn("no dimension had evidence", out)
        self.assertEqual(code, 1)

    def test_p1_ci_files_count_as_enforcement(self):
        ops = [("cfg", "hooks_dirs", []), ("cfg", "ci_files", ["ci/checks.yml"]),
               ("set", "ci/checks.yml", "steps:\n  - run: python3 eval.py --config fleet.json\n")]
        with Fleet(ops=ops) as fl:
            self.assertNotIn("ENF-HOOK", checks(fl.report()))
        ops[2] = ("set", "ci/checks.yml", "steps:\n  # - run: python3 eval.py\n  - run: echo ok\n")
        with Fleet(ops=ops) as fl:
            self.assertIn("ENF-HOOK", checks(fl.report()))
        ops = [("cfg", "hooks_dirs", []), ("cfg", "hook_files", [".pre-commit-config.yaml"]),
               ("set", ".pre-commit-config.yaml", "repos:\n  - hooks:\n      - entry: python3 eval.py\n")]
        with Fleet(ops=ops) as fl:
            self.assertNotIn("ENF-HOOK", checks(fl.report()))

    def test_p2_dim3_na_without_files(self):
        ops = [("cfg", "rule_files", []), ("cfg", "agent_files", "nomatch/*.md"), ("cfg", "proofs", [])]
        with Fleet(ops=ops) as fl:
            self.assertEqual(dims(fl.report())[3]["status"], "n/a")

    def test_p3_skill_glob_single_file_and_yaml(self):
        mdc = ("---\nname: triage\ndescription: Sort incoming requests into the right queue before the digest.\n---\n"
               "# Triage\nVerify: every request has a queue.\nOutput: one line per request.\n")
        yml = ("name: review\ndescription: Review a draft against the style guide and list required fixes.\n"
               "verify: every fix cites a rule\noutput: a numbered list of fixes\n")
        files = {"prompts/triage.mdc": mdc, "prompts/review.yaml": yml,
                 "prompts/nameless.mdc": mdc.replace("name: triage\n", "")}
        cfg = {"root": ".", "skills_dir": "prompts", "skill_glob": ["*.mdc", "*.yaml"], "skill_name_required": False}
        tmp, config = self._bare(cfg, files)
        with tmp:
            from fleet_audit.common import Context
            from fleet_audit.d5_skills import skills
            ctx = Context(load_config(config), Tree(os.path.dirname(config)))
            self.assertEqual(sorted(skills(ctx)), [("nameless", "prompts/nameless.mdc"),
                                                   ("review", "prompts/review.yaml"), ("triage", "prompts/triage.mdc")])
            self.assertEqual(findings(evaluate(load_config(config)), "SK-NAME"), [])
        cfg["skill_name_required"] = True
        tmp, config = self._bare(cfg, files)
        with tmp:
            got = findings(evaluate(load_config(config)), "SK-NAME")
        self.assertEqual([fd["file"] for fd in got], ["prompts/nameless.mdc"])
        self.assertEqual(dims(evaluate(load_config(os.path.join(EXAMPLE, "fleet.json"))))[5]["score"], 10)

    def test_p4_minimal_config_and_readme_recipes(self):
        with open(os.path.join(REPO, "fleet.minimal.json"), encoding="utf-8") as fh:
            minimal = json.load(fh)
        tmp, config = self._bare(minimal)
        with tmp:
            rep = evaluate(load_config(config))
        self.assertEqual({d["status"] for d in rep["dimensions"]}, {"n/a"})
        tmp, config = self._bare(minimal, {"agents/a.md": "# a\nPlain prompt.\n"})
        with tmp:
            rep = evaluate(load_config(config))
        self.assertEqual(dims(rep)[3]["score"], 10)
        self.assertEqual(dims(rep)[2]["score"], 10)
        self.assertEqual(dims(rep)[6]["status"], "n/a")
        with open(os.path.join(REPO, "README.md"), encoding="utf-8") as fh:
            blocks = re.findall(BT * 3 + r"json\n(.*?)" + BT * 3, fh.read(), re.S)
        self.assertGreaterEqual(len(blocks), 3)
        for block in blocks:
            tmp, config = self._bare(json.loads(block))
            with tmp:
                load_config(config)


class Polish(unittest.TestCase):
    def test_leak_allow(self):
        base = [("app", "agents/alpha.md", "relay 192.0.2.10")]
        for allow in ([{"check": "LEAK-IP", "glob": "agents/*.md"}], [["LEAK-IP", "agents/*.md"]]):
            with Fleet(ops=base + [("cfg", "leak_allow", allow)]) as fl:
                self.assertNotIn("LEAK-IP", checks(fl.report()))
        with Fleet(ops=base + [("cfg", "leak_allow", [{"check": "LEAK-IP", "glob": "rules/*"}])]) as fl:
            self.assertIn("LEAK-IP", checks(fl.report()))

    def test_identical_hook_copies_are_not_dup(self):
        hook = read(EXAMPLE, "tools/hooks/pre-commit")
        ops = [("cfg", "hooks_dirs", ["tools/hooks", "hooks"]), ("set", "hooks/pre-commit", hook.replace("\n", "  \r\n"))]
        with Fleet(ops=ops) as fl:
            self.assertNotIn("ENF-DUP", checks(fl.report()))
        ops[1] = ("set", "hooks/pre-commit", "#!/bin/sh\npython3 eval.py --config other.json\n")
        with Fleet(ops=ops) as fl:
            self.assertIn("ENF-DUP", checks(fl.report()))


class Schema(unittest.TestCase):
    def test_config_schema_covers_every_key_and_validates_configs(self):
        from tests.test_core import SchemaCheck
        with open(os.path.join(REPO, "schema.json"), encoding="utf-8") as fh:
            cfg_schema = json.load(fh)["$defs"]["config"]
        self.assertEqual(set(cfg_schema["properties"]), set(DEFAULTS) | {"root"})
        for path in ("fleet.example.json", "fleet.minimal.json", "fixtures/example-fleet/fleet.json",
                     "fixtures/broken-fleet/fleet.json"):
            with open(os.path.join(REPO, path), encoding="utf-8") as fh:
                SchemaCheck.ok(json.load(fh), cfg_schema)


if __name__ == "__main__":
    unittest.main()
