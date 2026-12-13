"""Pre-release catches T1 (hard findings force FAIL) and T2 (plain-prompt recipe passes)."""
import json
import os
import re
import tempfile
import unittest

from tests.helpers import REPO
from tests.test_challenge import run_cli

BT = chr(96)


def build(root, cfg, files):
    for rel, text in files.items():
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
    cfg_path = os.path.join(root, "fleet.json")
    with open(cfg_path, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh)
    return cfg_path


def readme_recipe(title):
    with open(os.path.join(REPO, "README.md"), encoding="utf-8") as fh:
        text = fh.read()
    m = re.search(re.escape(title) + r".*?" + BT * 3 + r"json\n(.*?)" + BT * 3, text, re.S)
    return json.loads(m.group(1))


class T1HardForcesFail(unittest.TestCase):
    def _run(self, plant):
        with tempfile.TemporaryDirectory() as tmp:
            prompt = "Summarize the notes in one paragraph.\n"
            if plant:
                prompt += "key " + "sk" + "-" + "Q7zK2mP9vL4nR8tW3xY6" + "aB\n"
            cfg = build(tmp, {"root": ".", "agent_files": "prompts/*.md", "publish_set": ["prompts/*.md"]},
                        {"prompts/summarize.md": prompt})
            code, out, _ = run_cli("--config", cfg)
            jcode, jout, _ = run_cli("--config", cfg, "--json")
        return code, out, jcode, json.loads(jout)

    def test_t1_planted_secret_forces_fail_and_exit_1(self):
        code, out, jcode, rep = self._run(True)
        self.assertEqual(code, 1)
        self.assertIn("FAIL (1 hard finding(s))", out)
        self.assertIn("LEAK-SECRET", out)
        self.assertEqual(jcode, 1)
        self.assertFalse(rep["pass"])
        self.assertEqual(rep["hard"], 1)
        self.assertTrue(all(d["score"] in (None, 7) or d["score"] >= 7 for d in rep["dimensions"]))

    def test_t1_clean_minimal_passes(self):
        code, out, jcode, rep = self._run(False)
        self.assertEqual((code, jcode), (0, 0))
        self.assertIn("PASS", out)
        self.assertTrue(rep["pass"])
        self.assertEqual(rep["hard"], 0)
        self.assertEqual(rep["overall"], 10)

    def test_t1_pass_matches_exit_code_on_fixtures(self):
        for cfg in ("fixtures/example-fleet/fleet.json", "fixtures/broken-fleet/fleet.json"):
            code, _, _ = run_cli("--config", os.path.join(REPO, cfg))
            jcode, jout, _ = run_cli("--config", os.path.join(REPO, cfg), "--json")
            self.assertEqual(code, jcode)
            self.assertEqual(json.loads(jout)["pass"], code == 0, cfg)
        with open(os.path.join(REPO, "schema.json"), encoding="utf-8") as fh:
            self.assertIn("hard", json.load(fh)["required"])


class T2PlainPromptRecipe(unittest.TestCase):
    def test_t2_plain_prompt_recipe_passes_clean_folder(self):
        recipe = readme_recipe("Plain prompt folder")
        self.assertNotIn("skills_dir", recipe)
        files = {
            "prompts/summarize.md": "# Summarizer\nSummarize the notes in three bullet points.\n",
            "prompts/translate.md": "Translate the text to plain English and keep names unchanged.\n",
            "prompts/extract.md": "List every action item with its owner.\n",
        }
        with tempfile.TemporaryDirectory() as tmp:
            cfg = build(tmp, recipe, files)
            code, out, _ = run_cli("--config", cfg)
        self.assertEqual(code, 0, out)
        self.assertIn("PASS", out)
        self.assertNotIn("FAIL", out)


if __name__ == "__main__":
    unittest.main()
