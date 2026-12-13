# Changelog

## 0.2.1 - 2026-12-13
- Any hard finding forces FAIL and exit 1; the verdict line states the reason; JSON adds `hard`
  (`pass` always matches the exit code).
- Plain-prompt recipe no longer sets `skills_dir`.

## 0.2.0 - 2026-12-13
- Challenge fixes D1-D5 and P1-P4: staged mode from subdirs/worktrees, validated config (exit 2, no
  tracebacks), no silent check skips, tighter verify/output/delete/hook regexes, fewer false positives
  and wider secret shapes, N/A instead of evidence-free scores, hook_files/ci_files, skill_glob,
  fleet.minimal.json and platform recipes.
- Polish: leak_allow; identical hook copies are not ENF-DUP.

## 0.1.0 - 2026-12-13
- First local build: 8 dimensions, 50 checks, terminal scorecard, `--json` with `schema.json`,
  `--staged`, `--only`, `--explain`.
- Synthetic fixtures: `fixtures/example-fleet` (scores 10) and `fixtures/broken-fleet`
  (one seeded fault per check; leak-shaped faults are added at runtime by `fixtures/seed.py`).
- Tests: one good and one bad case per check, calibration tests, and `tests/test_no_pii.py`.
- Real-layout hardening: wrapped invariants format, multi-line frontmatter, roster column mapping,
  agent aliases, path aliases, self-owner placeholders, extra owner rules, tighter id-provenance regex.
