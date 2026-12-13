# Review checklists

Both checklists are enforced by tests; a miss found in review becomes a new fixture test.

## A. Design checklist (8 items)
| # | Requirement | Where | Test |
|---|---|---|---|
| 1 | Staged/index parity: `--staged` takes file lists AND contents from the git index; untracked files ignored | `common.Tree` | `Calibration.test_1_staged_index_parity` |
| 2 | Existence guards + `with` handles; missing file = finding or exit 2, never a traceback | `Tree.read`, `load_config` | `Calibration.test_2_existence_guards`, `Cli.test_exit_2_*`, suite runs with `-W error::ResourceWarning` |
| 3 | No silent truncation: capped listing prints `... and N more`; `--json` carries every finding | `engine.render_text` | `Calibration.test_3_no_silent_truncation` |
| 4 | One clock helper: `H:MM`, `HH:MM`, optional am/pm (12am -> 00); prose skips bare hours | `common.parse_clocks` | `Helpers.test_clock_normalisation` |
| 5 | Tight delete gate: explicit prohibition/approval phrases or junk/phishing/spam only | `d5_skills.GATE_RE` | `Calibration.test_4_tight_delete_gate`, `test_sk_delete_*` |
| 6 | Symmetric cross-checks: a contradiction is attributed to both skills | `d5_skills.contradictions` | `Calibration.test_5_symmetric_contradictions` |
| 7 | Two-sided proofs: no lost lines AND no invented/duplicated lines; only an archive-pointer header ignored | `common.proof_diff` | `Calibration.test_6_two_sided_proofs`, `test_art_proof_*` |
| 8 | Clean path resolution: explicit relative paths under root only; bare names fall back to configured dirs | `d5_skills.resolve` | `Helpers.test_escaping_skill_path_flagged`, `test_sk_path_*` |

## B. Maker-checker calibration (6 items)
| # | Item | Test |
|---|---|---|
| 1 | Staged/index vs working-tree parity | `Calibration.test_1_staged_index_parity` |
| 2 | File-existence guards and `with` handles on every read | `Calibration.test_2_existence_guards` |
| 3 | No silent truncation of findings | `Calibration.test_3_no_silent_truncation` |
| 4 | Tight regexes; no loose keyword bypasses | `Calibration.test_4_tight_delete_gate` |
| 5 | Symmetric cross-checks (both sides attributed) | `Calibration.test_5_symmetric_contradictions` |
| 6 | Two-sided no-loss / no-duplicate proofs | `Calibration.test_6_two_sided_proofs` |

## C. Challenge fixes (0.2.0)
| Item | Fix | Test (tests/test_challenge.py unless noted) |
|---|---|---|
| D1 | `--staged` uses `ls-files -s` (regular blobs only), reads blobs by id, works from subdirs/worktrees; `.git/hooks` via `rev-parse --git-path hooks` | `D1Staged.*` |
| D2 | `load_config` type-checks keys and compiles regexes; unwritable `--out` exits 2 | `D2ConfigErrors.*` |
| D3 | invalid `contradiction_pairs` exit 2; telemetry checked without a routines export | `D3NoSilentSkips.*` |
| D4 | verify/output need heading or label; junk gate only on the delete line; approvals need configured owners; purge/wipe/`rm -fr`; hook comments ignored | `D4TightRegexes.*`, `test_core.Calibration.test_4_tight_delete_gate` |
| D5 | path needs extension/trailing slash/existing parent; claims need paths; table hours only in time columns; fenced code skipped; key/value, bearer and provider-prefix secret shapes | `D5FalsePositivesAndLeaks.*` |
| P1 | dim 6 N/A when nothing enforcement-related is set; `hook_files` / `ci_files` | `PlatformAgnostic.test_p1_*` |
| P2 | dim 3 N/A without matching files (dim 2 likewise without publish files) | `PlatformAgnostic.test_p2_*`, `test_p4_*` |
| P3 | `skill_glob`, single-file and YAML skills, `skill_name_required` | `PlatformAgnostic.test_p3_*`, `Schema.*` |
| P4 | `fleet.minimal.json`, N/A table, recipes | `PlatformAgnostic.test_p4_*` |
| Polish | `leak_allow`; identical hook copies are not `ENF-DUP` | `Polish.*` |

Optional second opinion: an outside code reviewer may read the public code only; never send private
configs, denylists or fleet files.
