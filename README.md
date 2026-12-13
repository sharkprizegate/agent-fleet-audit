# agent-fleet-audit

A read-only scorecard for a fleet of AI agents that share rule files, agent files, skills or prompts,
a roster and an owners map. It scores up to 8 dimensions from 0 to 10 and prints a ranked remediation list.

- Python 3.10+, standard library only. MIT license.
- Strictly read-only: no writes outside `--out`, no outbound connections, no git mutations.
- Platform-agnostic: every path comes from your config. Anything you do not configure scores **N/A**
  (excluded from the mean), never an evidence-free 10.

## Quickstart
1. Copy a template: `cp fleet.minimal.json /path/outside/repo/fleet.json` (or the fuller `fleet.example.json`)
2. Edit `root` and the paths so they match your fleet (every key except `root` is optional).
3. Run: `python3 eval.py --config /path/outside/repo/fleet.json`

Try it on the fixtures:
```
python3 eval.py --config fixtures/example-fleet/fleet.json      # scores 10, exit 0
python3 eval.py --config fixtures/broken-fleet/fleet.json       # fails, exit 1
python3 fixtures/seed.py /tmp/broken && python3 eval.py --config /tmp/broken/fleet.json   # + leak faults
```

## Which dimensions will be N/A for you
| # | Dimension | Scored when you set | Checks |
|---|---|---|---|
| 1 | Invariant preservation | `invariants_file` | INV-FILE, INV-MISSING, INV-ANCHOR |
| 2 | Leak & secret hygiene | `publish_set` matching at least one file | LEAK-SECRET, -SSN, -EIN, -BANK, -CARD, -EMAIL, -PHONE, -IP, -DIGITS, -LAST4, -DENY, -MONEY |
| 3 | Artifact cleanliness | `rule_files` / `agent_files` matching a file, or `proofs` | ART-MISSING, -PROV, -LESSON, -STALE, -PENDING, -SIZE, -PROOF |
| 4 | Single-writer & roster ownership | `roster_file` or `owners_file` | OWN-FILE, -ROSTER, -ORPHAN, -DUPWRITE, -NOOWNER |
| 5 | Skill contracts & consistency | `skills_dir` (+ `skill_glob`) | SK-NAME, -DESC, -H1, -PATH, -VERIFY, -OUTPUT, -DEAD, -DELETE, -CONTRA, -FIXTURE |
| 6 | Mechanical enforcement | any of `hooks_dirs`, `hook_files`, `ci_files`, `audit_script`, `drift_ceiling` | ENF-HOOK, -DUP, -AUDIT, -GATE, -DRIFT |
| 7 | Routine hygiene | `routines_export` or `telemetry_file` | RT-EXPORT, -UNTIL, -ONESHOT, -DUPNAME, -DUPSCHED, -TELEMETRY |
| 8 | Feature-map alignment | `owners_file` | FM-SKILL-OWNER, FM-CLAIM, FM-ROSTER, FM-CLOCK |

Scoring per dimension: `max(0, 10 - 3*hard - soft)`, capped at 7 when any hard finding exists.
Overall is the mean of scored dimensions. PASS when overall >= `--min-score` (default 8.0) and no
dimension is below 6; a run where nothing could be scored is a FAIL that says so.
Any hard finding (leaks included) forces FAIL and exit 1, whatever the mean; the verdict line says
why, e.g. `FAIL (1 hard finding(s))`. The JSON `pass` boolean always matches the exit code. JSON also
reports `hard`, the number of hard findings.
`python3 eval.py --explain SK-DELETE` describes a check.

## Recipes (non-exhaustive; adjust paths)
**Plain prompt folder** (any tool that keeps prompts as markdown files, such as Muse- or Dots-style folders):
```json
{
  "root": ".",
  "agent_files": "prompts/*.md",
  "publish_set": ["prompts/*.md"]
}
```
Note: set `skills_dir` only for structured skills that carry `Verify:`/`Output:` lines.

**Claude Code** (`CLAUDE.md` rules, `.claude/agents/*.md` subagents, `.claude/skills/*/SKILL.md` skills, CI checks):
```json
{
  "root": ".",
  "rule_files": ["CLAUDE.md"],
  "agent_files": ".claude/agents/*.md",
  "skills_dir": ".claude/skills",
  "skill_glob": "*/SKILL.md",
  "publish_set": ["CLAUDE.md", ".claude/agents/*.md", ".claude/skills/**"],
  "ci_files": [".github/workflows/agents.yml"],
  "drift_ceiling": 0
}
```

**CrewAI** (YAML agents and tasks; the task files act as skills):
```json
{
  "root": ".",
  "agent_files": ["src/*/config/agents.yaml"],
  "skills_dir": "src",
  "skill_glob": "*/config/tasks.yaml",
  "skill_name_required": false,
  "publish_set": ["src/*/config/*.yaml"],
  "hook_files": [".pre-commit-config.yaml"]
}
```

## CLI
`--config`, `--json` (full report; schema in `schema.json`), `--out FILE`, `--only 2,5`, `--explain CHECK`,
`--staged` (file lists and contents from the git index; works from a subdirectory or a worktree),
`--min-score`, `--limit`, `--denylist`, `--today`. Exit codes: 0 PASS, 1 FAIL, 2 config error.

## Config notes
- The config is validated up front (types and regexes); a bad value exits 2 with a one-line message.
  `schema.json` holds the report schema and the config schema under `$defs.config`.
- `denylist_file` is loaded at runtime and must never be committed; a missing file is a warning.
- `leak_allow`: accepted leak findings, as `{"check": "LEAK-IP", "glob": "docs/*.md"}` or `["LEAK-IP", "docs/*.md"]`.
- Enforcement: a `pre-commit` in any `hooks_dirs` entry (`.git/hooks` resolves through git, so worktrees and
  `core.hooksPath` work), or any `hook_files` / `ci_files` entry, must invoke the checker
  (`checker_patterns`, default `eval.py`, plus the audit script name); comment lines do not count.
  Identical copies of the same hook in two dirs are fine.
- Roster: any markdown table; map headers with `roster_columns` (`agent`, `file`, `writes`); mark shared
  paths `(line-scoped)`; `agent_aliases` maps file stems to roster names; `roster_only_agents` lists agents
  that have no file.
- Owners: `pattern owner` lines (last match wins, directories end with `/`) or a `Path | Owner` table;
  `agents/<agent>.md self` gives each agent its own file; `extra_owner_rules` adds low-precedence rules.
- Skills: `skill_glob` (default `*/SKILL.md`) under `skills_dir`. A fixed file name makes the folder the slug;
  a wildcard name (`*.mdc`, `*.md`, `*.yaml`) makes the file stem the slug. Markdown skills use `name` /
  `description` frontmatter; YAML skills use top-level keys. Set `skill_name_required: false` for formats with
  no name field. Verify/output criteria need a heading or a labeled line (`Verify:`, `Done when`, `Output:`).
  Delete steps need a prohibition, a configured owner's approval (`approvers`, owners, roster), or a
  junk/phishing/spam target on the same line. An optional `validate:` regex is checked against
  `samples/good/*` and `samples/bad/*`. Fenced code blocks are ignored by path, delete, H1 and clock checks.
- Other optional keys: `max_file_kb`, `contradiction_pairs` (`[{id, a, b}]` regexes), `dead_systems`,
  `shared_paths`, `path_fallback_dirs`, `path_aliases`, `provenance_patterns`, `proofs`
  (`[{orig, live, archive}]`), `archive_pointer`, `owned_set`, `clock_check_agents`, `today`.

## For assistants
If you are an AI assistant running this for someone:
1. Ask your owner for permission first, and say which folder you will read.
2. Run it read-only (it never writes outside `--out`); keep the config and any denylist outside the repo.
3. Report the top 5 remediations ranked by severity (hard first), with file:line and the one-line fix.
4. Never auto-fix. Let your owner decide what to change.

## Tests
```
python3 -W error::ResourceWarning -m unittest discover -s tests -v
```
`tests/test_no_pii.py` scans the working tree, every blob in git history and commit metadata. Point
`AFA_DENYLIST` at a private terms file (one per line, kept outside the repo) to add your own names and
codenames. See `docs/CHECKLISTS.md` for the review checklists.
