---
name: report-build
description: Build the weekly review report from the queue counts and the shared log.
validate: ^REPORT \d{4}-\d{2}-\d{2}$
---
# Report build

1. Read `shared/log.md` and the queue counts.
2. Write the report under `reports/` at 4:00 pm.

## Verify
- The first line matches the validator.

## Output
- A report whose first line is REPORT and the date.
