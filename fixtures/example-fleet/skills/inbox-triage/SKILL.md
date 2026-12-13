---
name: inbox-triage
description: Sort new queue items into ready, waiting and done buckets for the daily digest.
---
# Inbox triage

1. Read `rules/core.md`.
2. Move each item in `queue/` to one bucket.
3. Delete only spam items; never delete anything else.
4. The digest runs before review, so counts are final.

## Verify
- Every item sits in exactly one bucket.

## Output
- One count per bucket, posted to the digest.
