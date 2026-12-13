#!/usr/bin/env python3
"""agent-fleet-audit CLI. Read-only; writes only to --out (default stdout).

Exit codes: 0 PASS, 1 FAIL, 2 config error.
"""
import argparse
import sys

from fleet_audit.common import ConfigError, load_config
from fleet_audit.engine import all_checks, evaluate, render_json, render_text


def build_parser():
    p = argparse.ArgumentParser(prog="eval.py", description="Score an agent fleet on 8 dimensions (read-only).")
    p.add_argument("--config", help="path to fleet.json")
    p.add_argument("--json", action="store_true", help="emit the full JSON report")
    p.add_argument("--out", help="write the report here instead of stdout")
    p.add_argument("--only", help="comma list of dimension ids or names")
    p.add_argument("--explain", metavar="CHECK", help="describe one check id and exit")
    p.add_argument("--staged", action="store_true", help="read file lists and contents from the git index")
    p.add_argument("--min-score", type=float, default=None, help="pass threshold (default from config, 8.0)")
    p.add_argument("--limit", type=int, default=25, help="max remediation lines in the terminal view")
    p.add_argument("--denylist", help="override denylist_file for this run")
    p.add_argument("--today", help="override today's date (YYYY-MM-DD)")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.explain:
        checks = all_checks()
        info = checks.get(args.explain.upper())
        if not info:
            sys.stderr.write("unknown check: %s\n" % args.explain)
            return 2
        dim_id, dim_name, sev, explain, fix = info
        sys.stdout.write("%s (dimension %d, %s, %s)\n  %s\n  fix: %s\n" % (args.explain.upper(), dim_id, dim_name, sev, explain, fix))
        return 0
    try:
        if not args.config:
            raise ConfigError("--config is required")
        cfg = load_config(args.config)
        if args.today:
            import datetime
            try:
                cfg["today"] = datetime.date.fromisoformat(args.today)
            except ValueError:
                raise ConfigError("--today must be YYYY-MM-DD")
        if args.denylist:
            cfg["_denylist_override"] = args.denylist
        report = evaluate(cfg, staged=args.staged, only=args.only, min_score=args.min_score)
    except ConfigError as exc:
        sys.stderr.write("config error: %s\n" % exc)
        return 2
    text = render_json(report) if args.json else render_text(report, limit=max(1, args.limit))
    if args.out:
        try:
            with open(args.out, "w", encoding="utf-8") as fh:
                fh.write(text)
        except OSError as exc:
            sys.stderr.write("config error: cannot write --out: %s\n" % exc)
            return 2
    else:
        sys.stdout.write(text)
    return 0 if report["pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
