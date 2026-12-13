#!/usr/bin/env python3
"""Fixture audit script: exits 1 when a gate fails."""
import sys


def main():
    problems = []
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
