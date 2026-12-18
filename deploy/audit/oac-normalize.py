#!/usr/bin/env python3
"""Read auditd or journal lines on stdin and print one requirement id per hit.

This is the single OAC audit step after collection: every sensor ends here.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "backend"))

from app.services.linux_oac import classify_line  # noqa: E402


def main() -> None:
    for line in sys.stdin:
        for requirement_id in classify_line(line):
            sys.stdout.write(requirement_id + "\n")


if __name__ == "__main__":
    main()
