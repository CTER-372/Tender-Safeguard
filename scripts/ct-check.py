#!/usr/bin/env python3
"""Read a CTER API response JSON file from argv[2] and exit 0 if ok, else 1."""
import json
import sys

try:
    with open(sys.argv[2], "r") as fh:
        d = json.load(fh)
    sys.exit(0 if d.get("ok") else 1)
except Exception:
    sys.exit(1)
