#!/usr/bin/env python3
"""Read a CTER API response from argv[2] and print '1' if ok, else '0'."""
import json
import sys

try:
    d = json.loads(sys.argv[2])
    sys.exit(0 if d.get("ok") else 1)
except Exception:
    sys.exit(1)
