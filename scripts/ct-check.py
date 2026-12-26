#!/usr/bin/env python3
"""Read a CTER API response JSON from argv[1] and exit 0 if sig_base64 is present."""
import json
import sys

path = sys.argv[1]
try:
    with open(path, "r") as fh:
        d = json.load(fh)
    sys.exit(0 if d.get("ok") and d.get("sig_base64") else 1)
except Exception:
    sys.exit(1)
