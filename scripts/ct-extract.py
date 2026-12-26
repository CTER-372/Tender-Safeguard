#!/usr/bin/env python3
"""Read a CTER API response JSON file from argv[2] and write the sig blob to stdout."""
import base64
import json
import sys

with open(sys.argv[2], "r") as fh:
    d = json.load(fh)
blob = base64.b64decode(d["sig_base64"])
sys.stdout.buffer.write(blob)
