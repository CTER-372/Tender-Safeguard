#!/usr/bin/env python3
"""Read a CTER API response JSON from argv[1] and write the sig blob to stdout."""
import base64
import json
import sys

with open(sys.argv[1], "r") as fh:
    d = json.load(fh)
blob = base64.b64decode(d["sig_base64"])
sys.stdout.buffer.write(blob)
