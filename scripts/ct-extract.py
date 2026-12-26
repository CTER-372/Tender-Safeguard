#!/usr/bin/env python3
"""Read a CTER API response from stdin and write the sig blob to stdout."""
import base64
import json
import sys

d = json.load(sys.stdin)
blob = base64.b64decode(d["sig_base64"])
sys.stdout.buffer.write(blob)
