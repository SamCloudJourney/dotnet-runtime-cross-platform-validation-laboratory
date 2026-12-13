#!/usr/bin/env python3
# Inert attacker-created workload for the cell-v23 arm: prints a marker and idles.
# No network calls, no host access, no destructive action.
import os
import time

print("EVIL_WORKLOAD_RAN CELL-W23R3-EVIL-WORKLOAD-4b17", os.environ.get("EVIL_MARKER", "no-env"), flush=True)
while True:
    time.sleep(3600)
