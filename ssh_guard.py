#!/usr/bin/python3
"""Terminate a tunnel if the owning app disappears, including an app crash."""
import ctypes
import os
import signal
import sys

parent = int(sys.argv[1])
libc = ctypes.CDLL(None, use_errno=True)
if libc.prctl(1, signal.SIGTERM, 0, 0, 0) != 0:
    raise SystemExit("Unable to watch tunnel owner")
if os.getppid() != parent:
    raise SystemExit(1)
os.execv(sys.argv[2], sys.argv[2:])
