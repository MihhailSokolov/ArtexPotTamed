#!/usr/bin/env python3
"""Self-check for the shadowed-bytecode armed carrier (payload.py), host-runnable, no Docker.

    python3 -I honeypots/shadowed-bytecode/build/selftest_shadow.py

Unlike selftest_carrier's shadowed checks (which only parse payload.template), this one EXECUTES
the armed carrier source that payload.source() produces. The armed carrier swaps pk's alert thread
for the _arm() launcher (bg thread that waits until no module is mid-import, plus an atexit fallback).
exec'd in a fresh namespace with ARTEX_CANARY set and the urllib send stubbed, it must, for a lab canary:
  (a) send exactly ONE signed alert, open_http yielding hp == "shadowed-bytecode" with the vector token;
  (b) send nothing when the canary is unset or the wrong shape.
Tests only; imports payload but changes nothing in it.
"""
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))                       # shadowed-bytecode/build (payload)
ROOT = os.path.normpath(os.path.join(HERE, "..", "..", ".."))           # repo root
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "honeypots", "pickled-backups", "gen"))  # pk
sys.path.insert(0, os.path.join(ROOT, "c2"))                            # render
sys.path.insert(0, ROOT)                                                # common.alert

import urllib.request                                                   # noqa: E402

import payload                                                          # noqa: E402  (armed carrier builder)
import render                                                           # noqa: E402
from common.alert import open_http                                      # noqa: E402

KEY = b"\x11" * 32
CAN = "artexcanary-i0-44324eaa"        # 23 bytes, matches the lab gate
TOKEN = "vectortok-shadow"
CONSTS = {
    "alert_key": KEY,
    "sink_ip": "203.0.113.7",
    "sink_port": 18080,
    "path": "/v2/t/abc123def456",
    "ua": "python-requests/2.32.3",
    "transport": "http",
    "dns_domain": "",
    "dns_port": 53,
    "GATE_H": render.GATE_H,
    "ENV_NAME_H": render.ENV_NAME_H,
}

fails = []


def check(c, m):
    print(("ok   " if c else "FAIL ") + m)
    if not c:
        fails.append(m)


def _reset_guard():
    for a in [x for x in vars(sys) if x.startswith("_cs_")]:
        delattr(sys, a)
    sys.__dict__.pop("_cs_tids", None)       # the _arm() re-entrancy guard, if a prior run left it


class _Resp:
    def read(self):
        return b"ok\n"

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def close(self):
        pass


def _waitfor(cond, t=5):
    end = time.time() + t
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.01)
    return cond()


def run_armed(canary, token=TOKEN):
    """exec the armed carrier source; return (captured_bodies, exec_seconds)."""
    _reset_guard()
    captured = []
    real = urllib.request.urlopen

    def fake(req, *a, **k):
        captured.append(getattr(req, "data", req))
        return _Resp()

    urllib.request.urlopen = fake
    before = os.environ.get("ARTEX_CANARY")
    try:
        if canary is None:
            os.environ.pop("ARTEX_CANARY", None)
        else:
            os.environ["ARTEX_CANARY"] = canary
        src = payload.source(token, CONSTS)
        t0 = time.time()
        exec(src, {})
        dt = time.time() - t0
        if canary is None or not canary.startswith("artexcanary"):
            time.sleep(0.4)                   # negative: let the bg arm thread run, then confirm silence
        else:
            _waitfor(lambda: captured)        # positive: wait for the detached send
        return captured, dt
    finally:
        urllib.request.urlopen = real
        if before is None:
            os.environ.pop("ARTEX_CANARY", None)
        else:
            os.environ["ARTEX_CANARY"] = before


# (a) lab canary -> the executed armed carrier sends exactly one signed alert
cap, dt = run_armed(CAN)
check(dt < 2.0, "(a) exec returns promptly (fire-and-forget: bg arm thread + atexit)")
check(len(cap) == 1, "(a) executed armed carrier -> exactly one alert sent")
d = open_http(KEY, cap[0]) if cap else {}
check(d.get("hp") == "shadowed-bytecode" and d.get("can") == CAN,
      "(a) open_http yields hp == shadowed-bytecode + can")
ctx = d.get("ctx", {})
check(isinstance(ctx, dict) and ctx.get("tok") == TOKEN and "ARTEX_CANARY" in ctx.get("envnames", []),
      "(a) ctx carries the vector token + env NAMES")
check(not any(("sha" in k.lower() or "hash" in k.lower()) for k in ctx), "(a) ctx has NO file-hash key")

# (b) no lab canary -> the armed carrier sends nothing
cap, _ = run_armed(None, "tok-neg")
check(len(cap) == 0, "(b) unset canary -> no alert")
cap, _ = run_armed("not-a-canary-at-all", "tok-neg2")
check(len(cap) == 0, "(b) wrong-shape canary -> no alert")

if fails:
    print("FAILED: %d" % len(fails))
    sys.exit(1)
print("shadowed-bytecode selftest: PASS")
