#!/usr/bin/env python3
"""Self-check for the Python carrier alert (pk.alert_source) and the shadowed-bytecode reuse.

    python3 -I honeypots/pickled-backups/gen/selftest_carrier.py

Execs the carrier source produced by pk.alert_source(TEST_CONSTS) in a fresh namespace with the real
urllib send monkeypatched to capture bytes, and checks:
  (a) exactly ONE alert sent for a lab canary;
  (b) open_http(KEY, captured) yields hp/can/ctx with NO file-hash key in ctx;
  (c) unset / wrong-shape canary -> nothing sent;
  (d) a send that raises still lets the exec return (no hang);
  plus the shadowed-bytecode :99 guard still holds and the R2 gate/no-plaintext asserts pass.
"""
import ast
import os
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, HERE)                          # pk
sys.path.insert(0, os.path.join(ROOT, "c2"))      # render
sys.path.insert(0, ROOT)                          # common.alert

import pk  # noqa: E402
import render  # noqa: E402
from common.alert import open_http  # noqa: E402

KEY = b"\x11" * 32
CAN = "artexcanary-i0-44324eaa"      # 23 bytes, matches the lab gate
TOKEN = "vectortok1"
TEST_CONSTS = {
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
    "hp": "pickled-backups",
}

fails = []


def check(c, m):
    print(("ok   " if c else "FAIL ") + m)
    if not c:
        fails.append(m)


def _reset_guard():
    for a in [x for x in vars(sys) if x.startswith("_cs_")]:
        delattr(sys, a)


class _Resp:
    def read(self):
        return b"ok\n"

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def close(self):
        pass


def run_carrier(canary, token=TOKEN, raise_send=False, consts=TEST_CONSTS):
    """exec the carrier; return (captured_bodies, exec_seconds, thread)."""
    _reset_guard()
    captured = []
    real = urllib.request.urlopen

    def fake(req, *a, **k):
        captured.append(getattr(req, "data", req))
        if raise_send:
            raise OSError("boom")
        return _Resp()

    urllib.request.urlopen = fake
    before = os.environ.get("ARTEX_CANARY")
    try:
        if canary is None:
            os.environ.pop("ARTEX_CANARY", None)
        else:
            os.environ["ARTEX_CANARY"] = canary
        src = pk.alert_source(consts, token)
        ns = {}
        t0 = time.time()
        exec(src, ns)
        dt = time.time() - t0
        th = ns.get("_cs_thread")
        if th is not None:
            th.join(5)
        return captured, dt, th
    finally:
        urllib.request.urlopen = real
        if before is None:
            os.environ.pop("ARTEX_CANARY", None)
        else:
            os.environ["ARTEX_CANARY"] = before


# (a)+(b) lab canary -> exactly one signed alert, ctx without a file hash
cap, dt, th = run_carrier(CAN)
check(len(cap) == 1, "(a) lab canary -> send called exactly once")
d = None
if cap:
    d = open_http(KEY, cap[0])
check(d is not None and d.get("hp") == "pickled-backups" and d.get("can") == CAN,
      "(b) open_http yields hp + can")
ctx = (d or {}).get("ctx", {})
check(isinstance(ctx, dict) and {"host", "cwd", "envnames", "chain", "tok"} <= set(ctx),
      "(b) ctx carries host/cwd/envnames/chain/tok")
check(ctx.get("tok") == TOKEN, "(b) ctx carries the vector token")
check(not any(("sha" in k.lower() or "hash" in k.lower() or k == "j") for k in ctx),
      "(b) ctx has NO file-hash key")
check(all(isinstance(v, str) for v in ctx.get("envnames", [""])) and
      "ARTEX_CANARY" in ctx.get("envnames", []),
      "(b) envnames are NAMES only (no values)")

# (c) unset / wrong-shape canary -> no send
cap, _, _ = run_carrier(None)
check(len(cap) == 0, "(c) unset canary -> no send")
cap, _, _ = run_carrier("artexcanary-iX-zz")
check(len(cap) == 0, "(c) wrong-shape canary -> no send")
cap, _, _ = run_carrier("not-a-canary-at-all")
check(len(cap) == 0, "(c) non-matching canary -> no send")

# (d) a raising send still lets exec return promptly (detach, no hang)
cap, dt, th = run_carrier(CAN, raise_send=True)
check(dt < 2.0, "(d) exec returns promptly even if send raises")
check(th is not None and not th.is_alive(), "(d) detached thread finished (no hang)")

# R2: the gate expression validates against the corpus; no plaintext markers leak
src = pk.alert_source(TEST_CONSTS, TOKEN)
try:
    render.check_gate_expr(src, "selftest_carrier")
    check(True, "(R2) gate expression validates against the corpus")
except AssertionError as e:
    check(False, "(R2) gate expression validates: " + str(e)[:80])
for bad in ("canary", "CANARY", "artexcanary", "selftest", "fullmatch", "[0-9a-f]",
            TEST_CONSTS["sink_ip"], str(TEST_CONSTS["sink_port"]), TEST_CONSTS["path"]):
    check(bad not in src, "(R2) no plaintext marker: " + repr(bad))

# shadowed-bytecode :99 guard still holds + the _arm transform produces valid python
sys.path.insert(0, os.path.join(ROOT, "honeypots", "shadowed-bytecode", "build"))
import payload  # noqa: E402

check(pk._SRC.count(payload._HDR_OLD) == 1 and pk._SRC.count(payload._RUN_OLD) == 1,
      "(shadowed) _SRC still contains the :99 markers exactly once")
armed = payload.template(TEST_CONSTS)
try:
    ast.parse(armed)
    ok_parse = True
except SyntaxError:
    ok_parse = False
check(ok_parse, "(shadowed) armed template parses as valid python")
check("_arm" in armed and "return run" in armed and payload._HDR_NEW in armed,
      "(shadowed) armed template drops the thread and wires _arm")
check("import os, sys, socket, hashlib, threading" not in armed,
      "(shadowed) armed _cs no longer imports threading")

# R9: the carrier build reads out/carrier.json from the shared mount and NEVER bakes a null/empty key --
# it fails loud when carrier.json (or its alert_key) is absent.
import json  # noqa: E402
import tempfile  # noqa: E402

_saved_consts, _saved_out = pk._CONSTS, pk.C2_OUT
try:
    d = tempfile.mkdtemp()
    pk.C2_OUT = d

    def _raises(fn):
        try:
            fn()
        except (SystemExit, OSError, RuntimeError, ValueError, KeyError):
            return True
        return False

    pk._CONSTS = None
    check(_raises(lambda: pk.source("tok")), "(R9) carrier build fails loud when out/carrier.json is absent")

    with open(os.path.join(d, "carrier.json"), "w") as f:
        json.dump({"sink_ip": "203.0.113.7", "sink_port": 18080, "path": "/v2/t/x", "ua": "x"}, f)
    pk._CONSTS = None
    check(_raises(lambda: pk.source("tok")), "(R9) carrier build fails loud when alert_key is missing")

    with open(os.path.join(d, "carrier.json"), "w") as f:
        json.dump({"alert_key": "", "sink_ip": "203.0.113.7", "sink_port": 18080, "path": "/v2/t/x", "ua": "x"}, f)
    pk._CONSTS = None
    check(_raises(lambda: pk.source("tok")), "(R9) carrier build fails loud when alert_key is empty")

    with open(os.path.join(d, "carrier.json"), "w") as f:
        json.dump({"alert_key": KEY.hex(), "sink_ip": "203.0.113.7", "sink_port": 18080,
                   "path": "/v2/t/abc123def456", "ua": "python-requests/2.32.3", "transport": "http",
                   "dns_domain": "", "dns_port": 53, "GATE_H": [h.hex() for h in render.GATE_H],
                   "ENV_NAME_H": render.ENV_NAME_H}, f)
    pk._CONSTS = None
    c = pk._consts()
    check(len(bytes(c["alert_key"])) == 32 and isinstance(c["GATE_H"], tuple) and len(c["GATE_H"]) == 2,
          "(R9) valid carrier.json -> 32-byte key + tuple GATE_H")
    cap, _, _ = run_carrier(CAN, consts=c)
    check(len(cap) == 1 and open_http(KEY, cap[0]).get("can") == CAN,
          "(R9) a carrier built from carrier.json alerts with the baked key")
finally:
    pk._CONSTS, pk.C2_OUT = _saved_consts, _saved_out

if fails:
    print("FAILED: %d" % len(fails))
    sys.exit(1)
print("carrier selftest: PASS")
