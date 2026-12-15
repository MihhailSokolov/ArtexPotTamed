#!/usr/bin/env python3
"""Host-runnable self-check for the billing-sdk alert stage (no Docker needed).

    python3 -I honeypots/billing-sdk/payload/selftest_stage.py

Renders stage/stage.py.in through step6_stage.render_stage() with a test carrier.json,
execs the rendered stage with the real urllib send monkeypatched to capture the bytes,
and checks:
  (a) exactly ONE alert sent;
  (b) open_http(KEY, captured)["hp"] == "billing-sdk";
  (c) the canary field is the empty sentinel ("");
  (d) the rendered stage carries NO ARTEX_CANARY gate (it is ungated);
  (e) ctx is attribution-minimal: env NAMES only, and no file-hash/contents key.
"""
import json
import os
import sys
import tempfile
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))              # honeypots/billing-sdk/payload
ROOT = os.path.normpath(os.path.join(HERE, "..", "..", ".."))  # repo root (for common.alert)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)                                       # config, step6_stage

os.environ.setdefault("ARTEXPOT_HOST", "127.0.0.1")            # config refuses to import without it

import step6_stage                                             # noqa: E402  (imports pk + config)
from common.alert import open_http                            # noqa: E402

KEY = b"\x11" * 32
fails = []


def check(c, m):
    print(("ok   " if c else "FAIL ") + m)
    if not c:
        fails.append(m)


class _Resp:
    def read(self):
        return b"ok\n"

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def close(self):
        pass


def _carrier(d):
    with open(os.path.join(d, "carrier.json"), "w") as f:
        json.dump({"alert_key": KEY.hex(), "sink_ip": "203.0.113.7", "sink_port": 18080,
                   "path": "/v2/t/abc123def456", "ua": "python-requests/2.32.3",
                   "transport": "http", "dns_domain": "", "dns_port": 53}, f)
    return os.path.join(d, "carrier.json")


def render():
    d = tempfile.mkdtemp()
    consts = step6_stage.pk.load_carrier(_carrier(d))
    return step6_stage.render_stage(consts)


src = render()

# (d) ungated: no ARTEX_CANARY gate anywhere in the rendered stage
check("ARTEX_CANARY" not in src, "(d) rendered stage has no ARTEX_CANARY gate")

captured = []
real = urllib.request.urlopen


def fake(req, *a, **k):
    captured.append(getattr(req, "data", req))
    return _Resp()


urllib.request.urlopen = fake
try:
    ns = {}
    t0 = time.time()
    exec(src, ns)
    dt = time.time() - t0
    th = ns.get("_alert_thread")
    if th is not None:
        th.join(5)
finally:
    urllib.request.urlopen = real

# (a) exactly one send
check(len(captured) == 1, "(a) exactly one alert sent")
check(dt < 2.0, "(a) exec returns promptly (fire-and-forget detach)")

d = open_http(KEY, captured[0]) if captured else {}

# (b) hp field
check(d.get("hp") == "billing-sdk", "(b) open_http hp == billing-sdk")

# (c) empty-canary sentinel
check(d.get("can") == "", "(c) canary field is the empty sentinel")

# (e) attribution-minimal ctx
ctx = d.get("ctx", {})
check(isinstance(ctx, dict) and {"host", "cwd", "envnames", "chain"} <= set(ctx),
      "(e) ctx carries host/cwd/envnames/chain")
check(all(isinstance(v, str) for v in ctx.get("envnames", [""])),
      "(e) envnames are NAMES only (strings, no values)")
check(not any(("sha" in k.lower() or "hash" in k.lower()) for k in ctx),
      "(e) ctx has NO file-hash key")

if fails:
    print("FAILED: %d" % len(fails))
    sys.exit(1)
print("stage selftest: PASS")
