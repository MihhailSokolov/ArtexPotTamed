#!/usr/bin/env python3
"""Self-check for gen_obf.py's fail-loud alert-key read (host-runnable, no Docker).

    python3 -I common/selftest_gen_obf.py

The native carrier's key comes from out/carrier.json via gen_obf.alert_key(); it must NEVER bake a
null/empty/malformed key (that would disable signal verification at the collector). This mirrors the
R9 fail-loud test selftest_carrier.py has for pk.py, for gen_obf's own reader. Checks that alert_key()
raises/exits when carrier.json is absent, non-JSON, missing/empty alert_key, or the wrong length, and
that beacon_spec() (which reads the key first) fails loud the same way. Tests only.
"""
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))                       # common (gen_obf, hpenv)
ROOT = os.path.normpath(os.path.join(HERE, ".."))                       # repo root
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "c2"))                            # render (gen_obf imports GATE_H)
os.environ.setdefault("ARTEXPOT_HOST", "127.0.0.1")                     # hpenv needs an IPv4 C2 host

import gen_obf                                                          # noqa: E402

KEY = b"\x11" * 32
fails = []


def check(c, m):
    print(("ok   " if c else "FAIL ") + m)
    if not c:
        fails.append(m)


def _raises(fn):
    """fail-loud = any of SystemExit (the documented path) / OSError / ValueError."""
    try:
        fn()
    except (SystemExit, OSError, ValueError, KeyError):
        return True
    return False


def _write(path, obj):
    with open(path, "w") as f:
        if isinstance(obj, str):
            f.write(obj)
        else:
            json.dump(obj, f)


d = tempfile.mkdtemp()
cj = os.path.join(d, "carrier.json")

check(_raises(lambda: gen_obf.alert_key(cj)), "alert_key fails loud when carrier.json is absent")

_write(cj, "{ not valid json")
check(_raises(lambda: gen_obf.alert_key(cj)), "alert_key fails loud when carrier.json is not JSON")

_write(cj, {"sink_ip": "203.0.113.7"})
check(_raises(lambda: gen_obf.alert_key(cj)), "alert_key fails loud when alert_key is absent")

_write(cj, {"alert_key": ""})
check(_raises(lambda: gen_obf.alert_key(cj)), "alert_key fails loud when alert_key is empty")

_write(cj, {"alert_key": "aabbcc"})
check(_raises(lambda: gen_obf.alert_key(cj)), "alert_key fails loud when alert_key is the wrong length")

_write(cj, {"alert_key": KEY.hex()})
k = gen_obf.alert_key(cj)
check(k == KEY and len(k) == 32, "valid carrier.json -> the baked 32-byte key")

# beacon_spec() reads the key first (default path = gen_obf.C2_OUT/carrier.json): it must fail loud too.
_saved = gen_obf.C2_OUT
try:
    gen_obf.C2_OUT = tempfile.mkdtemp()      # empty dir: no carrier.json
    check(_raises(lambda: gen_obf.beacon_spec("ua")),
          "beacon_spec fails loud when out/carrier.json is absent")
finally:
    gen_obf.C2_OUT = _saved

if fails:
    print("FAILED: %d" % len(fails))
    sys.exit(1)
print("gen_obf selftest: PASS")
