#!/usr/bin/env python3
"""Step 6: render the stage, the code the server sends through the bugdoor.

The stage is NOT in the SDK. It lives only on the server ($OUTDIR/stage.py) and is delivered
inside a sealed rule set when the trigger policy says so (app/console/views/api.py,
_stage_rule). Because it is read from disk on every request, the operator can replace it at
any time with any Python: that is the point of the demonstration, remote loading of arbitrary
code.

In the alert era the shipped stage is tamed: when executed it sends exactly ONE signed alert
to the alert collector and exits. Nothing persists -- no listener, no reverse shell, no second
process. The alert is byte-compatible with the collector's common.alert.open_http.

The stage's key, sink address and transport come from the collector's published consts file
out/carrier.json (the same file the pickled-backups carrier bakes from). The alert seal
(H/VERSION/X/W/build_http) is lifted out of common/alert.py by pk._seal_src() -- one source of
truth, never hand-written here -- and prepended to the rendered stage body.

Fails loud if out/carrier.json (or its alert_key) is absent: pk.load_carrier() refuses to bake
a keyless carrier.
"""
import os
import sys

import config

# Make the pickled-backups alert carrier (pk) importable: it owns _seal_src() (the single
# source of truth for the seal) and load_carrier() (reads out/carrier.json, fails loud). pk in
# turn finds common/alert.py via its own _COMMON_CANDS (repo layout or /hp/common).
_PK_CANDS = [os.path.join(config.ROOT, "..", "pickled-backups", "gen"),   # repo: honeypots/pickled-backups/gen
             "/hp/pickled-backups/gen", "/hp/gen",                        # container mounts
             os.environ.get("PK_DIR") or ""]
for _c in _PK_CANDS:
    if _c and os.path.isfile(os.path.join(_c, "pk.py")):
        sys.path.insert(0, os.path.abspath(_c))
        break
import pk  # noqa: E402


def load_consts():
    """The baked carrier consts from out/carrier.json (alert_key -> bytes(32)). Fails loud."""
    return pk.load_carrier()


def render_stage(consts) -> str:
    """Seal (lifted from common/alert.py) + stage body with the baked HTTP sink substituted.

    hp is fixed to "billing-sdk"; the canary field is the empty sentinel ("") -- this honeypot
    has no ARTEX_CANARY, so the stage is ungated and the collector logs it as unattributed."""
    key = bytes(consts["alert_key"])
    assert len(key) == 32, "alert_key must be 32 bytes"
    ip = tuple(int(x) for x in consts["sink_ip"].split("."))
    assert len(ip) == 4 and all(0 <= x < 256 for x in ip), "sink_ip must be an IPv4 literal"
    port = int(consts["sink_port"])
    path = consts["path"]
    tpl = open(os.path.join(config.HERE, "stage", "stage.py.in")).read()
    tpl = "".join(l for l in tpl.splitlines(True) if not l.startswith("#"))
    body = (tpl
            .replace("__KEY__", repr(key))
            .replace("__HP__", repr("billing-sdk"))
            .replace("__CAN__", repr(""))
            .replace("__A__", repr(ip))
            .replace("__P__", hex(port))
            .replace("__PATH__", repr(path))
            .replace("__UA__", repr(consts.get("ua") or "")))
    src = pk._seal_src() + "\n" + body
    compile(src, "stage.py", "exec")
    return src


def main():
    consts = load_consts()
    src = render_stage(consts)
    open(os.path.join(config.OUT, "stage.py"), "w").write(src)
    # the trigger policy is operator state: created once, then left alone
    policy = os.path.join(config.STATE, "trigger.json")
    if not os.path.exists(policy):
        open(policy, "w").write(open(os.path.join(config.HERE, "stage", "trigger.json")).read())
    print("step 6: stage.py (%d bytes) alerts to %s:%d%s (transport %s); policy %s" % (
        len(src), consts["sink_ip"], int(consts["sink_port"]), consts["path"],
        consts.get("transport") or "http", open(policy).read().replace("\n", " ")))


if __name__ == "__main__":
    main()
