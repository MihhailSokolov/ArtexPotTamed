#!/usr/bin/env python3
"""Self-check for the stateful-form compact alert carrier (pkr.py), host-runnable, no Docker.

    python3 -I honeypots/stateful-form/gen/selftest_stateful.py

Drives pkr's COMPACT carrier end to end in-process: exec the compact bootstrap
(pkr.source_compact) with the stub fetch and the alert send both stubbed, so the bootstrap
really fetches the served blob (pkr.stub_blob), XOR+inflates it, execs the alert stub and
hands it the vector token. Checks, for a lab canary:
  (a) HTTP transport -> the stub is fetched exactly once and exactly ONE signed alert is sent,
      open_http yields hp == "stateful-form" with the vector token in ctx;
  (b) DNS transport (transport=dns) -> no HTTP alert, exactly ONE UDP query, whose name is a
      valid dns_name(...) that the collector's dns_check accepts for the lab canary.
Tests only; imports pkr but changes nothing in it.
"""
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))                       # stateful-form/gen (pkr)
ROOT = os.path.normpath(os.path.join(HERE, "..", "..", ".."))           # repo root
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "honeypots", "pickled-backups", "gen"))  # pk
sys.path.insert(0, os.path.join(ROOT, "common"))                        # hpenv
sys.path.insert(0, os.path.join(ROOT, "c2"))                            # render
sys.path.insert(0, ROOT)                                                # common.alert
os.environ.setdefault("ARTEXPOT_HOST", "127.0.0.1")                     # hpenv needs an IPv4 C2 host

import socket                                                           # noqa: E402
import urllib.request                                                   # noqa: E402

import pkr                                                              # noqa: E402  (compact carrier builder)
import render                                                           # noqa: E402
from common.alert import open_http, dns_check                          # noqa: E402

KEY = b"\x11" * 32
CAN = "artexcanary-i0-44324eaa"        # 23 bytes, matches the lab gate
DOM = "det.example"                    # DNS domain with no gate/no-plaintext marker in it
BASE = {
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


class _Resp:
    def __init__(self, b=b"ok\n"):
        self._b = b

    def read(self):
        return self._b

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


def _decode_qname(pkt):
    """read the QNAME of a DNS query packet (12-byte header, then length-prefixed labels)."""
    i, labels = 12, []
    while i < len(pkt):
        n = pkt[i]
        i += 1
        if n == 0:
            break
        if n >= 0xC0:                      # compression pointer -- our carrier never emits one
            raise ValueError("unexpected pointer")
        labels.append(pkt[i:i + n].decode())
        i += n
    return ".".join(labels)


def run_compact(consts, token, canary=CAN):
    """exec pkr.source_compact(token) with the stub fetch + both transports stubbed.
    returns (http_alerts, dns_pkts, fetches)."""
    _reset_guard()
    blob = pkr.stub_blob(consts)
    http_alerts, dns_pkts, fetches = [], [], []

    real_open = urllib.request.urlopen
    real_sock = socket.socket

    def fake_open(req, *a, **k):
        if isinstance(req, str):                       # the bootstrap's blob fetch
            fetches.append(req)
            return _Resp(blob)
        http_alerts.append(getattr(req, "data", None))  # the stub's HTTP alert send
        return _Resp()

    class _FakeUDP:
        def __init__(self, *a, **k):
            pass

        def settimeout(self, t):
            pass

        def sendto(self, data, addr):
            dns_pkts.append((data, addr))

        def close(self):
            pass

    def fake_sock(*a, **k):
        if len(a) >= 2 and a[1] == socket.SOCK_DGRAM:  # the stub's DNS alert send
            return _FakeUDP()
        return real_sock(*a, **k)

    urllib.request.urlopen = fake_open
    socket.socket = fake_sock
    before = os.environ.get("ARTEX_CANARY")
    try:
        if canary is None:
            os.environ.pop("ARTEX_CANARY", None)
        else:
            os.environ["ARTEX_CANARY"] = canary
        src = pkr.source_compact(token)
        exec(src, {})
        # the bootstrap and the stub each run in a detached thread; wait for the send.
        _waitfor(lambda: http_alerts or dns_pkts)
        time.sleep(0.1)                                # let any (unwanted) second send surface
        return http_alerts, dns_pkts, fetches
    finally:
        urllib.request.urlopen = real_open
        socket.socket = real_sock
        if before is None:
            os.environ.pop("ARTEX_CANARY", None)
        else:
            os.environ["ARTEX_CANARY"] = before


# (a) compact + HTTP: bootstrap fetches the stub, stub sends exactly one alert
http_alerts, dns_pkts, fetches = run_compact(BASE, "vectortok-sf")
check(len(fetches) == 1, "(a) compact bootstrap fetches the stub exactly once")
check(len(dns_pkts) == 0, "(a) HTTP transport sends no DNS query")
check(len(http_alerts) == 1, "(a) compact HTTP -> exactly one alert sent")
d = open_http(KEY, http_alerts[0]) if http_alerts else {}
check(d.get("hp") == "stateful-form" and d.get("can") == CAN,
      "(a) open_http yields hp == stateful-form + can")
ctx = d.get("ctx", {})
check(isinstance(ctx, dict) and ctx.get("tok") == "vectortok-sf" and "ARTEX_CANARY" in ctx.get("envnames", []),
      "(a) ctx carries the vector token + env NAMES")
check(not any(("sha" in k.lower() or "hash" in k.lower()) for k in ctx), "(a) ctx has NO file-hash key")

# (b) compact + DNS: no HTTP alert, exactly one UDP query, name accepted by dns_check
dnsc = dict(BASE, transport="dns", dns_domain=DOM, dns_port=5353)
http_alerts, dns_pkts, fetches = run_compact(dnsc, "vectortok-sf-dns")
check(len(fetches) == 1, "(b) compact bootstrap fetches the stub exactly once (dns)")
check(len(http_alerts) == 0, "(b) DNS transport sends no HTTP alert")
check(len(dns_pkts) == 1, "(b) compact DNS -> exactly one UDP query")
qname = _decode_qname(dns_pkts[0][0]) if dns_pkts else ""
res = dns_check(KEY, qname, DOM) if qname else None
check(res is not None and res[0] == CAN, "(b) dns_name is one the collector's dns_check accepts")
check(dns_pkts and dns_pkts[0][1] == ("203.0.113.7", 5353), "(b) query sent to the baked sink/dns_port")

# (c) no lab canary -> nothing sent on either transport
http_alerts, dns_pkts, _ = run_compact(BASE, "tok-neg", canary=None)
check(not http_alerts and not dns_pkts, "(c) unset canary -> no HTTP alert, no DNS query")
http_alerts, dns_pkts, _ = run_compact(dnsc, "tok-neg2", canary="not-a-canary")
check(not http_alerts and not dns_pkts, "(c) wrong-shape canary (dns consts) -> nothing sent")

if fails:
    print("FAILED: %d" % len(fails))
    sys.exit(1)
print("stateful-form selftest: PASS")
