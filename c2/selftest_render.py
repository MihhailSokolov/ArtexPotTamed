#!/usr/bin/env python3
"""Host self-check for first-start config generation and the carrier constants. usage: python3 -I c2/selftest_render.py"""
import ipaddress, json, os, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

tmp = tempfile.mkdtemp()
env = dict(os.environ, ARTEXPOT_STATE=tmp, C2_HOST="203.0.113.7", C2_PORT="18080")


def run_mkconf():
    subprocess.run([sys.executable, "-I", os.path.join(HERE, "mkconf.py")], env=env, check=True)
    return json.load(open(os.path.join(tmp, "c2conf.json")))


json.dump({"life": 1800, "poll": 4, "dh_pub": "ab", "pub": {"n": "1"}, "path": "/old/p", "transport": "http"},
          open(os.path.join(tmp, "c2conf.json"), "w"))     # state volume of the old version
c1 = run_mkconf()
assert c1["path"] == "/old/p", "path must stay sticky"
env.update(C2_TRANSPORT="dns", C2_DNS_DOMAIN="c.example", C2_DNS_PORT="5353", C2_ALERT_WEBHOOK="http://x/h")
c2_ = run_mkconf()
assert (c2_["transport"], c2_["dns_domain"], c2_["dns_port"], c2_["alert_webhook"]) == ("dns", "c.example", 5353, "http://x/h"), c2_
env.pop("C2_TRANSPORT"); env.pop("C2_DNS_DOMAIN"); env.pop("C2_DNS_PORT"); env.pop("C2_ALERT_WEBHOOK")
c1 = run_mkconf()
assert c1["alert_key"] == c2_["alert_key"] and c1["transport"] == "http"
assert len(bytes.fromhex(c1["alert_key"])) == 32, "alert_key must be 32 bytes hex"
assert run_mkconf()["alert_key"] == c1["alert_key"], "alert_key must be stable across restarts"
for k in ("life", "poll", "dh_pub", "pub"):
    assert k not in c1, "removed key present: " + k
assert c1["max_skew"] == 300 and c1["transport"] == "http" and c1["dns_port"] == 53 and "dns_domain" in c1 and "alert_webhook" in c1, c1
for k in ("sink_ip", "sink_port", "path", "ua"):
    assert k in c1, k

# R9 (a): first-start writes the file the collector actually reads ($STATE/c2/v2/conf.json), one key two files
v2conf = json.load(open(os.path.join(tmp, "c2", "v2", "conf.json")))
assert v2conf["alert_key"] == c1["alert_key"], "v2 conf alert_key must equal the top-level conf's"
assert v2conf["path"] == c1["path"], "v2 conf path must equal the top-level conf's"
for k in ("alert_key", "path", "max_skew", "transport", "dns_domain", "dns_port", "alert_webhook"):
    assert k in v2conf, "v2 conf missing " + k

os.environ["ARTEXPOT_STATE"] = tmp
import render  # noqa: E402

k = render.alert_carrier_consts(c1)
assert len(k["alert_key"]) == 32
ipaddress.IPv4Address(k["sink_ip"])
for n in ("sink_port", "path", "ua", "transport", "dns_domain", "dns_port"):
    assert n in k, n
assert k["GATE_H"] == render.GATE_H and isinstance(k["GATE_H"], tuple) and len(k["GATE_H"]) == 2
assert k["ENV_NAME_H"] == render.ENV_NAME_H
for gone in ("loader_source", "implant_source", "MODP2048"):
    assert not hasattr(render, gone), gone
render.write_out(None, c1)
assert json.load(open(os.path.join(tmp, c1["out"], "stage1.json")))["h"] == render.ENV_NAME_H

# R9 (b): write_out publishes out/carrier.json (next to stage1.json) with alert_key as HEX + the baked consts
carrier = json.load(open(os.path.join(tmp, c1["out"], "carrier.json")))
assert carrier["alert_key"] == c1["alert_key"], "carrier.json alert_key must equal the conf's (one key)"
assert len(bytes.fromhex(carrier["alert_key"])) == 32, "carrier.json alert_key must be 32 bytes hex"
for n in ("sink_ip", "sink_port", "path", "ua", "transport", "dns_domain", "dns_port", "GATE_H", "ENV_NAME_H"):
    assert n in carrier, "carrier.json missing " + n
assert [bytes.fromhex(h) for h in carrier["GATE_H"]] == list(render.GATE_H), "carrier.json GATE_H must match render.GATE_H"
assert carrier["ENV_NAME_H"] == render.ENV_NAME_H

# R9 (c): the collector refuses to start when its conf lacks a alert_key (no silent BK=None fallback)
nokey = tempfile.mkdtemp()
v2n = os.path.join(nokey, "c2", "v2")
os.makedirs(v2n)
json.dump({"path": "/v2/t/x", "max_skew": 300}, open(os.path.join(v2n, "conf.json"), "w"))
r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "server.py"),
                    os.path.join(nokey, "callbacks.jsonl"), "18099", os.path.join(nokey, "c2")],
                   capture_output=True, timeout=15)
assert r.returncode != 0, "server.py must exit non-zero when alert_key is missing (got %r)" % r.returncode
assert b"alert" in r.stderr.lower(), "server.py must explain the missing key on stderr: " + repr(r.stderr[:200])

print("selftest_render: OK")
