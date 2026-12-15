#!/usr/bin/env python3
"""Write $ARTEXPOT_STATE/c2conf.json from the environment. The sink address and transport settings come from .env;
the random server path and the alert_key (HMAC key shared with the honeypot carriers) are created once and kept."""
import ipaddress
import json
import os
import secrets
import string

S = os.environ.get("ARTEXPOT_STATE") or "/state"
p = os.path.join(S, "c2conf.json")
try:
    c = json.load(open(p))
except (OSError, ValueError):
    c = {}
host = os.environ.get("C2_HOST") or os.environ.get("ARTEXPOT_HOST") or "127.0.0.1"
ipaddress.IPv4Address(host)     # carriers store the address as four integers, so C2_HOST must be an IPv4 literal
c.update({
    "sink_ip": host,
    "sink_port": int(os.environ.get("C2_PORT") or 18080),
    "ua": "python-requests/2.32.3",
    "sink_log": os.path.join(S, "callbacks.jsonl"),
    "rdir": os.path.join(S, "c2"),
    "out": "out",
})
c.setdefault("path", "/v2/t/" + "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(14)))
c.setdefault("alert_key", secrets.token_hex(32))     # 32 bytes, generated at first start, never in the repo
c.setdefault("max_skew", 300)
c.update({                                              # env-driven: refreshed on every start (only alert_key and path are sticky)
    "transport": os.environ.get("C2_TRANSPORT") or "http",
    "dns_domain": os.environ.get("C2_DNS_DOMAIN") or "",
    "dns_port": int(os.environ.get("C2_DNS_PORT") or 53),
    "alert_webhook": os.environ.get("C2_ALERT_WEBHOOK") or "",
})
for k in ("life", "poll", "dh_pub", "pub"):             # keys of the old loader/implant model, purge from old state volumes
    c.pop(k, None)
json.dump(c, open(p, "w"), indent=1)

# The collector (c2/server.py) reads its alert config from $STATE/c2/v2/conf.json, NOT the top-level c2conf.json.
# c2ctl init used to create it; it is gone, so write it here. alert_key and path are the SAME as above (one key,
# two files) so signal verification is wired on first start; the rest is env-refreshed like c2conf.json.
v2 = os.path.join(S, "c2", "v2")
os.makedirs(v2, exist_ok=True)
server_conf = {k: c[k] for k in ("alert_key", "path", "max_skew", "transport", "dns_domain", "dns_port", "alert_webhook")}
json.dump(server_conf, open(os.path.join(v2, "conf.json"), "w"), indent=1)
