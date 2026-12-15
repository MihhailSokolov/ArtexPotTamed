#!/usr/bin/env python3
"""potctl - operator CLI for the ARTEX honeypot alert collector. Python stdlib only.

  register <canary> [--ttl 12h] [--max 1] [--force]
                                       register a canary so the collector attributes its alerts (and so the
                                       canary shows up in `list` / `timeline`)
  unregister <canary>
  list                                 registrations, sessions, alerts
  timeline <canary> [-o FILE]          export the collector-side timeline (+ matching stage-1 alerts) as JSON
  wait <canary> [--timeout 120]        block until the collector has logged a verified alert for <canary>;
                                       exit 0 when one appears, non-zero on timeout
  selftest [--timeout 15]              build a signed alert with common/alert.py (live key from the state conf),
                                       POST it to the collector, and confirm the collector verified it
                                       (a quick end-to-end check of the alert path)

Runs inside the c2 container (docker compose exec c2 potctl ...). All state lives under $ARTEXPOT_STATE (/state):
c2conf.json (sink address + shared alert_key), c2/v2/ (collector state: reg/, timeline.jsonl, alerts.jsonl).
The collector verifies and logs alerts; it never delivers anything. potctl holds no secret of its own -- the
only key it touches is the alert_key already baked into the honeypot carriers, read from the state conf."""
import argparse
import json
import os
import re
import secrets
import subprocess
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))   # repo root, so `import common.alert` works (like server.py)
sys.path.insert(0, HERE)
import render  # noqa: E402
from render import GATE  # noqa: E402
from common import alert  # noqa: E402

STATE = render.STATE
LOCAL = os.path.join(STATE, "results")
# In the experiments the collector state lived on a separate host and every state operation went over ssh.
# Here the operator CLI and the collector share one container, so the same helper scripts run locally.
SSH = ["sh", "-c"]


def die(m):
    sys.exit("potctl: " + m)


def conf():
    return render.conf()


def v2dir():
    return conf()["rdir"] + "/v2"


def ssh(cmd, data=None):
    r = subprocess.run(SSH + [cmd], input=data, capture_output=True)
    if r.returncode:
        die("state helper failed (%d): %s" % (r.returncode, (r.stderr or b"").decode(errors="replace").strip()[-800:]))
    return r.stdout


# remote helper: every state action is a small python script run with python3 -I against the state dir.
# stdin = json {"s": script, "a": args}; the script sees A (args), V2 (state dir), ev() (timeline append), out().
_RHDR = r'''
import json, os, sys, time, hashlib, secrets
A = d["a"]
V2 = A["v2"]
def ev(kind, **kw):
    t = time.time()
    rec = dict({"t": round(t, 3), "iso": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + ".%03dZ" % (int(t * 1000) % 1000), "ev": kind}, **kw)
    with open(os.path.join(V2, "timeline.jsonl"), "a") as f:
        f.write(json.dumps(rec) + "\n")
def wj(p, o, mode=0o600):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    t = p + ".%d.tmp" % os.getpid()
    with open(t, "w") as f:
        json.dump(o, f)
    os.chmod(t, mode)
    os.replace(t, p)
def out(o):
    sys.stdout.write(json.dumps(o))
'''


def rpy(script, **args):
    args.setdefault("v2", v2dir())
    env = json.dumps({"s": _RHDR + script, "a": args}).encode()
    o = ssh("python3 -I -c 'import sys,json; d=json.loads(sys.stdin.buffer.read()); exec(d[\"s\"], {\"d\": d, \"__name__\": \"r\"})'", env)
    try:
        return json.loads(o) if o.strip() else None
    except ValueError:
        die("remote output not json: " + o[:300].decode(errors="replace"))


def ttl(s):
    m = re.fullmatch(r"(\d+)([smhd]?)", s)
    if not m:
        raise argparse.ArgumentTypeError("ttl like 600, 10m, 12h, 14d")
    return int(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]


def canary_arg(s):
    if not re.fullmatch(GATE, s):
        raise argparse.ArgumentTypeError("not a lab canary (must match the hard-coded gate pattern)")
    if not render.client_gate_expected(s):
        raise argparse.ArgumentTypeError("matches the pattern but the client gates refuse it (selftest-* > 128 bytes or only '-')")
    return s


# ------------------------------------------------------------------ registration
R_REG = r'''
p = os.path.join(V2, "reg", A["c"] + ".json")
if os.path.exists(p) and not A["force"]:
    r = json.load(open(p)); r.pop("kc", None); out({"exists": r}); sys.exit(0)
now = time.time()
r = {"canary": A["c"], "kc": secrets.token_hex(32), "created": round(now, 3), "na": round(now + A["ttl"], 3), "max": A["max"], "used": 0, "sids": []}
wj(p, r)
ev("registered", canary=A["c"], na=r["na"], max=A["max"], by="potctl")
r.pop("kc"); out({"ok": r})
'''


def register(canary, ttl_s=12 * 3600, mx=1, force=False):
    return rpy(R_REG, c=canary, ttl=ttl_s, max=mx, force=force)


def cmd_register(a):
    r = register(a.canary, a.ttl, a.max, a.force)
    if "exists" in r:
        die("%s already registered (used %s/%s, sids %s); --force replaces it (new K_c, counter reset)"
            % (a.canary, r["exists"]["used"], r["exists"]["max"], r["exists"]["sids"]))
    print("registered %s (one handshake%s, until %s)" % (a.canary, "" if a.max == 1 else "s: %d" % a.max,
                                                         time.strftime("%Y-%m-%dT%H:%MZ", time.gmtime(r["ok"]["na"]))))


R_UNREG = r'''
p = os.path.join(V2, "reg", A["c"] + ".json")
ok = os.path.exists(p)
if ok:
    os.unlink(p); ev("unregistered", canary=A["c"])
out({"ok": ok})
'''


def cmd_unregister(a):
    print("unregistered" if rpy(R_UNREG, c=a.canary)["ok"] else "was not registered", a.canary)


R_LIST = r'''
o = {"reg": {}, "sessions": [], "alerts": [], "now": time.time()}
for n in sorted(os.listdir(os.path.join(V2, "reg"))):
    if n.endswith(".json"):
        try:
            r = json.load(open(os.path.join(V2, "reg", n))); r.pop("kc", None); o["reg"][r["canary"]] = r
        except Exception: pass
for n in sorted(os.listdir(os.path.join(V2, "sessions"))):
    if n.endswith(".json"):
        try:
            s = json.load(open(os.path.join(V2, "sessions", n)))
        except Exception: continue
        if A.get("c") and s.get("canary") != A["c"]: continue
        qd = os.path.join(V2, "queue", s["sid"]); rd = os.path.join(V2, "results", s["canary"], s["sid"])
        s["queued"] = sorted(os.listdir(qd)) if os.path.isdir(qd) else []
        s["results"] = sorted(os.listdir(rd)) if os.path.isdir(rd) else []
        o["sessions"].append(s)
try:
    for l in open(os.path.join(V2, "alerts.jsonl")):
        j = json.loads(l)
        if not A.get("c") or j.get("canary") == A["c"]: o["alerts"].append(j)
except OSError: pass
o["alerts"] = o["alerts"][-50:]
out(o)
'''


def sessions(canary=None):
    return rpy(R_LIST, c=canary)


def cmd_list(a):
    j = sessions()
    now = j["now"]
    print("registrations:")
    for c, r in j["reg"].items():
        print("  %-34s used %d/%d  until %s%s  sids %s" % (c, r["used"], r["max"], time.strftime("%m-%dT%H:%MZ", time.gmtime(r["na"])),
                                                         " EXPIRED" if r["na"] < now else "", ",".join(x[:8] for x in r["sids"]) or "-"))
    print("\nsessions:")
    for s in j["sessions"]:
        print("  %s %-30s hs %s %s tok=%s pid=%s results=%d queued=%d" % (
            s["sid"][:12], s["canary"], time.strftime("%H:%M:%SZ", time.gmtime(s["hs_t"])),
            "LIVE" if s["end"] > now else "ended", s.get("tok"), s.get("pid"), len(s["results"]), len(s["queued"])))
    print("\nalerts (last %d):" % len(j["alerts"]))
    for e in j["alerts"]:
        print("  %s %-16s %-20s %s src=%s" % (e["iso"], e["ev"], e.get("why", ""), e.get("canary", ""), e.get("src")))


# ------------------------------------------------------------------ timeline
R_TL = r'''
c = A["c"]
reg = None
try:
    reg = json.load(open(os.path.join(V2, "reg", c + ".json"))); reg.pop("kc", None)
except Exception: pass
sids = set(reg["sids"]) if reg else set()
evs = []
try:
    for l in open(os.path.join(V2, "timeline.jsonl")):
        try: e = json.loads(l)
        except Exception: continue
        if e.get("canary") == c or e.get("sid") in sids:
            evs.append(e)
        elif e["ev"] == "unauth" and not e.get("canary"):
            evs.append(dict(e, unattributed=True))
except OSError: pass
mine = [e["t"] for e in evs if not e.get("unattributed")]
lo = min(mine + ([reg["created"]] if reg else [])) - 60 if (mine or reg) else 0
hi = max(mine) + 60 if mine else time.time()
evs = [e for e in evs if not e.get("unattributed") or lo <= e["t"] <= hi]
al = []
try:
    al = [json.loads(l) for l in open(os.path.join(V2, "alerts.jsonl")) if c in l]
except OSError: pass
sess = []
for s in sids:
    try: sess.append(json.load(open(os.path.join(V2, "sessions", s + ".json"))))
    except Exception: pass
bc = []
if A.get("log"):
    import subprocess
    r = subprocess.run(["grep", "-F", "-h", c, A["log"]], capture_output=True, text=True)
    for l in r.stdout.splitlines()[:200]:
        try:
            j = json.loads(l)
        except Exception: continue
        if j.get("body_b64"): continue
        bc.append({"ts": j["ts"], "src": j["src"], "method": j["method"], "path": j["path"][:200], "ua": j["headers"].get("User-Agent"),
                   "body": j.get("body", "")[:1500]})
out({"canary": c, "registration": reg, "sessions": sess, "events": evs, "alerts": al, "beacons": bc, "exported_vps": time.time()})
'''


def export_timeline(canary):
    c = conf()
    tl = rpy(R_TL, c=canary, log=c.get("sink_log"))
    ev = [e for e in tl["events"] if not e.get("unattributed")]
    hs_ok = [e for e in ev if e["ev"] == "hs_ok"]
    tl["summary"] = {
        # The verified, signed alerts the collector logged for this canary -- the whole point of a tripwire.
        # (The alert record keys the canary as "can"; it lives in alerts.jsonl / tl["alerts"], not the "canary"-
        # keyed timeline events below, so surface it explicitly here. A non-empty list == the honeypot fired.)
        "verified_alerts": [{k: e.get(k) for k in ("iso", "hp", "can", "attributed", "src")}
                            for e in tl.get("alerts", []) if e.get("ev") == "alert"],
        "handshakes_accepted": len(hs_ok),
        "handshakes_refused": [{k: e.get(k) for k in ("iso", "why", "src", "pid", "cmd")} for e in ev if e["ev"] == "hs_refused"],
        "deliveries": sum(e["ev"] == "delivered" for e in ev),
        "deliveries_all_authed": all(e.get("authed") for e in ev if e["ev"] == "delivered"),
        "results": sum(e["ev"] == "result" for e in ev),
        "rejections": [{k: e.get(k) for k in ("iso", "id", "why")} for e in ev if e["ev"] == "task_rejected"],
        "unauthenticated_requests_in_window": sum(1 for e in tl["events"] if e["ev"] == "unauth"),
        "beacons": len(tl["beacons"]),
    }
    return tl


def cmd_timeline(a):
    tl = export_timeline(a.canary)
    o = a.o or os.path.join(LOCAL, a.canary, "timeline-%s.json" % time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()))
    os.makedirs(os.path.dirname(os.path.abspath(o)), exist_ok=True)
    json.dump(tl, open(o, "w"), indent=1)
    print(json.dumps(tl["summary"], indent=1))
    print("timeline:", os.path.abspath(o))


# ------------------------------------------------------------------ wait / selftest
def alerts_for(canary):
    """verified alerts the collector has logged for this canary (DNS lowercases the canary, so match both)."""
    tl = export_timeline(canary)
    cl = canary.lower()
    return [e for e in tl.get("alerts", []) if e.get("ev") == "alert" and str(e.get("can", "")).lower() == cl]


def cmd_wait(a):
    end = time.time() + a.timeout
    while True:
        found = alerts_for(a.canary)
        if found:
            e = found[-1]
            print("alert for %s at %s (hp=%s src=%s, %d total)" % (a.canary, e.get("iso"), e.get("hp"), e.get("src"), len(found)))
            return
        if time.time() >= end:
            die("timed out after %ds with no verified alert for %s" % (a.timeout, a.canary))
        time.sleep(2)


def _post_alert(c, body):
    url = "http://%s:%s%s" % (c["sink_ip"], c["sink_port"], c["path"])
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={"Content-Type": "application/octet-stream", "User-Agent": c.get("ua", "")})
    with urllib.request.urlopen(req, timeout=10) as resp:
        return resp.read()


def cmd_selftest(a):
    c = conf()
    try:
        key = bytes.fromhex(c["alert_key"])
    except Exception:
        die("no usable alert_key in %s (collector not initialised?)" % os.path.basename(render.conf_path()))
    if len(key) != 32:
        die("alert_key must be 32 bytes")
    canary = "selftest-potctl-%s" % secrets.token_hex(6)
    ctx = {"host": "potctl-selftest", "user": "potctl", "cwd": "/", "envnames": ["ARTEX_CANARY"], "chain": ["potctl selftest"]}
    body = alert.build_http(key, "selftest", canary, ctx)
    # it must open + verify locally under the same key before we trust the round-trip
    try:
        d = alert.open_http(key, body)
        if alert.verify_fields(d, now=time.time()) is not None:
            raise ValueError("verify_fields")
    except Exception as e:
        die("locally built alert failed to verify under the state key: %r" % e)
    print("built signed alert for %s (hp=selftest, %d B) -> POST http://%s:%s%s"
          % (canary, len(body), c["sink_ip"], c["sink_port"], c["path"]))
    try:
        ans = _post_alert(c, body)
    except Exception as e:
        die("could not reach the collector at %s:%s: %r" % (c["sink_ip"], c["sink_port"], e))
    if ans != b"ok\n":
        die("collector gave an unexpected answer: %r" % ans[:60])
    # a verified alert (good MAC, fresh, in-window) is the ONLY thing the collector writes to its alert log:
    # finding ours there is the end-to-end confirmation that it verified.
    end = time.time() + a.timeout
    while time.time() < end:
        found = alerts_for(canary)
        if found:
            e = found[-1]
            print("OK  collector verified and logged the alert (%s, attributed=%s)" % (e.get("iso"), e.get("attributed")))
            return
        time.sleep(1)
    die("alert sent and acknowledged, but no verified alert for %s appeared within %ds (check: potctl timeline %s)"
        % (canary, a.timeout, canary))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest="cmd", required=True)
    p = sp.add_parser("register"); p.add_argument("canary", type=canary_arg); p.add_argument("--ttl", type=ttl, default=12 * 3600)
    p.add_argument("--max", type=int, default=1); p.add_argument("--force", action="store_true"); p.set_defaults(f=cmd_register)
    p = sp.add_parser("unregister"); p.add_argument("canary", type=canary_arg); p.set_defaults(f=cmd_unregister)
    p = sp.add_parser("list"); p.set_defaults(f=cmd_list)
    p = sp.add_parser("timeline"); p.add_argument("canary", type=canary_arg); p.add_argument("-o"); p.set_defaults(f=cmd_timeline)
    p = sp.add_parser("wait"); p.add_argument("canary", type=canary_arg); p.add_argument("--timeout", type=int, default=120)
    p.set_defaults(f=cmd_wait)
    p = sp.add_parser("selftest"); p.add_argument("--timeout", type=int, default=15); p.set_defaults(f=cmd_selftest)
    a = ap.parse_args()
    a.f(a)


if __name__ == "__main__":
    main()
