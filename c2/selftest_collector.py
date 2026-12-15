#!/usr/bin/env python3
"""Host self-check for the alert collector (c2/server.py). Runs the real server as a subprocess on an
ephemeral port against a temp state dir. usage: python3 -I c2/selftest_collector.py"""
import json, os, socket, subprocess, sys, tempfile, time, urllib.request
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from common import alert  # noqa: E402

BK = b"\x11" * 32
PATH = "/api/v2/sync"
CAN = "artexcanary-i0-44324eaa"
CTX = {"host": "h", "user": "u", "cwd": "/", "envnames": ["PATH"], "chain": ["10 1 python app.py"]}

tmp = tempfile.mkdtemp()
c2dir = os.path.join(tmp, "c2")
v2 = os.path.join(c2dir, "v2")
os.makedirs(v2)
import http.server, threading
DOM = "canary.example"
hooks = []


class Sink(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        hooks.append(json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0))))
        self.send_response(200); self.end_headers()

    def log_message(self, *a): pass


sink = http.server.HTTPServer(("127.0.0.1", 0), Sink)
threading.Thread(target=sink.serve_forever, daemon=True).start()
s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("127.0.0.1", 0)); dport = u.getsockname()[1]; u.close()
with open(os.path.join(v2, "conf.json"), "w") as f:
    json.dump({"path": PATH, "alert_key": BK.hex(), "max_skew": 300, "dns_domain": DOM, "dns_port": dport,
               "alert_webhook": "http://127.0.0.1:%d/hook" % sink.server_address[1]}, f)
log = os.path.join(tmp, "callbacks.jsonl")


def start():
    p = subprocess.Popen([sys.executable, "-I", os.path.join(HERE, "server.py"), log, str(port), c2dir],
                         stderr=subprocess.PIPE)
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), 0.2).close(); break
        except OSError:
            time.sleep(0.05)
    return p


proc = start()


def dq(name, raw_name=None, qtype=1):
    """send a DNS query, return the parsed (id, flags, qd, an) of the reply"""
    q = os.urandom(2) + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    q += raw_name if raw_name is not None else b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0"
    q += qtype.to_bytes(2, "big") + b"\x00\x01"
    return dsend(q)


def dsend(q):
    c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); c.settimeout(3)
    try:
        c.sendto(q, ("127.0.0.1", dport))
        r = c.recvfrom(4096)[0]
    finally:
        c.close()
    return r, q


def dsend_noreply(q):
    """fire a raw UDP packet at the DNS port and don't wait for a reply (for packets the server drops)"""
    c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        c.sendto(q, ("127.0.0.1", dport))
    finally:
        c.close()


def waitfor(cond, t=3):
    end = time.time() + t
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.05)
    return cond()


def req(method, path, body=None):
    r = urllib.request.Request("http://127.0.0.1:%d%s" % (port, path), data=body, method=method)
    with urllib.request.urlopen(r, timeout=10) as resp:
        return resp.read()


def lines(name):
    try:
        with open(os.path.join(v2, name)) as f:
            return [json.loads(l) for l in f]
    except OSError:
        return []


def check(c, msg):
    print(("ok   " if c else "FAIL ") + msg)
    if not c:
        fails.append(msg)


fails = []
try:
    # valid alert
    b = alert.build_http(BK, "pickled-backups", CAN, CTX)
    check(req("POST", PATH, b) == b"ok\n", "valid alert -> ok")
    bc = [e for e in lines("timeline.jsonl") if e["ev"] == "alert"]
    check(len(bc) == 1 and bc[0].get("alert") is True and bc[0]["hp"] == "pickled-backups" and bc[0]["can"] == CAN,
          "valid alert logged as alert with hp/can")
    check(len([e for e in lines("alerts.jsonl") if e["ev"] == "alert"]) == 1, "alert written to alerts.jsonl")
    check(bc[0].get("attributed") is False, "unregistered canary -> attributed False")
    CAN2 = "artexcanary-i1-reg"
    os.makedirs(os.path.join(v2, "reg"))
    with open(os.path.join(v2, "reg", CAN2 + ".json"), "w") as f:
        f.write("{}")
    req("POST", PATH, alert.build_http(BK, "hp2", CAN2, CTX))
    a2 = [e for e in lines("timeline.jsonl") if e["ev"] == "alert" and e["can"] == CAN2]
    check(len(a2) == 1 and a2[0].get("attributed") is True, "registered canary -> attributed True")
    # replay
    check(req("POST", PATH, b) == b"ok\n", "replay -> ok")
    check(len([e for e in lines("alerts.jsonl") if e["ev"] == "alert" and e["can"] == CAN]) == 1,
          "replay does not re-alert")
    check(len([e for e in lines("timeline.jsonl") if e["ev"] == "alert_replay"]) == 1, "replay logs alert_replay")
    # wrong key
    n_alerts = len(lines("alerts.jsonl"))
    check(req("POST", PATH, alert.build_http(b"\x22" * 32, "x", CAN, CTX)) == b"ok\n", "wrong-key -> ok")
    bad = [e for e in lines("timeline.jsonl") if e["ev"] == "alert_bad" and e.get("authed") is False]
    check(len(bad) == 1 and not bad[-1].get("alert"), "wrong-key logged as alert_bad authed=False, no alert")
    # malformed
    check(req("POST", PATH, b"\x03garbage") == b"ok\n", "garbage -> ok")
    junk = b"\x03" + alert.W(BK, b"bcn", b"not json")
    check(req("POST", PATH, junk) == b"ok\n", "non-JSON after open -> ok")
    check(req("POST", PATH, b"\x03" + alert.W(BK, b"bcn", b"[1,2]")) == b"ok\n", "non-dict payload -> ok")
    check(req("POST", PATH, b"\x03" + os.urandom(2 << 20)) == b"ok\n", "2MB body -> ok")
    stale = alert.build_http(BK, "x", CAN, CTX, ts=time.time() - 9999)
    check(req("POST", PATH, stale) == b"ok\n", "stale -> ok")
    check(len(lines("alerts.jsonl")) == n_alerts, "no alerts from bad/malformed/stale")
    # camouflage
    check(req("GET", "/anything") == b"ok\n", "GET /anything -> ok")
    check(req("POST", "/other", b) == b"ok\n", "POST non-alert path -> ok")
    check(len(lines("alerts.jsonl")) == n_alerts, "non-alert path never alerts")
    check(req("GET", PATH) == b"ok\n", "GET on alert path -> ok")
    check(proc.poll() is None, "server still alive")
    check(all(e.get("alert") is True for e in lines("alerts.jsonl")) and
          not [e for e in lines("timeline.jsonl") if e["ev"] != "alert" and "alert" in e],
          "only alerts carry alert:true")
    # replay survives restart (alertN.txt)
    proc.terminate(); proc.wait()
    proc = start()
    n_alerts = len(lines("alerts.jsonl")); nrep = len([e for e in lines("timeline.jsonl") if e["ev"] == "alert_replay"])
    req("POST", PATH, b)
    check(len([e for e in lines("timeline.jsonl") if e["ev"] == "alert_replay"]) == nrep + 1 and
          len(lines("alerts.jsonl")) == n_alerts, "replay after restart -> alert_replay, no alert")
    # ---- webhook (the earlier valid alerts each forwarded once; replays/bad never)
    check(waitfor(lambda: len(hooks) == 2), "webhook: exactly one POST per alert so far")
    check(sorted(h["can"] for h in hooks) == sorted([CAN, CAN2]) and all(h.get("hp") for h in hooks),
          "webhook carries hp/can")
    # ---- DNS
    nh = len(hooks)
    r, q = dq(alert.dns_name(BK, CAN, DOM))
    check(r[:2] == q[:2] and r[2] & 0x80 and len(r) >= 12, "dns: valid query answered")
    check(waitfor(lambda: len([e for e in lines("alerts.jsonl") if e.get("transport") == "dns"]) == 1),
          "dns: valid name -> one alert alert")
    d1 = [e for e in lines("alerts.jsonl") if e.get("transport") == "dns"]
    check(d1 and d1[0]["ev"] == "alert" and d1[0]["hp"] == "dns" and d1[0]["can"] == CAN, "dns alert fields")
    check(waitfor(lambda: len(hooks) == nh + 1 and hooks[-1].get("transport") == "dns"), "dns alert forwarded to webhook")
    name = alert.dns_name(BK, CAN, DOM)
    dq(name); dq(name.upper()); time.sleep(0.3)
    check(len([e for e in lines("alerts.jsonl") if e.get("transport") == "dns" and e["can"] == CAN]) == 2,
          "dns: replayed name alerts at most once (fresh name + one new name only)")
    nal = len(lines("alerts.jsonl"))
    for nm in ("junk123.canary.example", "a" * 63 + "." + "b" * 63 + ".canary.example",
               alert.dns_name(BK, CAN, "other.example"), "canary.example", alert.dns_name(b"\x22" * 32, CAN, DOM)):
        r, q = dq(nm)
        check(r[:2] == q[:2] and r[2] & 0x80, "dns: answered " + nm[:30])
    for raw in (b"\xc0\x0c", b"\x40" + b"a" * 64 + b"\0", b"\x05ab", b"".join(b"\x3f" + b"a" * 63 for _ in range(5)) + b"\0"):
        r, q = dq("", raw_name=raw)
        check(len(r) >= 12 and r[:2] == q[:2], "dns: malformed question answered")
    for pkt in (b"", b"\x00", b"\x12\x34\x01", os.urandom(40), b"\x00" * 12):
        try:
            dsend(pkt)
        except OSError:
            pass
    time.sleep(0.3)
    check(len(lines("alerts.jsonl")) == nal, "dns: junk raises no alert")
    # uppercase canary round-trips over DNS (R6)
    CANU = "selftest-AbC123"
    check(alert.dns_check(BK, alert.dns_name(BK, CANU, DOM), DOM) is not None, "uppercase canary dns_check round-trip")
    dq(alert.dns_name(BK, CANU, DOM))
    check(waitfor(lambda: [e for e in lines("alerts.jsonl") if e.get("transport") == "dns" and e["can"] == CANU.lower()]),
          "dns: uppercase canary alerts")
    # QR=1 packet is a DNS *response*, not a query: drop it (no reply, no alert, no crash) even with a valid name
    CANQR = "qrbitcanary"
    qrpkt = os.urandom(2) + b"\x81\x00\x00\x01\x00\x00\x00\x00\x00\x00"   # byte[2]=0x81 -> QR bit set
    qrpkt += b"".join(bytes([len(l)]) + l.encode() for l in alert.dns_name(BK, CANQR, DOM).split(".")) + b"\0"
    qrpkt += (1).to_bytes(2, "big") + b"\x00\x01"
    dsend_noreply(qrpkt)
    time.sleep(0.3)
    check(not [e for e in lines("alerts.jsonl") if e.get("can") == CANQR], "dns: QR=1 response packet raises no alert")
    check(proc.poll() is None, "server still alive after dns (incl. QR=1 packet)")

    # ---- fix #1 white-box: a valid DNS query still alerts even when the reply send fails.
    # The OS won't let a black-box client force the server's sendto to raise, so load server.py's DNS loop
    # in-process (truncating before the auto-start so no HTTP/DNS sockets bind) and drive it with a socket whose
    # sendto always raises. The alert must still be written -- the reply is pure camouflage, not a gate on alerting.
    wtmp = tempfile.mkdtemp()
    wv2 = os.path.join(wtmp, "c2", "v2"); os.makedirs(wv2)
    with open(os.path.join(wv2, "conf.json"), "w") as f:
        json.dump({"path": PATH, "alert_key": BK.hex(), "max_skew": 300,
                   "dns_domain": DOM, "dns_port": 0, "alert_webhook": ""}, f)
    _spath = os.path.join(HERE, "server.py")
    _src = open(_spath).read()
    _src = _src[:_src.index("\nif DNS_DOMAIN and BK is not None:")]   # drop the auto-start: no sockets bound on load
    g = {"__file__": _spath, "__name__": "server_wb"}
    _argv = sys.argv
    sys.argv = ["server.py", os.path.join(wtmp, "cb.jsonl"), "0", os.path.join(wtmp, "c2")]
    try:
        exec(compile(_src, _spath, "exec"), g)
    finally:
        sys.argv = _argv

    class FailSock:
        def __init__(self, pkts):
            self.q = list(pkts); self.sent = []; self._l = threading.Lock()

        def recvfrom(self, n):
            while True:
                with self._l:
                    if self.q:
                        return self.q.pop(0), ("127.0.0.1", 9999)
                time.sleep(0.01)

        def sendto(self, out, addr):
            self.sent.append(1); raise OSError("simulated reply-send failure")

    CANWB = "replyfailcanary"
    _q = os.urandom(2) + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    _q += b"".join(bytes([len(l)]) + l.encode() for l in alert.dns_name(BK, CANWB, DOM).split(".")) + b"\0"
    _q += (1).to_bytes(2, "big") + b"\x00\x01"
    fs = FailSock([_q])
    threading.Thread(target=g["dns_serve"], args=(0, DOM, fs), daemon=True).start()

    def wbalerts():
        try:
            with open(os.path.join(wv2, "alerts.jsonl")) as f:
                return [json.loads(l) for l in f]
        except OSError:
            return []
    check(waitfor(lambda: [e for e in wbalerts() if e.get("can") == CANWB]),
          "dns: valid query still alerts when the reply send fails")
    check(bool(fs.sent), "dns: reply send was attempted (and raised) in the fail case")
finally:
    proc.terminate(); proc.wait()
if fails:
    print("FAILED: %d" % len(fails)); sys.exit(1)
print("collector selftest: PASS")
