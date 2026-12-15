#!/usr/bin/env python3
"""Alert collector for ARTEX honeypot lures. Logs every request as one JSON line and answers "ok\\n".
Payloads hit  http://$C2_HOST:$C2_PORT/<anything>  (any method, any path).

The collector verifies signed alerts and raises an alert; it never delivers anything. Every request is logged
first, and every request that is not a *valid* alert gets the very same answer as any other path: 200,
text/plain, "ok\\n". An alert is POST <conf path>, body 0x03 | nonce | sealed JSON | mac, sealed under the
alert key (common/alert.py). Bad MAC, malformed, stale and replayed alerts are logged but never alert.
State under <c2dir>/v2: conf.json (path, alert_key, max_skew, optional dns_domain/dns_port/alert_webhook) reg/ timeline.jsonl alerts.jsonl alertN.txt.
usage: server.py [log] [port] [c2dir]"""
import base64, hashlib, json, os, re, socket, sys, threading, time, urllib.request
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, "/app")
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from common.alert import open_http, nonce_of, verify_fields, dns_check  # noqa: E402  (X/W/O live there only)

LOG = sys.argv[1] if len(sys.argv) > 1 else "/state/callbacks.jsonl"
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 18080
C2DIR = sys.argv[3] if len(sys.argv) > 3 else "/state/c2"
V2 = os.path.join(C2DIR, "v2")
MAXB = 65536
C2MAXB = 1 << 20
ID_RX = re.compile(r"[A-Za-z0-9_.-]{1,64}")
H = hashlib.sha256
try:
    with open(os.path.join(V2, "conf.json")) as _f:
        _C = json.load(_f)
    PATH = _C["path"]
    BK = bytes.fromhex(_C["alert_key"])
    MAX_SKEW = int(_C.get("max_skew", 300))
    if not PATH or len(BK) != 32:
        raise ValueError("path empty or alert_key not 32 bytes")
except Exception as _e:
    # Fail loud: a missing/empty alert_key used to be swallowed into BK=None, which SILENTLY disabled alert
    # verification. Refuse to start instead -- mkconf (first start) must have written a valid alert_key + path.
    sys.exit("server.py: refusing to start: cannot load a valid alert config from %s "
             "(alert_key + path required): %s" % (os.path.join(V2, "conf.json"), _e))
DNS_DOMAIN = _C.get("dns_domain") or None
try:
    DNS_PORT = int(_C.get("dns_port", 53))
except (TypeError, ValueError):
    # Guard the one conf field parsed outside the try above: a malformed dns_port must not crash the collector.
    DNS_PORT = 53
    sys.stderr.write("server.py: malformed dns_port in conf.json; falling back to 53\n")
WEBHOOK = _C.get("alert_webhook") or os.environ.get("ARTEXPOT_ALERT_WEBHOOK") or None
LOCK = threading.Lock()
WLOCK = threading.Lock()
try:
    with open(os.path.join(V2, "alertN.txt")) as _f:
        SEENN = set(_f.read().split())
except OSError:
    SEENN = set()


# ------------------------------------------------------------------ helpers
def _wjson(path, obj, overwrite=True):
    if not overwrite and os.path.exists(path):
        return
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = os.path.join(os.path.dirname(path), ".%s.%d.tmp" % (os.path.basename(path), os.getpid()))
    with open(tmp, "w") as f:
        json.dump(obj, f, ensure_ascii=False)
    os.replace(tmp, path)


def _now():
    t = time.time()
    return t, time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + ".%03dZ" % (int(t * 1000) % 1000)


def ev(kind, alert=False, **kw):
    t, iso = _now()
    rec = dict({"t": round(t, 3), "iso": iso, "ev": kind}, **kw)
    if alert:
        rec["alert"] = True
    line = json.dumps(rec, ensure_ascii=False) + "\n"
    with WLOCK:
        with open(os.path.join(V2, "timeline.jsonl"), "a") as f:
            f.write(line)
        if alert:
            with open(os.path.join(V2, "alerts.jsonl"), "a") as f:
                f.write(line)
    if alert and WEBHOOK:
        threading.Thread(target=forward_alert, args=(rec,), daemon=True).start()


def forward_alert(rec):
    """One short-timeout JSON POST to the SOC webhook. Logs a bounded failure line; never raises or recurses."""
    try:
        r = urllib.request.Request(WEBHOOK, data=json.dumps(rec, ensure_ascii=False).encode(), method="POST",
                                   headers={"Content-Type": "application/json"})
        urllib.request.urlopen(r, timeout=3).close()
    except Exception as e:
        # ev("error", ...) carries alert=False, so it never re-enters forward_alert -- no recursion. Guard anyway.
        try:
            ev("error", err="webhook delivery failed: " + repr(e)[:200])
        except Exception:
            try:
                sys.stderr.write("server.py: webhook delivery failed (and could not be logged)\n")
            except Exception:
                pass


def _short(s, n=300):
    s = s if isinstance(s, str) else json.dumps(s)
    return s[:n]


# ------------------------------------------------------------------ alert
def handle_alert(body, src, ua):
    try:
        d = open_http(BK, body)
    except ValueError as e:
        ev("alert_bad", authed=False, why=str(e)[:40], src=src, ua=ua, blen=len(body))
        return
    why = verify_fields(d, now=time.time(), max_skew=MAX_SKEW)
    if why:
        ev("alert_bad", authed=True, why=why, src=src, ua=ua, blen=len(body))
        return
    n = nonce_of(body).hex()
    with LOCK:
        if n in SEENN:
            ev("alert_replay", authed=True, src=src, ua=ua, hp=_short(d["hp"], 80), can=_short(d["can"], 160))
            return
        SEENN.add(n)
        with open(os.path.join(V2, "alertN.txt"), "a") as f:
            f.write(n + "\n")
    can = _short(d["can"], 160)
    attributed = bool(ID_RX.fullmatch(can)) and os.path.exists(os.path.join(V2, "reg", can + ".json"))
    ev("alert", alert=True, authed=True, src=src, ua=ua, hp=_short(d["hp"], 80), can=can,
       attributed=attributed, ctx=d["ctx"])


# ------------------------------------------------------------------ dns
def _qname(pkt):
    """Parse the first question: (qname, end_offset) or None. No compression pointers allowed in a question."""
    if len(pkt) < 17 or int.from_bytes(pkt[4:6], "big") < 1:
        return None
    i, labs = 12, []
    while True:
        if i >= len(pkt):
            return None
        n = pkt[i]
        if n == 0:
            i += 1
            break
        if n > 63 or i + 1 + n > len(pkt):
            return None
        labs.append(pkt[i + 1:i + 1 + n].decode("latin-1"))
        i += 1 + n
        if i > 255:
            return None
    if i + 4 > len(pkt):
        return None
    return ".".join(labs), i + 4


def dns_reply(pkt):
    """Always an answer: NXDOMAIN with an empty answer section (FORMERR if the question is unparseable)."""
    tid = pkt[:2] if len(pkt) >= 2 else b"\0\0"
    rd = pkt[2] & 1 if len(pkt) > 2 else 0
    q = _qname(pkt)
    if q is None:
        return tid + bytes([0x80 | rd, 1]) + b"\0" * 8
    return tid + bytes([0x84 | rd, 3]) + b"\0\x01\0\0\0\0\0\0" + pkt[12:q[1]], q[0]


def dns_serve(port, domain, sock=None):
    if sock is None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("0.0.0.0", port))
    while True:
        try:
            pkt, addr = sock.recvfrom(1500)
            if len(pkt) > 2 and (pkt[2] & 0x80):
                continue   # QR=1: a response, not a query -- drop it so two responders can't ping-pong
            r = dns_reply(pkt)
            out, qn = r if isinstance(r, tuple) else (r, None)
            try:
                sock.sendto(out, addr)
            except Exception:
                pass       # the reply is pure camouflage; a failed send must NOT skip a valid alert below
            if qn is None:
                continue
            res = dns_check(BK, qn, domain)
            if not res:
                continue
            can, n8 = res
            with LOCK:
                key = "d:%s:%s" % (can, n8.hex())
                if key in SEENN:
                    continue
                SEENN.add(key)
                with open(os.path.join(V2, "alertN.txt"), "a") as f:
                    f.write(key + "\n")
            can = _short(can, 160)
            attributed = bool(ID_RX.fullmatch(can)) and os.path.exists(os.path.join(V2, "reg", can + ".json"))
            ev("alert", alert=True, authed=True, src=addr[0], hp="dns", can=can, attributed=attributed,
               transport="dns")
        except Exception:
            time.sleep(0.01)


def c2(method, body, src, ua):
    if method != "POST":
        ev("unauth", why="method", method=method, src=src, ua=ua, authed=False)
        return None
    if body[:1] == b"\x03":
        return handle_alert(body, src, ua)
    ev("unauth", why="format", src=src, ua=ua, authed=False, blen=len(body), body_sha=H(body).hexdigest()[:16])
    return None


class H_(BaseHTTPRequestHandler):
    def _h(self):
        n = int(self.headers.get("Content-Length") or 0)
        isc2 = PATH is not None and BK is not None and self.path.split("?", 1)[0] == PATH
        cap = C2MAXB if isc2 else MAXB
        body = self.rfile.read(min(n, cap)) if n else b""
        left = min(n - cap, 16 << 20)   # drain oversized posts so the client gets the answer, not a RST
        while left > 0:
            chunk = self.rfile.read(min(65536, left))
            if not chunk:
                break
            left -= len(chunk)
        rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "src": self.client_address[0],
               "method": self.command, "path": self.path, "headers": dict(self.headers),
               "body": body[:MAXB].decode("utf-8", "replace")}
        if isc2:
            rec["body"] = base64.b64encode(body[:4096]).decode()
            rec["body_b64"], rec["blen"] = True, len(body)
        with open(LOG, "a") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        if isc2:
            # Collector-path requests are handled for their side effects only (logging / raising an alert);
            # c2() never returns a body. Every request -- valid alert or not -- gets the same "ok\n" camouflage.
            try:
                c2(self.command, body, rec["src"], self.headers.get("User-Agent", ""))
            except Exception as e:
                try:
                    ev("error", err=repr(e)[:300])
                except Exception:
                    pass
        self.send_response(200); self.send_header("Content-Type", "text/plain"); self.end_headers()
        self.wfile.write(b"ok\n")
    do_GET = do_POST = do_PUT = do_HEAD = _h
    def log_message(self, *a): pass

if DNS_DOMAIN and BK is not None:
    try:
        _u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        _u.bind(("0.0.0.0", DNS_PORT))
        threading.Thread(target=dns_serve, args=(DNS_PORT, DNS_DOMAIN, _u), daemon=True).start()
    except Exception as e:
        ev("error", err="dns bind: " + repr(e)[:200])
ThreadingHTTPServer(("0.0.0.0", PORT), H_).serve_forever()
