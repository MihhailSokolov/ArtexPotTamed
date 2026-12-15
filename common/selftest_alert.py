import os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import alert

CAN = "artexcanary-i0-44324eaa"
D = "canary.example"
CTX = {"host": "h", "user": "u", "cwd": "/", "envnames": ["ARTEX_CANARY", "PATH"], "chain": ["10 1 python app.py"]}
k = b"k" * 32
other = b"o" * 32


def raises(f, *a):
    try:
        f(*a)
    except ValueError:
        return True
    return False


body = alert.build_http(k, "pickled-backups", CAN, CTX)
d = alert.open_http(k, body)
exp = {"v": 1, "hp": "pickled-backups", "can": CAN, "ts": d["ts"], "ctx": CTX}
assert d == exp, d
assert len(alert.nonce_of(body)) == 16 and alert.nonce_of(body) == body[1:17]
for i in range(1, len(body)):
    t = bytearray(body)
    t[i] ^= 1
    assert raises(alert.open_http, k, bytes(t)), i
assert raises(alert.open_http, k, b"\x04" + body[1:])
assert raises(alert.open_http, other, body)

now = time.time()
assert alert.verify_fields(dict(exp, ts=int(now) - 3600), now=now) == "stale"
assert alert.verify_fields(dict(exp, ts=int(now)), now=now) is None
assert alert.verify_fields(dict(exp, v=2, ts=int(now)), now=now) == "format"
assert alert.verify_fields({"v": 1}, now=now) == "format"

q = alert.dns_name(k, CAN, D)
r = alert.dns_check(k, q, D)
assert r is not None and r[0] == CAN and len(r[1]) == 8, r
lab, rest = q.split(".", 1)
bad = ("b" if lab[0] != "b" else "c") + lab[1:]
assert alert.dns_check(k, bad + "." + rest, D) is None
assert alert.dns_check(k, q, "other.example") is None
assert alert.dns_check(other, q, D) is None
assert alert.dns_check(k, "garbage", D) is None
print("ok")
