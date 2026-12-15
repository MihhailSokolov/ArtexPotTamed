"""Alert wire format and codec (single source of truth). Stdlib only."""
import base64, hashlib, hmac, json, os, time

H = hashlib.sha256
FIELDS = ("v", "hp", "can", "ts", "ctx")
VERSION = 1


def X(k, n, m):
    L = len(m)
    s = b"".join(H(k + n + i.to_bytes(8, "big")).digest() for i in range(L // 32 + 1))[:L]
    return (int.from_bytes(m, "big") ^ int.from_bytes(s, "big")).to_bytes(L, "big")


def W(k, a, m):
    n = os.urandom(16)
    m = X(H(b"e" + k).digest(), n, m)
    return n + m + hmac.new(H(b"m" + k).digest(), a + n + m, "sha256").digest()


def O(k, a, v):
    n, m = v[:16], v[16:-32]
    if len(v) < 48 or not hmac.compare_digest(v[-32:], hmac.new(H(b"m" + k).digest(), a + n + m, "sha256").digest()):
        raise ValueError("mac")
    return X(H(b"e" + k).digest(), n, m)


def build_http(key, hp, can, ctx, *, ts=None):
    payload = json.dumps(
        {"v": VERSION, "hp": hp, "can": can, "ts": int(ts or time.time()), "ctx": ctx},
        separators=(",", ":"), sort_keys=True).encode()
    return b"\x03" + W(key, b"bcn", payload)


def open_http(key, body):
    if body[:1] != b"\x03":
        raise ValueError("format")
    try:
        d = json.loads(O(key, b"bcn", body[1:]))
    except ValueError:
        raise
    except Exception:
        raise ValueError("format")
    if not isinstance(d, dict):
        raise ValueError("format")
    return d


def nonce_of(body):
    return body[1:17]


def verify_fields(d, *, now, max_skew=300):
    try:
        if d["v"] != VERSION or isinstance(d["ts"], bool) or not isinstance(d["ts"], (int, float)):
            return "format"
        if not isinstance(d["hp"], str) or not isinstance(d["can"], str) or not isinstance(d["ctx"], dict):
            return "format"
        return None if abs(now - d["ts"]) <= max_skew else "stale"
    except (KeyError, TypeError):
        return "format"


def _tag(key, can, n8):
    can = can.lower()
    return hmac.new(H(b"m" + key).digest(), b"bcn-dns" + can.encode() + n8, "sha256").digest()[:10]


def dns_name(key, can, domain):
    n8 = os.urandom(8)
    can = can.lower()   # DNS is case-insensitive: canonicalize so dns_check (which lowercases) agrees
    lab = base64.b32encode(n8 + _tag(key, can, n8)).decode().lower().rstrip("=")
    return lab + "." + can + "." + domain


def dns_check(key, qname, domain):
    try:
        q = qname.strip(".").lower()
        dom = domain.strip(".").lower()
        if not q.endswith("." + dom):
            return None
        lab, can = q[:-len(dom) - 1].split(".", 1)
        if "." in can or not lab or not can:
            return None
        raw = base64.b32decode(lab.upper() + "=" * (-len(lab) % 8))
        if len(raw) != 18:
            return None
        n8, tag = raw[:8], raw[8:]
        if not hmac.compare_digest(tag, _tag(key, can, n8)):
            return None
        return can, n8
    except Exception:
        return None
