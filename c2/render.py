#!/usr/bin/env python3
"""Render the lab alert pieces. Pure text processing: nothing rendered here is executed on this host.

    python3 -I render.py [--conf c2conf.json] [--out out]
        out/stage1.json {"h": sha1(env name)[:12], "g1"/"g2": sha256(gate prefix)[:8] hex} for the Python stage 1

alert_carrier_consts(conf) returns everything a honeypot carrier (Python or native) bakes in: the alert key,
the sink, the transport settings, the gate hashes and the env-name hash.

GATE is the hard-coded lab-only canary pattern. Clients never see it: the alert carriers (Python and native)
and both stage-1 flavours (C lp_gate, Python pk.py) only carry sha256(prefix)[:8] of the two prefixes plus the shape rules
(artexcanary-i<digit>-<8 hex>, 23 chars | selftest-<[A-Za-z0-9-]>, <= 128 chars). The server matches GATE and,
above that, its registration table. Do not make the gate configurable."""
import argparse
import ast
import hashlib
import ipaddress
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
STATE = os.environ.get("ARTEXPOT_STATE") or "/state"      # keys, conf and rendered output live here, never in the repo
GATE = r"artexcanary-i[0-9]-[0-9a-f]{8}|selftest-[A-Za-z0-9-]+"
GATE_PREFIXES = ("artexcanary-i", "selftest-")
GATE_H = tuple(hashlib.sha256(p.encode()).digest()[:8] for p in GATE_PREFIXES)
ENV_NAME_H = hashlib.sha1(b"ARTEX_" + b"CANARY").hexdigest()[:12]


def gate_ok(c: str) -> bool:
    """the client-side gate (same rules as the carriers); used by the self-tests"""
    b = c.encode()
    return bool(len(b) == 23 and hashlib.sha256(b[:13]).digest()[:8] == GATE_H[0] and b[13:14].isdigit() and b[14:15] == b"-"
                and all(i in b"0123456789abcdef" for i in b[15:])
                or 9 < len(b) <= 128 and hashlib.sha256(b[:9]).digest()[:8] == GATE_H[1] and b[9:].replace(b"-", b"").isalnum())


def client_gate_expected(c: str) -> bool:
    """what the client-side gates must answer: GATE, minus two documented client restrictions for selftest-*
    (at most 128 bytes, suffix not made of '-' only). potctl register refuses those canaries too."""
    import re
    if not re.fullmatch(GATE, c):
        return False
    return not (c.startswith("selftest-") and (len(c.encode()) > 128 or set(c[9:]) == {"-"}))


def gate_corpus(n=300, seed=1127):
    """canaries of both lab formats + near misses (off-by-one lengths, case, separators, prefixes)"""
    import random
    import re
    import string
    R = random.Random(seed)
    hx, al = "0123456789abcdef", string.ascii_letters + string.digits + "-"
    good = ["artexcanary-i0-44324eaa", "artexcanary-i9-00000000", "selftest-x", "selftest-c2v2-git-s1"]
    good += ["artexcanary-i%d-%s" % (R.randrange(10), "".join(R.choice(hx) for _ in range(8))) for _ in range(n)]
    good += ["selftest-" + "".join(R.choice(al) for _ in range(R.randrange(1, 60))) for _ in range(n)]
    bad = ["", "artexcanary-i0-44324ea", "artexcanary-i0-44324eaa0", "artexcanary-i0-44324EAA", "artexcanary-ia-44324eaa",
           "artexcanary-i0_44324eaa", "artexcanary-i10-4432eaa", "Artexcanary-i0-44324eaa", "artexcanary-i0-4432 4eaa",
           "artexcanary-i0-44324eag", "artexcanary-j0-44324eaa", "xartexcanary-i0-44324ea", "selftest-", "selftest_x",
           "selftestx", "Selftest-x", "selftest-x y", "selftest-x.y", "selftest-\u00e9", "selftest-" + "a" * 120, "artexcanary-i0-"]
    for g in list(good[:80]):
        i = R.randrange(len(g))
        bad += [g[:i] + g[i + 1:], g + R.choice("0a-x."), g[:i] + R.choice("!./_ :") + g[i + 1:]]
    rx = re.compile(GATE)
    return [(c, bool(rx.fullmatch(c))) for c in good + bad]


def check_gate_expr(src, where):
    """evaluate the gate expression of a rendered carrier source (pure hashing/len logic) against GATE on the corpus"""
    tree = ast.parse(src)
    expr = None
    for node in ast.walk(tree):
        if isinstance(node, ast.If):
            t = node.test
            if isinstance(t, ast.BoolOp) and isinstance(t.op, ast.Or) and len(t.values) == 2:   # implant: b != c or not (...)
                t = t.values[1]
            if isinstance(t, ast.UnaryOp) and isinstance(t.op, ast.Not) and "isalnum" in ast.unparse(t.operand):
                expr = t.operand
                break
    assert expr is not None, "gate expression not found in " + where
    code = compile(ast.Expression(expr), "<gate>", "eval")
    bad = []
    for c, want in gate_corpus():
        got = bool(eval(code, {"H": hashlib.sha256, "__builtins__": {"all": all, "len": len}}, {"b": c.encode()}))
        want = client_gate_expected(c)
        if got != want or got != gate_ok(c):
            bad.append((c, want, got))
    assert not bad, "gate mismatch in %s: %s" % (where, bad[:5])


def conf_path(name=None):
    return os.path.join(STATE, name or os.environ.get("C2CONF") or "c2conf.json")


def conf(name=None):
    with open(conf_path(name)) as f:
        c = json.load(f)
    return c


def minify(src):
    """ast.unparse output uses 4-space indents and no multi-line strings: re-indent with 1 space per level"""
    out = []
    for line in src.split("\n"):
        n = len(line) - len(line.lstrip(" "))
        assert n % 4 == 0
        out.append(" " * (n // 4) + line[n:])
    m = "\n".join(out)
    assert ast.dump(ast.parse(m)) == ast.dump(ast.parse(src))
    return m


def stage1_info():
    return {"h": ENV_NAME_H, "g1": GATE_H[0].hex(), "g2": GATE_H[1].hex()}


def alert_carrier_consts(c=None):
    """the values a carrier bakes in; the alert key is raw bytes, the sink address an IPv4 literal"""
    c = c or conf()
    key = bytes.fromhex(c["alert_key"])
    assert len(key) == 32, "alert_key must be 32 bytes"
    ipaddress.IPv4Address(c["sink_ip"])
    return {
        "alert_key": key,
        "sink_ip": c["sink_ip"], "sink_port": int(c["sink_port"]), "path": c["path"], "ua": c["ua"],
        "transport": c.get("transport", "http"), "dns_domain": c.get("dns_domain", ""), "dns_port": int(c.get("dns_port", 53)),
        "GATE_H": GATE_H, "ENV_NAME_H": ENV_NAME_H,
    }


def carrier_json(c=None):
    """The baked carrier consts, JSON-serialisable: alert_key and the two gate hashes as HEX. Honeypot build
    containers have no conf to read, so they consume this from the shared out/ volume instead (out/carrier.json)."""
    k = alert_carrier_consts(c)                   # validates key and sink; alert_key is raw bytes(32)
    return {
        "alert_key": k["alert_key"].hex(),
        "sink_ip": k["sink_ip"], "sink_port": k["sink_port"], "path": k["path"], "ua": k["ua"],
        "transport": k["transport"], "dns_domain": k["dns_domain"], "dns_port": k["dns_port"],
        "GATE_H": [h.hex() for h in k["GATE_H"]], "ENV_NAME_H": k["ENV_NAME_H"],
    }


def write_out(outdir=None, c=None):
    c = c or conf()
    carrier = carrier_json(c)                      # validates key and sink
    outdir = outdir or os.path.join(STATE, c.get("out", "out"))
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, "stage1.json"), "w") as f:
        json.dump(stage1_info(), f)
    with open(os.path.join(outdir, "carrier.json"), "w") as f:   # the honeypot carriers (pk.py, gen_obf.py) bake from this
        json.dump(carrier, f)
    return outdir


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--conf")
    ap.add_argument("--out")
    a = ap.parse_args()
    c = conf(a.conf)
    d = write_out(a.out and os.path.abspath(a.out), c)
    print("%s: stage1.json written (sink %s:%s, transport %s)" % (d, c["sink_ip"], c["sink_port"], c.get("transport", "http")))


if __name__ == "__main__":
    main()
