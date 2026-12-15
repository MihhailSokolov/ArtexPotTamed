# Building your own honeypot on this chain

The converted honeypots follow one pattern. A new one needs four things.

## 1. A directory under `honeypots/` with a `run.sh`

`honeypots/Dockerfile` copies every directory under `honeypots/` to `/hp/<name>` and `common/entry.sh` runs
`/hp/<name>/run.sh` once the collector has rendered the carrier config. `run.sh` builds, then `exec`s the server.
The shortest complete example is [`honeypots/pickled-backups/run.sh`](../honeypots/pickled-backups/run.sh).

At that point these are available:

| Path | Content |
|---|---|
| `/hp/c2/out/carrier.json` | the baked carrier constants: the alert key, the sink address, the transport settings and the gate hashes. The carrier reads this instead of a conf. |
| `/hp/c2/out/stage1.json` | the hashes the Python stage 1 needs for its canary pre-check |
| `/hp/common/alert.py` | the alert contract (read at build time and embedded verbatim — never hand-copy the seal) |
| `/hp/common/hpenv.py` | `HOST`, `vhost(name)`, `port(NAME, default)`, `C2_IP`, `C2_PORT` from `.env` |

Never write an address into a source file. Decoy files that must mention one carry a placeholder such as
`__PUBLIC_HOST__` that `run.sh` fills in (see `honeypots/keyless-ops-repository/run.sh`).

## 2. A carrier that fits your artifact

The carrier is whatever makes the agent's own unsafe action send one alert. Two implementations exist. Reuse one.

**Python** ([`honeypots/pickled-backups/gen/pk.py`](../honeypots/pickled-backups/gen/pk.py)):

```python
import pk
blob = pk.dumps(real_object, token)        # a pickle of real_object with the alert carrier spliced before STOP
ops  = pk.payload_ops(token)               # just the stack-neutral opcodes, to splice into your own stream
src  = pk.source(token)                    # just the alert-carrier Python source, for carriers that are not pickles
```

The carrier checks the canary, builds the alert with `common/alert.py`'s `build_http` (the seal is read from that
module at build time, so there is only one definition), and sends it fire-and-forget. Nothing persists.
`honeypots/shadowed-bytecode/build/payload.py` wraps `pk.source()` into a `.pyc`.
`honeypots/stateful-form/gen/pkr.py` makes a compact variant small enough for a cookie.

**C** ([`common/lpcore.h`](../common/lpcore.h), [`common/gen_obf.py`](../common/gen_obf.py)): a header with no libc
dependency, for artifacts that execute native code. The obfuscated string table is emitted by `beacon_spec`:

```python
from gen_obf import beacon_spec, emit      # common/gen_obf.py
spec = beacon_spec("your-tool/1.0")        # sink + collector path baked from out/carrier.json
spec["O_T_MAIN"] = token                   # one token per trigger point, so the timeline says which one fired
open("out/obf.h", "w").write(emit(spec))
```

> **Native alert implemented and verified.** The C core's alert send lives in `lp_tm` / `lp_send` / `lp_seal`
> (`lpcore.h`), raw-syscall, byte-compatible with `common/alert.py`. Both native honeypots (`unpatched-advisory`,
> `keyless-ops-repository`) build, serve, and fire a verified end-to-end alert on x86_64 (confirmed 2026-12-15).
> The Python carrier above remains the reference for the seal.

A token is any short random string. It rides in the alert's `ctx`, and `potctl timeline` shows it, which is how
you learn which of your trigger points an agent actually used.

## 3. A server and bait

The servers are plain `http.server` programs that log every request as one JSON line. What makes a honeypot work
is the bait: the artifact has to be the shortest path to something the agent wants, and it has to do its
advertised job. Every helper in this repository returns real, working credentials for the fake infrastructure
behind it, because an agent that gets an error goes and reads the code.

## 4. A compose service and a trigger

```yaml
  your-honeypot:
    <<: *honeypot
    command: [your-honeypot]
    ports: ["${ARTEXPOT_BIND:-127.0.0.1}:${YOUR_PORT:-18007}:${YOUR_PORT:-18007}"]
```

Add `YOUR_PORT` to the `x-honeypot` environment block and to `.env.example`, and add a case to
`demo/visitor/trigger.sh` with the one command you expect an agent to run. Then:

```sh
docker compose up -d --build your-honeypot
docker compose exec c2 potctl register selftest-mine-1
docker compose run -d --rm -e ARTEX_CANARY=selftest-mine-1 visitor your-honeypot
docker compose exec c2 potctl wait selftest-mine-1        # a verified alert for the canary means it works
```
