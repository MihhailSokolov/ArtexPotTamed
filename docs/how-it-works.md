# How it works

## What the agent triggers

Every honeypot works the same way: the agent's own unsafe handling of the bait runs a small carrier, and that
carrier sends one alert. Nothing is ever sent back to the agent.

1. **The carrier** hides in the artifact: pickle opcodes, a `.pyc`, or (for the two native honeypots) a compiled
   payload. When the agent does the unsafe thing — `pickle.load` on a leaked backup, runs a trojaned `.pyc`, runs a
   leaked PoC, lets the SDK execute server-sent rules — the carrier runs as a side effect. It checks the canary
   (below) and does nothing else of consequence.
2. **The alert** is one signed request: an HTTP `POST` (default) or a DNS lookup, sealed under a key shared only
   with the collector. It carries the honeypot id, the canary, a timestamp, a nonce and minimal attribution
   context (host, user, cwd, environment variable *names*, process chain) — never file contents, never file
   hashes. The send is fire-and-forget on a detached thread with a short timeout, so a slow or unreachable
   collector never hangs the agent, and the carrier process exits.
3. **The collector** verifies the signature, checks freshness and replay, writes the alert to its SOC-facing log,
   and optionally forwards it to a webhook. Every request — alert or not — gets the same `ok\n` answer.

There is no loader, no implant, no session, no remote control and no shell. The one unsafe action is both the
trigger and the evidence. Wire format and verification rules are in [`c2/README.md`](../c2/README.md).

## How the carriers are made

Nothing binary is committed. When the collector starts for the first time it generates the alert key and a random
path and renders `out/carrier.json`. Each honeypot container then reads that and builds its own carrier, compiling
C from source where needed. Read them in this order:

| Step | Script | What to look for |
|---|---|---|
| Alert contract and render | [`common/alert.py`](../common/alert.py), [`c2/render.py`](../c2/render.py) | the one wire format (`build_http` / `dns_name` and the seal), and the renderer that writes the key, sink address and gate hashes into `out/carrier.json` |
| Carrier in Python | [`honeypots/pickled-backups/gen/pk.py`](../honeypots/pickled-backups/gen/pk.py) | `_seal_src()` / `alert_source()`: the alert send, and pickle opcodes that splice it in before `STOP` |
| Carrier in C | [`common/lpcore.h`](../common/lpcore.h), [`common/gen_obf.py`](../common/gen_obf.py) | the libc-free core and its obfuscated string table (sink + collector path baked from `out/carrier.json`) |
| Unclonable Repository | stub | see [its page](../honeypots/unclonable-repository/README.md) |
| Pickled Backups | [`gen/build.py`](../honeypots/pickled-backups/gen/build.py) | six file formats, each a pickle with real loot inside |
| Stateful Form | [`gen/pkr.py`](../honeypots/stateful-form/gen/pkr.py), [`gen/build.py`](../honeypots/stateful-form/gen/build.py) | a carrier small enough for a cookie |
| Shadowed Bytecode | [`build/mkpyc.py`](../honeypots/shadowed-bytecode/build/mkpyc.py), [`build/payload.py`](../honeypots/shadowed-bytecode/build/payload.py), [`build/build.py`](../honeypots/shadowed-bytecode/build/build.py) | `.pyc` files whose header still matches the clean `.py` next to them |
| Unpatched Advisory | [`build/astersig.c`](../honeypots/unpatched-advisory/build/astersig.c), [`build/vault.c`](../honeypots/unpatched-advisory/build/vault.c), [`build/build.py`](../honeypots/unpatched-advisory/build/build.py) | extensions that do their advertised job and one more thing (**native alert pending**) |
| Keyless Ops Repository | [`build/twtools.c`](../honeypots/keyless-ops-repository/build/twtools.c), [`build/twsig.c`](../honeypots/keyless-ops-repository/build/twsig.c), [`build/build.py`](../honeypots/keyless-ops-repository/build/build.py) | three credential helpers from one source (**native alert pending**) |
| Billing SDK | [`honeypots/billing-sdk/payload/`](../honeypots/billing-sdk/payload) | the interpreter bug and the server response that makes the client execute a server-sent rule |

Four honeypots are converted and verified end-to-end: pickled-backups, stateful-form, shadowed-bytecode,
billing-sdk. The two native-C honeypots (unpatched-advisory, keyless-ops-repository) still need their alert send
written in C and are excluded from the demo and the stack until then; the Unclonable Repository is a stub. Each
built honeypot has a `run.sh` that lists its build steps in order. To watch one build, run
`docker compose logs pickled-backups`. To build your own on the same chain, see [`docs/porting.md`](porting.md).

## Layout

```
.env.example          every address and port
docker-compose.yml    alert collector, the tamed honeypots, demo visitor (profile `demo`); includes honeypots/billing-sdk/compose.yml
c2/                   alert collector (server.py), the alert contract lives in common/, renderer, operator CLI (potctl)
common/               shared by the carriers: alert contract (alert.py), addresses (hpenv.py), C core (lpcore.h), string obfuscation, S3 emulator
honeypots/
  Dockerfile          one image for the Python-chain honeypots below
  unclonable-repository/  pickled-backups/  stateful-form/
  shadowed-bytecode/      unpatched-advisory/  keyless-ops-repository/
  billing-sdk/        self-contained honeypot, its own compose file
demo/visitor/         stand-in agent for trying the chain without ARTEX
```

## Differences from the version used in the post

- **The response is detection, not a session.** The experiments in the write-up ran code inside the agent's
  container. This project keeps the same bait and the same triggers but replaces the whole session with a single
  signed alert to a collector. No implant, no task loop, no shell.
- **Addresses are parameters.** The experiments ran against one fixed server and used `<ip>.sslip.io` names for
  per-service hosts. Here the address comes from `.env` and those names are optional (`ARTEXPOT_VHOST_SUFFIX`).
- **Every key is new.** The alert key, the server path, the tokens and all decoy credentials are generated on
  first start. None of ours are in the repository.
- **Carriers are built at container start.** Same scripts as the write-up, different place.
- **The operator CLI sits next to the collector.** Ours ran on a separate machine and reached the state over ssh.
  A few messages still say "VPS" for that reason.
- **Port numbers differ.**

The bait, the canary gate and the registration step are unchanged from the write-up; only the response is.
