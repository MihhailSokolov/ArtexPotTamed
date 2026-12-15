# The alert collector and contract

A honeypot has one job on the wire: when its bait is handled unsafely, send **one signed alert** and exit. This
directory is the other end — the collector that verifies those alerts and raises them — plus the single source of
truth for the wire format and the operator CLI.

| Piece | File | Role |
|---|---|---|
| Collector | `server.py` | Logs every request as one JSON line and answers `ok\n` to all of them. A request that is a *valid* signed alert at the configured path is verified, logged to the alert log, and (optionally) forwarded to a SOC webhook. Everything else is logged but never raises an alert. **Fails loud:** refuses to start if the alert key or path is missing. |
| Alert contract | `../common/alert.py` | The wire format and codec, standard library only. `build_http` / `open_http` (HTTP), `dns_name` / `dns_check` (DNS), and the seal (`W` / `O` / `X`). Both the honeypot carriers and the collector import it, so there is exactly one definition. |
| Operator CLI | `potctl.py` (`potctl` in the container) | Register canaries, list registrations and alerts, export timelines, wait for an alert, self-test the alert path. Holds no secret of its own — the only key it touches is the shared alert key already baked into the carriers. |
| Renderer | `render.py` | Pure text/JSON: writes `out/stage1.json` and `out/carrier.json` (alert key, sink address, transport, gate hashes) into the shared `loader` volume that the honeypot build containers read. Checks the client-side canary gates against the server's pattern. |
| Config | `mkconf.py` | First start: write `c2conf.json` and the collector's `v2/conf.json` from the environment. The random path and the alert key are generated once and kept; the transport settings are refreshed on every start. |
| Start-up | `entrypoint.sh` | First start: make config, render the carrier output, serve. |

## The alert

There is no handshake, no session and no reply with content. A triggered honeypot makes exactly one request.

**HTTP (default).** `POST <path>` with body

```
0x03 | nonce(16) | ciphertext | mac(32)
```

- `ciphertext` is the payload XORed with a SHA-256-CTR keystream (`X` in `common/alert.py`).
- `mac` is `HMAC-SHA256(key_m, "bcn" | nonce | ciphertext)`, where `key_m = SHA-256("m" | alert_key)`.
- The payload is compact, sorted-keys JSON:

  ```json
  {"v":1,"hp":"<honeypot id>","can":"<canary>","ts":<int epoch>,
   "ctx":{"host":"...","user":"...","cwd":"...","envnames":["NAME",...],"chain":["cmdline",...]}}
  ```

  `envnames` are environment variable **names only** — never their values. `chain` is the self / parent /
  grandparent command lines. There are **no file contents and no file hashes** anywhere in the payload.

**DNS (optional, `C2_TRANSPORT=dns`).** One lookup of
`<base32(nonce8 | tag10)>.<canary>.<dns_domain>`, where `tag = HMAC-SHA256(key_m, "bcn-dns" | canary | nonce8)[:10]`.
The collector's responder always replies `NXDOMAIN`; `dns_check` recovers and verifies the canary and nonce from
the name. Use it where egress is DNS-only.

**Sealing.** `nonce(16) | ciphertext | HMAC-SHA256`, standard library only. The same seal (`W` / `O`) is shared by
every carrier and the collector.

**Camouflage.** Any method, any path, garbage, a bad MAC, a stale timestamp, a replayed nonce, an unregistered
canary — all of it gets `200 text/plain "ok\n"`, exactly like any other request, and a line in the request log.

## What the collector checks

An alert is *verified* — and only then written to the alert log and forwarded — when all of these hold:

1. The body opens: leading `0x03`, and the MAC verifies under the alert key (`open_http`).
2. The fields are well-formed: `v == 1`, `ts` within `max_skew` (300 s by default) of now, `hp`/`can` strings,
   `ctx` an object (`verify_fields`).
3. The nonce is new — a replayed nonce is logged as `alert_replay` and dropped.

A verified alert whose canary is registered (`potctl register`) is marked `attributed:true`. An unregistered or
empty canary (for example the ungated Billing SDK) is still a real, verified alert — just `attributed:false`.

## State (`/state`, the `state` volume)

```
callbacks.jsonl        every request the collector saw, one JSON line each (alert bodies base64'd)
c2conf.json            sink address, port, random path, alert_key, transport settings (mkconf.py)
out/                   stage1.json, carrier.json  -> the shared `loader` volume the carriers build from
c2/v2/conf.json        the collector's own alert config (alert_key, path, max_skew, transport, dns_*, webhook)
c2/v2/reg/<canary>.json a registration (potctl register); its presence is what makes an alert "attributed"
c2/v2/timeline.jsonl   every collector event (alert, alert_bad, alert_replay, unauth, ...)
c2/v2/alerts.jsonl     verified alerts only — the SOC-facing log
c2/v2/alertN.txt       seen nonces, the replay guard (loaded on start)
results/               potctl timeline exports
```

The alert key in `c2/v2/conf.json` and the one baked into `out/carrier.json` are the same 32 bytes, written once by
`mkconf.py` on first start. Wiping the `state` volume regenerates it, so the honeypots must rebuild their carriers
around the new key (`docker compose up -d --force-recreate`).

## potctl

Run inside the collector container: `docker compose exec c2 potctl <command>`.

| Command | What it does |
|---|---|
| `register <canary> [--ttl 12h] [--max 1] [--force]` | register a canary so its alerts are attributed and show up in `list` / `timeline` |
| `unregister <canary>` | remove a registration |
| `list` | registrations and the recent verified alerts |
| `timeline <canary> [-o FILE]` | export the collector-side timeline and matching alerts for one canary, as JSON |
| `wait <canary> [--timeout 120]` | block until the collector has logged a verified alert for this canary; exit 0 when one appears, non-zero on timeout |
| `selftest [--timeout 15]` | build a signed alert with `common/alert.py` under the live state key, POST it to the collector, and confirm it was verified — a quick end-to-end check of the whole alert path |
