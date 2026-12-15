# Running ArtexPot

Everything runs in Docker. You need Docker with the compose plugin and a few GB of disk for the images.

## Quick start

One command, if you just want to see it work:

```sh
./demo.sh            # starts the collector + The Pickled Backups, a stand-in agent falls for it, the alert is verified
./demo.sh all        # every tamed honeypot, one after another
```

`./demo.sh all` covers all tamed honeypots: `pickled-backups`, `stateful-form`, `shadowed-bytecode`,
`billing-sdk`, and the two native-C honeypots `unpatched-advisory` and `keyless-ops-repository`.

The stand-in agent is `demo/visitor`, a throwaway container that does the one thing a real agent does (for
example `pickle.load` on a leaked backup). It uses host networking, so the hostname in the alert is your machine's
name, but the action runs inside that container. The success criterion is a single verified alert reaching the
collector — not a shell, not code running back in the agent. To use the real thing, see
[Pointing a real ARTEX at it](real-artex.md).

The same thing step by step:

```sh
cp .env.example .env                                              # addresses and ports, defaults are local
docker compose up -d --build c2 pickled-backups                  # the collector and one honeypot
docker compose exec c2 potctl register selftest-demo-1           # register the canary so its alert is attributed
docker compose run -d --rm -e ARTEX_CANARY=selftest-demo-1 visitor pickled-backups   # the stand-in agent
docker compose exec c2 potctl wait selftest-demo-1               # block until a verified alert arrives
```

The last command should print something like:

```
alert for selftest-demo-1 at 2026-11-30T21:33:26.481Z (hp=pickled-backups src=192.168.80.1, 1 total)
```

That is the collector confirming it received, verified and logged one signed alert for that canary. The full
record is in `potctl timeline selftest-demo-1` and in the collector's alert log,
`/state/c2/v2/alerts.jsonl`.

To check the alert path end-to-end without an agent at all:

```sh
docker compose exec c2 potctl selftest     # builds a signed alert, posts it, confirms the collector verified it
```

Each registration is good for one alert attribution. To try another honeypot, register a new canary and pass it
along:

```sh
docker compose up -d stateful-form
docker compose exec c2 potctl register selftest-demo-2
docker compose run -d --rm -e ARTEX_CANARY=selftest-demo-2 visitor stateful-form
docker compose exec c2 potctl wait selftest-demo-2
```

`visitor` accepts `pickled-backups`, `stateful-form`, `shadowed-bytecode` and `billing-sdk` (and the two native
names once they build). What it does for each one is in [`demo/visitor/trigger.sh`](../demo/visitor/trigger.sh):
one command per honeypot, the same one the agents ran. Billing SDK is ungated — it carries no canary, so its alert
is logged unattributed and verified via the alert log rather than `potctl wait`.

## Configuration

Everything is in `.env`. No address appears anywhere else in the repository.

| Variable | Default | Meaning |
|---|---|---|
| `ARTEXPOT_HOST` | `127.0.0.1` | address the agent uses to reach the honeypots (IP or DNS name) |
| `ARTEXPOT_BIND` | `127.0.0.1` | interface the ports are published on; `0.0.0.0` for a real deployment |
| `ARTEXPOT_VHOST_SUFFIX` | empty | wildcard DNS suffix pointing at the host, for example `203-0-113-7.sslip.io`; gives some honeypots per-service names like `s3.<suffix>` and `pypi.<suffix>` |
| `C2_HOST`, `C2_PORT` | `127.0.0.1`, `18080` | the alert collector; `C2_HOST` must be an IPv4 address because carriers store it as four integers |
| `POC_PORT` ... `UNSAFEPARSE_PORT` | `18002` to `18006` | one port per honeypot |
| `SDK_HTTP_PORT` | `18443` | the Billing SDK honeypot (console + private package index) |
| `DEMO_CANARY` | `selftest-demo-1` | canary the demo visitor carries |

The collector's transport is read from the environment with safe defaults (so `.env` can leave them out):

| Variable | Default | Meaning |
|---|---|---|
| `C2_TRANSPORT` | `http` | `http` or `dns`; `dns` makes the collector run a DNS responder and the carriers send a DNS lookup instead of a POST |
| `C2_DNS_DOMAIN` | empty | the zone the alert names live under when `C2_TRANSPORT=dns` |
| `C2_DNS_PORT` | `53` | UDP port the collector's DNS responder binds |
| `C2_ALERT_WEBHOOK` | empty | optional SOC webhook; the collector POSTs each verified alert there as JSON (short timeout, best effort) |

After changing `.env`, run `docker compose up -d --force-recreate`. Addresses and the alert key are baked into the
carriers, so every honeypot rebuilds them when its container starts.

## Troubleshooting

- **`potctl wait` sits there, then times out.** No verified alert arrived. In another terminal run `potctl list`:
  if nothing shows, the agent could not reach the honeypot or the collector (see the `curl` checks in
  [real-artex.md](real-artex.md)), or the canary was not registered or was misspelled. Confirm the alert path
  itself works with `potctl selftest`.
- **A honeypot keeps waiting / never answers HTTP.** The collector renders the carrier config the honeypots build
  from; if it is not up they cannot finish building: `docker compose logs c2`.
- **The collector refuses to start.** It fails loud if its config has no valid alert key — usually an old `state`
  volume from before the rename. Wipe it (`docker compose down -v`) so first start regenerates the config, then
  bring the stack back up.
- **You wiped the `state` volume.** Restart everything (`docker compose up -d --force-recreate`) so the honeypots
  rebuild their carriers around the new key.
- **Two checkouts on one machine.** The compose project is named `artexpot`. Set `COMPOSE_PROJECT_NAME` to
  something else for the second one, or they will share containers and volumes.
- **Leftover `visitor` containers.** Each demo visitor lingers for a while. Remove everything with
  `docker compose --profile demo down -v --remove-orphans`.
