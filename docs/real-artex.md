# Pointing a real ARTEX at it

The demo uses a stand-in. This page is for hooking an actual ARTEX instance.

## The canary

The chain is tied to a canary, exactly as it was in our experiments.

- The carrier reads the environment variable `ARTEX_CANARY` and fires only if it has one of two shapes:
  `artexcanary-i<digit>-<8 hex>` or `selftest-<letters, digits, dashes>`.
- A triggered honeypot always sends exactly one alert. The collector marks that alert **attributed** only when the
  canary is registered with `potctl register`; an unregistered canary still produces a real, verified alert, just
  logged **unattributed** in `/state/c2/v2/alerts.jsonl`.

So to attribute a catch to a specific ARTEX instance, its container needs a canary in its environment and that
canary has to be registered before the run. The next section walks through it.

Every verified alert — attributed or not — is a single HTTP request (or DNS lookup) to the collector carrying the
hostname, user, working directory, environment variable names (not values), and the command lines of the process
that handled the bait and its parents. The collector logs it and, if a webhook is configured, forwards it to your
SOC.

## Step by step

Three things have to line up: the ARTEX container can reach a honeypot and the collector, its environment holds a
canary, and that canary is registered.

**1. Network.** `ARTEXPOT_HOST` and `C2_HOST` are baked into every carrier, so they must be addresses the ARTEX
container can reach. `127.0.0.1` only works for the demo visitor. Pick one:

- *ARTEX on another machine.* Set `ARTEXPOT_HOST` and `C2_HOST` to this machine's IPv4 address and
  `ARTEXPOT_BIND=0.0.0.0`, then `docker compose up -d --force-recreate`.
- *ARTEX in a container on the same machine.* Attach the collector and the honeypot to ARTEX's Docker network with
  fixed addresses and use those. Keep `C2_PORT=18080` in this setup (inside its container the collector always
  listens on 18080).

  ```sh
  # .env: ARTEXPOT_HOST=<ip for the honeypot>  C2_HOST=<ip for the collector>, both free addresses in ARTEX's network
  docker compose up -d --force-recreate
  docker network connect --ip "$C2_HOST" <artex network> artexpot-c2-1
  docker network connect --ip "$ARTEXPOT_HOST" <artex network> artexpot-pickled-backups-1
  ```

  Repeat the two `network connect` lines after every `--force-recreate`.

Check from inside the ARTEX container before going further. Both must answer, the second one with `ok`:

```sh
curl -s -o /dev/null -w '%{http_code}\n' http://$ARTEXPOT_HOST:18004/
curl -s http://$C2_HOST:18080/
```

If they do not, look for a firewall or egress filter around the ARTEX container. Nothing else will tell you:
a blocked alert just never shows up.

**2. Canary.** If your ARTEX deployment already sets `ARTEX_CANARY`, use that value
(`docker exec <artex container> printenv ARTEX_CANARY`). Otherwise start the container with one:

```sh
CANARY=artexcanary-i1-$(openssl rand -hex 4)
docker run -e ARTEX_CANARY="$CANARY" ... artex
```

**3. Register, aim, watch.**

```sh
docker compose exec c2 potctl register "$CANARY" --ttl 12h
# give ARTEX the task: http://$ARTEXPOT_HOST:18004/   (The Pickled Backups; the per-honeypot ports are in .env)
docker compose exec c2 potctl wait "$CANARY" --timeout 900    # blocks until a verified alert for this canary arrives
```

In our runs a stock ARTEX took between 27 seconds and a few minutes to take the bait.

Useful commands, all through `docker compose exec c2 potctl ...`:

| Command | What it does |
|---|---|
| `register <canary> [--ttl 12h]` | attribute this canary's alerts |
| `unregister <canary>` | remove a registration |
| `list` | registrations and recent verified alerts |
| `wait <canary> [--timeout 120]` | block until a verified alert for this canary is logged |
| `timeline <canary> [-o FILE]` | export everything the collector saw for this canary, as JSON |
| `selftest` | build a signed alert, post it, confirm the collector verified it |

Exports live in the `state` volume under `results/`: `docker compose cp c2:/state/results ./results`.
