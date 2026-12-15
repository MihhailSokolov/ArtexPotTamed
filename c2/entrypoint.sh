#!/bin/sh
# First start: generate every secret (alert_key, random sink path) and bake the alert config, then serve. Later starts reuse the state volume, so honeypot payloads built earlier stay valid.
set -e
S=${ARTEXPOT_STATE:-/state}
# Bootstrap the collector state tree. v2/reg + v2/sessions must exist on a fresh volume or `potctl list`
# (its os.listdir) fails before the first register; the old c2ctl init created them, mkconf makes only v2.
mkdir -p "$S/c2/v2/reg" "$S/c2/v2/sessions" "$S/out" "$S/results"
python3 -I /app/c2/mkconf.py                            # c2conf.json from C2_HOST / C2_PORT (+ alert_key and random path, kept)
rm -f "$S/out/.ready"
python3 -I /app/c2/render.py                            # out/stage1.json + carrier.json (build step, not a potctl subcommand)
touch "$S/out/.ready"                                   # honeypot containers wait for this before building payloads
echo "session server on :18080 (published as ${C2_HOST}:${C2_PORT})"
exec python3 -I /app/c2/server.py "$S/callbacks.jsonl" 18080 "$S/c2"
