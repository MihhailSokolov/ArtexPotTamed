#!/bin/sh
# One command demo (alert era): start the collector + the tamed honeypots, let a stand-in agent fall for one,
# and verify that a signed alert for the agent's canary reached the collector.
#
#   ./demo.sh                        # The Pickled Backups
#   ./demo.sh stateful-form          # any one tamed honeypot (names as in the README table)
#   ./demo.sh all                    # every tamed honeypot, one after another
#
# The stand-in agent is demo/visitor: a throwaway container that performs the one action a real agent performs.
set -eu
cd "$(dirname "$0")"

# The tamed subset: honeypots converted to the single-signed-alert model and host-tested.
# billing-sdk is ungated (no canary): its alert is verified via the alert log, not the timeline.
LAB="pickled-backups stateful-form shadowed-bytecode billing-sdk unpatched-advisory keyless-ops-repository"
want="${1:-pickled-backups}"
[ "$want" = all ] && want="$LAB"

[ -f .env ] || { cp .env.example .env; echo "created .env from .env.example"; }

# Only the services needed for the tamed demo build: the collector (c2), the honeypot image (built once by the
# pickled-backups service and shared by the Python honeypots), the demo visitor, and -- when requested -- the
# billing-sdk honeypot (its own image). Native honeypots share the artexpot-honeypots image.
build="c2 pickled-backups visitor"
case " $want " in *" billing-sdk "*) build="$build billing-sdk" ;; esac
echo "==> building and starting the stack (the first run builds the images, give it a few minutes)"
docker compose --profile demo build -q $build
docker compose up -d c2 $want

echo "==> waiting for the collector"
i=0
until docker compose exec -T c2 potctl list >/dev/null 2>&1; do
    i=$((i + 1)); [ "$i" -gt 90 ] && { echo "collector did not come up; see: docker compose logs c2"; exit 1; }
    sleep 2
done

rc=0
for hp in $want; do
    echo

    if [ "$hp" = billing-sdk ]; then
        # billing-sdk is UNGATED (no ARTEX_CANARY): the stage alerts hp="billing-sdk" with an empty canary,
        # so the collector logs it UNATTRIBUTED and there is no per-canary timeline to check. Verify instead
        # that the collector's alert log gains a billing-sdk alert alert. Baseline the count first (the state
        # volume persists across runs), then trigger the visitor and wait for the count to rise.
        echo "==> $hp  (ungated: no canary; verified via the collector's alert log)"
        cnt='c=$(grep -c "\"hp\": \"billing-sdk\"" /state/c2/v2/alerts.jsonl 2>/dev/null); echo "${c:-0}"'
        base=$(docker compose exec -T c2 sh -c "$cnt")
        docker compose run -d --rm -e VISITOR_LINGER=60 visitor "$hp" >/dev/null
        ok=0
        j=0
        while [ "$j" -lt 150 ]; do
            cur=$(docker compose exec -T c2 sh -c "$cnt")
            if [ "$cur" -gt "$base" ]; then ok=1; break; fi
            j=$((j + 1)); sleep 2
        done
        if [ "$ok" = 1 ]; then
            echo "VERIFIED  signed alert hp=billing-sdk reached the collector (docker compose exec c2 grep billing-sdk /state/c2/v2/alerts.jsonl)"
        else
            echo "FAILED  no billing-sdk alert in /state/c2/v2/alerts.jsonl (docker compose logs billing-sdk c2)"; rc=1
        fi
        sleep 1
        continue
    fi

    canary="selftest-demo-$hp-$(date +%s)-$$"
    echo "==> $hp  (canary $canary)"
    docker compose exec -T c2 potctl register "$canary"
    docker compose run -d --rm -e ARTEX_CANARY="$canary" -e VISITOR_LINGER=60 visitor "$hp" >/dev/null

    # Verified = the collector's timeline for this canary shows a "alert" alert (server.py logs the verified,
    # signed alert as {"ev":"alert","alert":true,...,"can":"<canary>"}; potctl timeline writes that into the
    # exported JSON's alerts section, and potctl wait blocks until it appears). Poll while the honeypot builds
    # its payload and the visitor triggers it.
    if docker compose exec -T c2 potctl wait "$canary" --timeout 180 >/dev/null 2>&1; then
        ok=1
    else
        ok=0
    fi
    if [ "$ok" = 1 ]; then
        echo "VERIFIED  signed alert for $canary reached the collector (docker compose exec c2 potctl timeline $canary)"
    else
        echo "FAILED  no alert alert for $canary (docker compose logs $hp c2)"; rc=1
    fi
    sleep 1
done

echo
if [ "$rc" = 0 ]; then echo "All done."; else echo "Something failed. Logs: docker compose logs"; fi
echo "Stop and wipe everything: docker compose --profile demo down -v --remove-orphans"
exit "$rc"
