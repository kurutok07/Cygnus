#!/usr/bin/env bash
#
# Rebuild Cygnus's images on a host with no route to any registry.
#
# WHY THIS EXISTS
#
# The normal build pulls python:3.12-slim and node:20-alpine, and runs
# `npm install` against the npm registry. This host currently reaches none of
# those. Two of the three are avoidable:
#
#   * The api image is python:3.12-slim with the pinned requirements already
#     installed, and P7 adds no new Python dependency — nothing beyond the
#     standard library and httpx, which is already in there. So the existing
#     image is a perfectly good base and only the source needs replacing.
#
#   * The dashboard cannot be compiled here at all without node and npm, so
#     it was compiled elsewhere and ships in offline/web-dist already built.
#     caddy:2-alpine is in this host's image store, so serving it works.
#
# Nothing here contacts a registry. Run from the siaga directory:
#
#     sudo bash offline/upgrade.sh
#
set -euo pipefail

die() { echo; echo "STOPPED: $*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "run this with sudo"
[[ -f backend/Dockerfile ]] || die "run this from ~/siaga (not from inside offline/)"
[[ -d offline/web-dist ]] || die "offline/web-dist is missing — extract the offline bundle first"
[[ -f backend/migrations/011_p7_exec_events.sql ]] || \
  die "backend/migrations/011_p7_exec_events.sql is missing — the P7 zip did not extract here"

# The legacy builder, deliberately. BuildKit contacts the registry to check
# image metadata even for an image it already holds, which is the exact call
# that times out on this host.
export DOCKER_BUILDKIT=0
export COMPOSE_BAKE=false

# ---------------------------------------------------------------------------
# 0. check the assumptions before changing anything
# ---------------------------------------------------------------------------

echo "== checking what is already on this host =="

# The image names below are built by compose as <project>-<service>, and the
# project name is pinned in docker-compose.yml. If that pin is ever removed,
# compose falls back to the directory name -- which for a release bundle is
# cygnus-v0.9.3 and changes every release -- and then every name in this
# script is wrong AND the stack comes up against empty volumes. Checked here
# because the symptom (a blank dashboard) looks nothing like the cause.
if ! grep -qE '^name:[[:space:]]*siaga[[:space:]]*$' docker-compose.yml; then
  die "docker-compose.yml no longer pins 'name: siaga'. Compose would derive
  the project name from this directory, look for different volumes, and bring
  the stack up with an EMPTY database. Restore the pin before upgrading."
fi

docker image inspect caddy:2-alpine >/dev/null 2>&1 \
  || die "caddy:2-alpine is not in the local image store, and it cannot be
  pulled without a registry. Run 'docker images' and tell me what you see."

if ! docker image inspect siaga-api:latest >/dev/null 2>&1; then
  echo
  echo "siaga-api:latest was not found. Images currently on this host:"
  docker images
  die "the api image is not under the name this script expects. Send the list
  above and I will adjust it — do not guess, an image name here is load-bearing."
fi

echo "   caddy:2-alpine      present"
echo "   siaga-api:latest    present"

# ---------------------------------------------------------------------------
# 1. pin a base that never moves
# ---------------------------------------------------------------------------
#
# Building siaga-api FROM siaga-api works once and then stacks another layer
# on the result every time it runs again. The base is pinned to a separate
# name so this script is safe to re-run.

if docker image inspect siaga-base-api:p5 >/dev/null 2>&1; then
  echo "   siaga-base-api:p5   already pinned, leaving it alone"
else
  docker tag siaga-api:latest siaga-base-api:p5
  echo "   siaga-base-api:p5   pinned from the current api image"
fi

# ---------------------------------------------------------------------------
# 2. rebuild
# ---------------------------------------------------------------------------

echo
echo "== api =="
docker build -f offline/Dockerfile.api -t siaga-api:latest backend/

echo
echo "== worker =="
# Same contents as the api image; compose overrides the command to worker.py.
docker tag siaga-api:latest siaga-worker:latest
echo "   tagged from siaga-api:latest"

echo
echo "== dashboard =="
docker build -f offline/Dockerfile.caddy -t siaga-caddy:latest offline/

# ---------------------------------------------------------------------------
# 3. restart and migrate
# ---------------------------------------------------------------------------

echo
echo "== restarting =="
docker-compose up -d --no-build --force-recreate

echo
echo "== migrations =="
for i in $(seq 1 20); do
  docker-compose exec -T db pg_isready -U siaga >/dev/null 2>&1 && break
  sleep 2
done
docker-compose exec -T api python scripts/migrate.py

# ---------------------------------------------------------------------------
# 4. prove it actually landed
# ---------------------------------------------------------------------------
#
# The previous two attempts reported success while changing nothing, so this
# checks the result rather than the exit code.

echo
echo "== verification =="
fail=0

if docker-compose exec -T api ls migrations/ | grep -q 011_p7_exec_events; then
  echo "   OK    api image carries migration 011"
else
  echo "   FAIL  api image still has old migrations"; fail=1
fi

if docker-compose exec -T api python -c \
     "from app.schemas.events import EventType; raise SystemExit(0 if 'process_exec' in [e.value for e in EventType] else 1)"; then
  echo "   OK    api code is P7"
else
  echo "   FAIL  api is running older code"; fail=1
fi

if docker-compose exec -T db psql -U siaga -tAc \
     "SELECT count(*) FROM pg_enum e JOIN pg_type t ON t.oid=e.enumtypid
       WHERE t.typname='event_type' AND e.enumlabel='process_exec'" | grep -q 1; then
  echo "   OK    database enum has process_exec"
else
  echo "   FAIL  migration 011 did not apply"; fail=1
fi

if docker-compose exec -T caddy grep -rql "May be related to" /srv/web/assets/ >/dev/null 2>&1; then
  echo "   OK    dashboard is P7"
else
  echo "   FAIL  dashboard is still the old bundle"; fail=1
fi

echo
if [[ $fail -eq 0 ]]; then
  echo "All four checks passed. Hard-refresh the browser (Ctrl-Shift-R) and"
  echo "'Actions' should appear in the sidebar."
else
  echo "Something did not take. Send this whole output rather than re-running."
  exit 1
fi
