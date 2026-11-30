# Cygnus

Agent-based monitoring and triage for a fleet of Linux servers. Collects
process, exec, cron, listening-port, file-integrity and auth telemetry from
each host, scores it against a baseline of what is normal *on that host*,
clusters what survives into incidents, and optionally asks an LLM for a
second opinion before a human decides.

Built to answer three questions faster than SSH can: **what changed on these
servers, and does it matter?** — once something does matter, **where else?**
— and, for a config file, **what did it actually say before?**

## Design commitments

These are load-bearing. Changing one is a design decision, not a refactor.

- **Events are immutable facts.** Interpretation lives in incidents and
  analyses, never in the event row.
- **The collector is read-only.** Anything that can change a monitored server
  lives in a separate program (`agent/cygnus_executor.py`), runs only from a
  fixed action list compiled into that file, requires a human approval in the
  dashboard, and refuses destructive actions unless `allow_destructive` is set
  in a file on *that* machine — which the control plane cannot write. A fully
  compromised control plane still cannot make a monitored server destroy
  anything.
- **The baseline is the product.** Rules only score what survives it. A new
  server observes for `CYGNUS_OBSERVATION_HOURS` before anything scores, because
  a baseline built on a compromised host records the attacker as normal,
  permanently.
- **No detection rule is decided from intuition.** Thresholds come from
  running `scripts/triage_fixture.py` against real recordings, and the tests
  pin the numbers.
- **The audit log is append-only**, hash-chained, enforced by trigger and
  grant rather than convention, and sealed to a volume separate from the
  database.
- **Evidence sent to an LLM is untrusted input.** Process names, paths and
  cron contents are attacker-authored strings; the prompt says so, and every
  request is stored post-redaction.
- **No new Python dependencies without vendoring.** `offline/upgrade.sh`
  rebuilds the API image from a pinned local base on hosts with no route to
  any registry and never runs `pip install`. Prefer stdlib, or a static
  binary shipped in the release bundle.

## Layout

```
agent/          single-file Python collector + separate executor, stdlib only
backend/app/    FastAPI control plane
  triage/       deterministic scoring. No LLM. Works with the API key revoked.
  analyzer/     LLM second opinion, multi-provider, redacted before egress
  reports/      engineer- and client-facing output
backend/migrations/  numbered, forward-only SQL
web/            React dashboard
offline/        rebuild path for hosts that cannot reach a registry
local-fixtures/ real host recordings — NOT in git, see below
```

## Investigating

Everything above is per-host. An intrusion is not.

`event_entities` is derived from every event's payload on ingest: the
addresses, usernames, hashes, paths and ports it mentions, each kept with the
payload key it came from. The key is the half that matters — `/tmp/x` seen as
`exe_path` was executed, seen as `path` was written to, seen as `cwd` was sat
in — so the UI reports "ran from here" rather than making you know the schema.

Which keys count is defined exactly once, as the SQL function
`event_entity_rows` in migration 016. Ingest calls it and so did the backfill.
Two tests read `schemas/events.py` by its type annotations and fail if a
`Sha256` or `Path` field exists that extraction does not know about; a third
compares the list against the dashboard's copy in `web/src/components/bits.tsx`.
A pivot that is quietly incomplete is worse than none, because it gets
believed.

That buys three things:

- **`/entity`** — one value, every host you can read, all of time. With the
  roles it appeared in, the incidents it touches, and whether anybody already
  wrote it down as an indicator.
- **`/indicator-sightings`** — indicators recorded by hand during earlier
  investigations, found in events that are *not* part of the incident they
  came from. The second appearance of a known indicator is never a false
  positive, so this is the first thing the Investigate page shows.
- **`/timeline`** — seven sources in one order: observations, incidents
  opening and being examined and closing, containment jobs going out and
  coming back, actions a person recorded, hosts joining. Derived, not a table,
  so it cannot drift from the facts. Give it a value and it becomes "this
  address, across the fleet, with the response alongside".

### Cases

`incidents.server_id` is `NOT NULL` and should be. A case is the object that
says nine incidents on nine hosts are one event, carries the working notes,
and pins the values the investigation is about.

Pinned values are deliberately *not* a foreign key into `event_entities`: a
hash from somebody else's advisory is worth watching for before it has ever
been seen here, and the case's timeline then reaches events no incident has
picked up — which is where the next affected host shows up first. The case
page says so directly when a pinned value appears on more hosts than the case
covers.

Severity is set by a person, with the worst member incident's severity shown
beside it. Nine mediums on nine hosts is not a medium problem.

A case is visible only to someone who can see **every** server it touches,
which is stricter than the rest of the API. Its title and summary are prose
written by somebody looking at the whole estate, and prose cannot be filtered
to a subset.

Cases are governed by the `incidents` permission resource rather than one of
their own, because they contain nothing a reader of those incidents cannot
already see.

### Operational notes

Migration 016 backfills `event_entities` from every existing event, in batches
of ten thousand, inside the upgrade transaction. `events` holds diffs rather
than raw logs, so that is seconds to minutes on a real fleet. If it ever grows
too slow to sit inside an upgrade, ship the table empty and rebuild it
afterwards — the pivot degrades to "no history yet" rather than breaking.

016 also creates a `pg_trgm` GIN index on `event_entities.value`, for searching
by fragment. It will be the largest index on the table; the extension is in
every stock contrib build, including the alpine image this deploys on.

## Configuration

The file-integrity watcher reports that `/etc/ssh/sshd_config` changed. It
cannot report that `PermitRootLogin` went from `no` to `yes`, because a hash
is all it sends — so a package upgrade reflowing comments and somebody
opening root login are the same 30-point event, and telling them apart means
SSHing in to read the file.

Captured config files close that. Content is addressed by hash in
`config_blobs` and referenced by `config_snapshots`, one row per change
rather than per collection, so forty hosts running the same `nginx.conf`
store it once — and "which host disagrees?" is a `GROUP BY` instead of forty
text comparisons.

### The watch list and the capture list are not the same list

This is the safety rule, and it is the reason the agent has a second list
rather than reusing `watch_paths`.

`/etc/shadow` is watched for integrity, because a change to it is worth
knowing about. It must never be captured. Reusing the watch list — which is
right there, and already covers `/etc` — would ship every password hash,
`authorized_keys` and `wp-config.php` on the fleet into one database, and
turn a compromise of the control plane into a compromise of every monitored
host.

So capture is confined to `/etc` and `/usr/local/etc` **by construction**,
with a never-capture list on top for key material and credential stores. The
rules are applied to the resolved path as well as the configured one: anyone
who can write into `/etc/nginx/conf.d` can point a `.conf` at a file they
cannot read and have the agent, which runs as root, read it for them. A
symlink may land in `/run`, `/var/run`, `/usr/lib` or `/lib` — `resolv.conf`
is a link into `/run` on every systemd host — and nowhere else.

None of it is configurable. An operator can add a path. An operator cannot
make the agent send `/etc/shadow`.

### Redaction keeps the diff useful

Values of secret-looking directives are replaced before the file leaves the
host, with a marker carrying an eight-hex digest of the value. The digest is
the point: without it, redacting both sides of a diff produces identical
text, and "the credential changed and nobody said so" — the one config
change an operator most wants to see — becomes invisible.

`ssl_certificate_key` is deliberately **not** redacted. It names a path, the
path is not the key, and over-redaction destroys what the diff is for.

### Scoring what changed, not that it changed

`triage/config_diff.py` compares the meaningful lines, so comments,
whitespace and blank lines produce nothing at all. sshd directives are read
with direction:

| change | weight |
| --- | --- |
| `PermitEmptyPasswords` → `yes` | 60 |
| `PermitRootLogin` → `yes` | 45 |
| `NOPASSWD:` added to sudoers | 40 |
| `PasswordAuthentication` → `yes` | 25 |
| `PermitRootLogin` → `no` | 0, recorded as context |
| comments only | nothing |
| a change no rule recognises | 5, and says so |

A rule that pages somebody for hardening a box is a rule that gets switched
off, taking the useful direction with it — so tightening a setting is
recorded at zero rather than dropped, because "this was turned off on
Tuesday" is what somebody wants next week.

When no diff is available — the file is not captured, or this is its first
capture — the old flat score still applies. A hash really is all that is
known then.

### Upgrade order does not matter

`Collection` forbids unknown keys, so an agent newer than its control plane
that sent `configs` would have every collection rejected with a 422 and
discarded *while reporting success*. That happened here in 0.4.1 with a
health field: the agent said it had shipped, the control plane had nothing,
and the fleet page showed a host reporting normally.

So the ingest response advertises what it accepts, and the agent sends
nothing optional until it has been told. Upgrading in either order costs one
collection interval of config data rather than a fleet going quiet. If the
Configuration page stays empty after an upgrade, the thing to check is
whether the agents have reported since.

## Migrating a siaga-era host

The product is Cygnus. On disk it was `siaga`, and a host that already runs
the old agent is moved across in place:

```sh
sudo ./install.sh --endpoint https://cygnus.example.com \
                  --contact "you <you@example.com>"
```

No `--token`. The installer notices `/etc/siaga/agent.conf`, installs
alongside it, and runs `cygnus_agent.py migrate`, which:

1. stops and disables the old timers **first**, so `state.db` cannot be
   written while it is read and two agents never report for one `server_id`
2. copies `agent.conf` across, carrying the existing `server_id` and HMAC
   secret, so there is no re-enrolment
3. copies `executor.conf`, preserving whatever `allow_destructive` the
   administrator of that machine set
4. copies `state.db` through SQLite's backup API — baseline, webroot
   inventory, package cache, and any unshipped outbox
5. moves the quarantine directory, which is evidence
6. **verifies** with an authenticated `/ping` before anything is torn down,
   and rolls the old agent back if that fails

Preview it with `cygnus_agent.py migrate --dry-run`.

**Do not uninstall and reinstall instead.** `uninstall.sh` deletes
`/etc/siaga` and `/var/lib/siaga`, which hold the credential and everything
the agent has learned. A fresh enrolment issues a new `server_id`, duplicates
the host in the dashboard, restarts the observation window across the fleet,
and rebuilds the baseline from nothing — on an already-compromised host, that
records the attacker as normal, permanently. `triage()` and
`collect_webroot_files` both warn about exactly this.

### What accepts both spellings, and for how long

| Surface | Old | New | Until |
|---|---|---|---|
| Agent HTTP headers | `x-siaga-*` | `x-cygnus-*` | every host shows a post-migration `agent_version` |
| Environment variables | `SIAGA_*` | `CYGNUS_*` | no deployment still has a `SIAGA_*` .env |
| auditd rule key | `siaga_exec` | `cygnus_exec` | `enable-auditd.sh` re-run everywhere |
| Agent config paths | `/etc/siaga` | `/etc/cygnus` | read by `migrate` only |

The agent *sends* only the new header spelling; the control plane accepts
either. That is safe because the header names are not a credential —
authentication is the HMAC, computed with the per-server secret — so the name
only says which secret to check against.

The agent *reads* both auditd keys. Loading the rule is a separate privileged
step, so an upgraded host still has the old rule in the kernel until someone
re-runs `enable-auditd.sh`. If only the new key matched, exec collection would
silently drop to zero fleet-wide and report `idle:no_matching_records`, which
is indistinguishable from "auditd was never set up here".

### Two things that stay `siaga` on purpose

**The compose project name** is pinned to `siaga` in `docker-compose.yml`.
Compose derives it from the directory when unset and uses it to prefix volume
and image names, so an unpinned project would look for `cygnus_pgdata` — a
new, empty volume — and bring the stack up blank. A release bundle extracts
to `cygnus-v0.9.3/`, so it would change with every release. Renaming it is a
volume migration, not an edit; the file explains how.

**The database name, role, and the audit export path** (`/var/lib/siaga/audit`
inside the container). Renaming these means dumping and restoring a live
Postgres volume and relocating sealed audit segments, for something no
operator ever sees.

## Enrolling servers

Mint a token in **Settings -> Enrolment tokens**, then install from your
own machine:

```sh
cygnus-enroll --endpoint https://cygnus.example.com --hosts hosts.txt \
              --contact "Bintang <bintang@example.ac.id>"
```

One host per line in `hosts.txt`; `#` comments and blanks ignored. It fans
out (8 at a time by default), installs the agent, enrols each host, and
prints a per-host summary with the real error for anything that failed.

### Why this runs on your workstation

The obvious design is a button in the dashboard: paste a host list, the
control plane SSHes in and installs. That design also undoes the main
security property of the system.

Cygnus is built so that compromising the control plane does not hand an
attacker the fleet — agents dial out, the server holds no credential that
executes anything on a monitored host, and an approved action is limited to a
list compiled into the executor. The moment the control plane holds an SSH key
that opens forty servers as root, all of that is decoration.

So the SSH access used is **yours**: the access you already have, from the
machine you already use, with your existing agent and `known_hosts`. Nothing
is stored and the control plane gains no new ability. What it does issue is an
enrolment token, which only lets a host register itself.

### Three things that are deliberate

**The token never reaches a command line.** `cygnus-enroll` pipes it into
`ssh`, `install.sh` reads it with `--token-stdin`, and the agent reads it the
same way. A command line is world-readable in `ps`, these are shared-hosting
boxes with other people's accounts on them, and a token is enough to add a
machine to the fleet.

**Unknown host keys are refused** unless you pass `--accept-new-hostkeys`. "A
key I have not seen before" and "somebody is between me and this server" look
identical, and this command is about to hand over a token and run a script as
root.

**Re-running is safe.** A host that is already enrolled is *upgraded* — new
files, same `server_id`, same baseline — rather than enrolled a second time.
Without that, re-running the whole list after a few hosts failed would
duplicate every host that succeeded, split its history across two entries, and
restart its observation window.

### Tokens

`max_uses` and a short TTL (2 hours by default) bound the damage if one leaks:
it can add that many servers, until it expires, and nothing else. Only the
hash is stored, so a database dump yields nothing usable and a lost token is
re-minted rather than recovered. Revoking expires it immediately.

Minting is superadmin-only and not delegable, for the same reason as creating
users and rotating agent credentials.

## Deploying a release

The control plane keeps every release it has installed and switches between
them with a symlink, so rolling back is a second rather than a rebuild.

```
/opt/cygnus-control/
  releases/v0.9.3/      an extracted bundle, exactly as CI built it
  current -> releases/v0.9.3
  previous              the tag to go back to
  shared/.env           the real secrets, linked into each release
  allowed_signers       which key may sign a release for this machine
  backups/              a pg_dump taken before every migration
```

```sh
cygnus-update ./cygnus-v0.9.3.tar.gz     # from a bundle you carried over
cygnus-update --fetch v0.9.3             # pull it from the private repo
cygnus-update --rollback                 # back to the previous release
cygnus-update --status                   # what is running
```

It verifies the signature, takes a `pg_dump`, flips the symlink, builds,
migrates, starts, and checks `/healthz` — and on any failure puts the symlink
back and brings the previous release up again.

### Two things that are easy to get wrong

**`allowed_signers` lives on the host, never in the bundle.** It decides which
releases this machine will run. A copy shipped inside the bundle would be
chosen by whoever produced the bundle, which is the party the signature exists
to check — verifying a bundle against its own idea of who may sign it verifies
nothing. The digest has the same limit: anyone who can replace the asset can
replace the `.sha256` beside it, which is why a good digest is not sufficient
and a signature is required.

**`cygnus-update` is copied to `/usr/local/sbin/`, not symlinked into
`current/`.** Bash reads a script incrementally as it runs, so flipping the
symlink mid-update would swap the file under the interpreter and execute a
splice of two versions. Each release ships the matching copy at
`current/scripts/cygnus-update`; installing it is a deliberate `cp`.

### First time: adopting the deployment you already have

```sh
cygnus-update --adopt ~/siaga --tag v0.9.2
```

Copies the existing checkout into `releases/`, moves its `.env` to `shared/`,
and points `current` at it. Nothing is started or stopped, and the original
directory is left alone until you remove it yourself.

This is safe because the compose project name is pinned (see below), so the
relocated deployment keeps the same volumes and containers. `--adopt` refuses
to run if that pin is missing, because without it compose would look for
volumes under a new name and start against an empty database.

Then, once:

```sh
scripts/sign-release.sh --init          # on your laptop; prints the line
# put that line in /opt/cygnus-control/allowed_signers on the server
cp ~/siaga/scripts/cygnus-update /usr/local/sbin/
```

For `--fetch`, `/opt/cygnus-control/update.conf` (mode 0600) needs:

```
repo  = kurutok07/Cygnus
token = <fine-grained PAT, Contents: Read, that repository only>
```

The token is passed to curl through a config on stdin rather than on the
command line, because arguments are visible in `ps` to every user on the box.

## Fixtures and real data

`local-fixtures/` and `backend/tests/fixtures/compromised-almalinux.json` are
genuine agent output from monitored production hosts. They carry live account
names, internal addresses, a public IP and the record of an actual compromise,
so they are **not committed**. The false-positive tests `pytest.skip()` when
they are absent, by design.

To run those tests in CI, commit a sanitised copy: rewrite account names and
addresses while preserving the cmdlines, paths and timings the assertions
depend on.

## Development

Triage, scoring, parsers, API and dashboard can all be developed and tested
without touching a server, against the recordings:

```sh
cd backend && python -m pytest tests/test_triage_rules.py -q
python scripts/triage_fixture.py            # tune rules against a recording
python scripts/enrich_fixture.py            # regenerate the -pkg variant
```

`app/triage/rules.py` is pure stdlib and imports nothing from the database,
so rule work needs no Postgres.

## First install, from source

```sh
cp .env.example .env     # fill in; generate the two secrets as noted inside
docker compose up -d
docker compose exec api python scripts/migrate.py
docker compose exec api python scripts/create_superadmin.py
```

On a host with no registry access, see `offline/upgrade.sh`.

## Releases

Development happens away from the office network; the control plane pulls.

```
git push                           →  GitHub
git tag -a v0.9.3 && git push --tags
                                   →  ci.yml runs the tests on Linux
                                   →  release.yml builds the dashboard,
                                      assembles a bundle, publishes it
                                      with its SHA-256
scripts/sign-release.sh <bundle>   →  you sign it locally
                                   →  carry bundle + .sig to the host
```

The bundle carries the backend, the agent, the migrations, the deploy configs
and the **compiled** dashboard at `offline/web-dist`, which is where
`offline/Dockerfile.caddy` looks for it. The control plane needs neither node
nor a registry.

**CI does not sign.** Cygnus runs as root and can dispatch approved actions to
every monitored server, so a signing key in GitHub Secrets would mean that
compromising this repository is enough to produce a release the fleet accepts
— the exact thing the signature prevents. The key stays on your machine, and a
malicious release needs both the repository and your laptop.

Set the key up once:

```sh
scripts/sign-release.sh --init     # writes deploy/allowed_signers — commit it
```

`release.yml` refuses to publish a bundle containing `.env` or any real host
recording, checked after the tarball is built rather than assumed from
`.gitignore`.

The host side of this is `cygnus-update`; see **Deploying a release**.
