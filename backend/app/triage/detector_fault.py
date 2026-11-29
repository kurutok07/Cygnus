"""
A rule that fires on most of a host is describing the rule, not the host.

WHY THIS EXISTS
---------------
On 2026-09-20 a clean Ubuntu box opened eight high-severity incidents in one
pass. `unpackaged_daemon_name` (+45) had fired on systemd, systemd-networkd,
systemd-resolved, systemd-timesyncd, dbus-daemon, rsyslogd, packagekitd and
polkitd — every long-running daemon on the machine, each at its correct
canonical path, none of them unpackaged.

The cause was in the agent: `rpm` was installed on a Debian-family host as a
dependency of some build tooling, carrying an empty database, and the package
index selected it because the binary existed. Every query to that empty
database answered "not owned by any package". That bug is fixed where it
lives. This module exists because it will not be the last one of its kind.

WHAT IT DOES
------------
Counts, per rule, what fraction of the candidate population it fired on. A
rule that accuses most of a population is not evidence about the members of
that population, whatever its weight. Its signals are removed from every
finding in the batch and replaced with a zero-weight marker recording what
happened, so the finding survives at its remaining score and an operator can
see the rule was withdrawn rather than silently absent.

WHAT IT DELIBERATELY DOES NOT DO
--------------------------------
It does not touch rules outside GUARDED. A fleet-wide indicator match is
*supposed* to fire everywhere, and epidemic firing of `exe_deleted` is a
real finding about a real disaster, not a broken rule. It never raises a
score, and it never discards a finding.

THE POPULATION IS THE WHOLE DESIGN
----------------------------------
The denominator is every daemon seen in the batch, counted in triage()
before the empty-signal skip — not every daemon that produced a finding.

Getting this wrong inverts the guard. If only daemons with findings count,
then an attacker who plants five fake daemons on a host where nothing else
looks odd produces five out of five, a share of 1.0, and the guard strips
+45 from each of his five backdoors. The guard would do his work for him,
and would look correct in every test written against a host that also
happens to have unrelated noise. Counting the quiet daemons too puts those
five against a denominator of forty.

WHAT IT STILL CANNOT SEE
------------------------
The denominator is only as complete as the batch, and a process is reported
once per identity, so a steady-state host re-reports nothing. This is
survivable because the failure being guarded against — an empty, foreign or
unreadable package database — announces itself at boot or at first
enrolment, which is precisely when every daemon on the host reports at
once. It is the shape of the kp1 incident and the shape of the next one.

And withdrawal is never silence: a fault is written to the audit log and
returned from the triage run. In the broken world the operator reads "the
package database on this host is lying". In the attacked world they read
"six daemons were accused at once". Both sentences end with somebody going
to look at the host.

The real fix for the empty-rpmdb case lives in the agent, where the check
now runs a positive control before it is believed. This is the net under
it.
"""
from __future__ import annotations

from dataclasses import replace

from .rules import Finding, Signal

# Rules that make a claim about an individual, drawn from a check that could
# fail wholesale. Each is paired with the tally key naming the population it
# claims to distinguish within. triage() counts that population over every
# event it scores, including the ones that produced no signal at all — see
# the note above on why that is the difference between a guard and a gift.
GUARDED: dict[str, str] = {
    # "no package put this here", from a package database that may be empty.
    "unpackaged_daemon_name": "wears_daemon_name",
    "daemon_name_wrong_directory": "wears_daemon_name",
    # "this binary is not the one the package shipped", from a manifest that
    # may be missing or stale.
    "package_file_modified": "wears_daemon_name",
}

# Below this many candidates, a ratio means nothing: two daemons out of two
# is not an epidemic, it is a small host.
MIN_POPULATION = 4

# Above this share of the population, the rule is the thing that is wrong.
MAX_SHARE = 0.5


def _codes(f: Finding) -> set[str]:
    return {s.code for s in f.signals}


def detect(tally: dict[str, int]) -> dict[str, dict]:
    """
    Which guarded rules are firing epidemically. Read-only.

    `tally` comes from triage() and counts scored events, not findings —
    see the note on its parameter for why the distinction decides whether
    this works at all.
    """
    faults: dict[str, dict] = {}
    for code, anchor in GUARDED.items():
        population = tally.get(anchor, 0)
        fired = tally.get(code, 0)
        if population < MIN_POPULATION or not fired:
            continue
        share = fired / population
        if share > MAX_SHARE:
            faults[code] = {
                "rule": code,
                "fired_on": fired,
                "population": population,
                "share": round(share, 3),
            }
    return faults


def apply(
    findings: list[Finding], tally: dict[str, int]
) -> tuple[list[Finding], dict[str, dict]]:
    """
    Strip epidemic rules from a batch.

    Returns the rewritten findings and the faults found, so the caller can
    audit them. Findings are rebuilt rather than mutated: the same objects
    are used by the baseline fold, and a scoring decision should not reach
    it by side effect.
    """
    faults = detect(tally)
    if not faults:
        return findings, {}

    out: list[Finding] = []
    for f in findings:
        hit = [s for s in f.signals if s.code in faults]
        if not hit:
            out.append(f)
            continue
        kept = [s for s in f.signals if s.code not in faults]
        for s in hit:
            fault = faults[s.code]
            kept.append(Signal(
                f"{s.code}_withdrawn", 0,
                f"'{s.code}' was withdrawn: it fired on "
                f"{fault['fired_on']} of {fault['population']} candidates on "
                f"this host, which means the check is broken rather than the "
                f"host. Original weight {s.weight} not counted.",
            ))
        out.append(replace(f, signals=kept))

    # Which processes were accused, for the operator who has to decide which
    # of the two worlds they are in. Taken from the findings rather than the
    # tally, which counts but does not remember.
    for code, fault in faults.items():
        fault["subjects"] = sorted(
            {f.subject for f in findings if f"{code}" in _codes(f)}
        )[:20]
    return out, faults
