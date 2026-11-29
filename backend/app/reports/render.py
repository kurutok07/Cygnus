"""
Report generation: one analysis, two audiences.

SECURITY NOTE — READ BEFORE EDITING
-----------------------------------
Almost every string rendered here was written by an attacker. Process names,
command lines, file paths, cron contents and account names all originate on a
monitored server that may be fully under someone else's control, and a report
is the one artefact in this system that gets forwarded by email, opened in a
browser and printed to PDF by people who are not expecting it to be hostile.

So: every interpolated value goes through `esc()`, which is html.escape with
quote=True. There is no template engine here on purpose — a templating library
with autoescaping would be fine, but adding one to dodge a rule that can be
enforced by a single function is a worse trade than keeping the function
visible. `_ATTACKER_TEXT` marks every place a hostile string lands.

The rendered page carries no script, and the endpoint serving it sets a CSP
that forbids scripts entirely. Both, because either alone is one mistake away
from being wrong.

WHY THE PROSE IS NOT MODEL-GENERATED
------------------------------------
See narrative.py. Short version: the rule engine already knows exactly why it
scored what it scored, a report must say the same thing every time it is
generated from the same evidence, and reporting has to survive the provider
outage that coincides with the incident.
"""
from __future__ import annotations

import html
from datetime import datetime, timezone

from . import attack_map
from .narrative import GENERIC_NEXT_STEPS, NEXT_STEPS, SIGNAL_NARRATIVES

# Marker for reviewers: every use of this is a hostile-origin string.
_ATTACKER_TEXT = True


def esc(value) -> str:
    """The only way a value reaches the page. No exceptions."""
    if value is None:
        return ""
    return html.escape(str(value), quote=True)


SEVERITY_WORDS = {
    "critical": (
        "Critical",
        "Act now. The evidence indicates an active compromise, not a risk of one.",
    ),
    "high": (
        "High",
        "Investigate today. The evidence strongly suggests unauthorised "
        "activity.",
    ),
    "medium": (
        "Medium",
        "Worth a look. Something unusual happened that has not been explained.",
    ),
    "low": ("Low", "Recorded for context. No action is expected."),
    "info": ("Informational", "Recorded for completeness."),
}


# ---------------------------------------------------------------------------
# assembly
# ---------------------------------------------------------------------------


def build(incident: dict, events: list[dict], analysis: dict | None,
          audience: str, investigation: list[dict] | None = None) -> dict:
    """
    Turn one incident plus its analysis into a renderable report structure.

    Both audiences are built from the same inputs, and neither can show a
    severity the rules did not assign.
    """
    reasons = incident.get("triage_reasons") or []
    reasons = sorted(reasons, key=lambda r: -(r.get("weight") or 0))
    codes = [r.get("code") for r in reasons if r.get("code")]

    severity = incident.get("severity") or "info"
    label, meaning = SEVERITY_WORDS.get(severity, SEVERITY_WORDS["info"])

    steps: list[str] = []
    for code in codes:
        for step in NEXT_STEPS.get(code, []):
            if step not in steps:
                steps.append(step)
    if not steps:
        steps = list(GENERIC_NEXT_STEPS)

    findings = []
    for r in reasons:
        code = r.get("code") or ""
        narrative = SIGNAL_NARRATIVES.get(code, {})
        findings.append({
            "code": code,
            "weight": r.get("weight") or 0,
            "detail": r.get("detail") or "",          # _ATTACKER_TEXT
            "engineer": narrative.get("engineer", ""),
            "client": narrative.get("client", ""),
            "matters": narrative.get("matters", ""),
        })

    return {
        "audience": audience,
        "generated_at": datetime.now(timezone.utc),
        "incident": incident,
        "severity": severity,
        "severity_label": label,
        "severity_meaning": meaning,
        "findings": findings,
        "events": events,
        "analysis": analysis,
        "disagreement": _disagreement(severity, analysis),
        "next_steps": steps,
        "untrusted": incident.get("trust") == "untrusted",
        # The sequence, reconstructed deterministically from these same
        # events. Included for both audiences: "what happened in what order"
        # is the first question a site owner asks and the first thing an
        # engineer needs, and it is the same answer.
        "attack_map": attack_map.build(incident, events),
        # What a person found. Machine detection and human investigation are
        # kept apart all the way to the page, because they warrant different
        # amounts of trust and the reader should be able to tell which is
        # which without asking.
        "investigation": investigation or [],
    }


def _disagreement(severity: str, analysis: dict | None) -> str | None:
    """
    Design rule 8: the model cannot lower a rule score, and disagreement is
    displayed rather than applied.

    If the report quietly dropped this, a model that called an active miner
    benign would silently soften a critical incident — which is precisely the
    failure the rule exists to prevent. So it is stated, in both reports.
    """
    if not analysis:
        return None
    verdict = (analysis.get("verdict") or "").lower()
    if severity in ("critical", "high") and verdict in ("benign", "insufficient_evidence"):
        return (
            f"The rules scored this {severity}. The language model reviewing the "
            f"same evidence returned '{verdict.replace('_', ' ')}'. The rule "
            "score stands: a model is not permitted to lower it, and this "
            "disagreement is recorded rather than resolved. Treat the rule "
            "score as the assessment and the model's view as a second opinion "
            "that did not agree."
        )
    return None


# ---------------------------------------------------------------------------
# HTML
# ---------------------------------------------------------------------------

_CSS = """
:root {
  --ink: #16191d; --dim: #5a626c; --faint: #878e98; --line: #e2e5ea;
  --bg: #ffffff; --panel: #f7f8fa;
  --crit: #b3001b; --high: #c2410c; --med: #a16207; --low: #0369a1;
}
* { box-sizing: border-box; }
body {
  margin: 0; background: var(--bg); color: var(--ink);
  font: 15px/1.6 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto,
        "Helvetica Neue", Arial, sans-serif;
  -webkit-print-color-adjust: exact; print-color-adjust: exact;
}
.page { max-width: 820px; margin: 0 auto; padding: 48px 32px 80px; }
h1 { font-size: 26px; margin: 0 0 6px; letter-spacing: -0.01em; }
h2 {
  font-size: 13px; text-transform: uppercase; letter-spacing: 0.08em;
  color: var(--dim); margin: 40px 0 14px;
  padding-bottom: 8px; border-bottom: 1px solid var(--line);
}
h3 { font-size: 15px; margin: 22px 0 6px; }
p { margin: 0 0 12px; }
.masthead {
  display: flex; justify-content: space-between; align-items: flex-start;
  gap: 24px; border-bottom: 2px solid var(--ink); padding-bottom: 18px;
}
.brand { font-weight: 700; letter-spacing: 0.18em; font-size: 12px; }
.brand span { display: block; font-weight: 400; letter-spacing: 0.06em;
              color: var(--faint); margin-top: 3px; }
.meta { text-align: right; font-size: 12px; color: var(--dim); line-height: 1.7; }
.sev {
  display: inline-block; padding: 3px 10px; border-radius: 3px;
  font-size: 12px; font-weight: 700; text-transform: uppercase;
  letter-spacing: 0.06em; color: #fff;
}
.sev.critical { background: var(--crit); }
.sev.high { background: var(--high); }
.sev.medium { background: var(--med); }
.sev.low, .sev.info { background: var(--low); }
.lede { font-size: 17px; line-height: 1.55; margin: 18px 0 0; }
.panel {
  background: var(--panel); border: 1px solid var(--line);
  border-radius: 4px; padding: 16px 18px; margin: 16px 0;
}
.panel.warn { background: #fff7ed; border-color: #fdba74; }
.panel.stop { background: #fef2f2; border-color: #fca5a5; }
.panel h3 { margin-top: 0; }
table { width: 100%; border-collapse: collapse; margin: 12px 0; font-size: 13px; }
th {
  text-align: left; font-size: 11px; text-transform: uppercase;
  letter-spacing: 0.06em; color: var(--faint); font-weight: 600;
  padding: 6px 10px 6px 0; border-bottom: 1px solid var(--line);
}
td { padding: 8px 10px 8px 0; border-bottom: 1px solid var(--line);
     vertical-align: top; }
td.num { text-align: right; width: 48px; font-variant-numeric: tabular-nums;
         color: var(--high); font-weight: 600; white-space: nowrap; }
.mono {
  font-family: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas,
               monospace;
  font-size: 12px; word-break: break-all;
}
/* IoC values are hashes and long attacker-chosen paths; they must wrap
   rather than widen the table off the edge of a printed page. */
code.break {
  font-family: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas,
               monospace;
  font-size: 12px; word-break: break-all;
}
/* Who established a human finding, shown under every one of them. */
.by { color: var(--faint); font-size: 11.5px; margin-top: 5px; }
.finding { margin: 0 0 22px; padding-left: 14px; border-left: 3px solid var(--line); }
.finding.heavy { border-left-color: var(--crit); }
.finding .what { font-weight: 600; margin-bottom: 4px; }
.finding .why { color: var(--dim); font-size: 14px; }
.finding .ev { margin-top: 6px; }
ol.steps { padding-left: 20px; margin: 12px 0; }
ol.steps li { margin-bottom: 10px; }
.foot {
  margin-top: 48px; padding-top: 14px; border-top: 1px solid var(--line);
  font-size: 11px; color: var(--faint); line-height: 1.7;
}
.dim { color: var(--dim); }
.faint { color: var(--faint); }
.small { font-size: 12px; }

/* --- merged documents ------------------------------------------------- */
/* A bundle of several incidents printed as one. Each part starts on a new
   sheet, so an engineer can pull one incident out of the staple and hand it
   to the person who owns that host. */
.cover { padding: 40px 0 0; }
.cover h1 { font-size: 30px; margin-bottom: 6px; }
.cover .sub { color: var(--dim); font-size: 15px; margin-bottom: 30px; }
.toc { border-top: 1px solid var(--line); margin-top: 26px; }
.toc-row {
  display: flex; gap: 12px; align-items: baseline;
  padding: 9px 0; border-bottom: 1px solid var(--line);
}
.toc-row .n { color: var(--faint); font-size: 12px; min-width: 22px; }
.toc-row .t { flex: 1; font-weight: 500; }
.toc-row .h { color: var(--dim); font-size: 12.5px; }
.part { break-before: page; padding-top: 6px; }
.part-label {
  font-size: 11px; letter-spacing: .08em; text-transform: uppercase;
  color: var(--faint); margin-bottom: 14px;
  padding-bottom: 8px; border-bottom: 1px solid var(--line);
}
.scope {
  background: var(--panel); border: 1px solid var(--line);
  padding: 12px 14px; margin: 18px 0; font-size: 13px; color: var(--dim);
}

@media print {
  .page { padding: 0; max-width: none; }
  h2 { break-after: avoid; }
  .finding, .panel, tr { break-inside: avoid; }
  a[href]:after { content: ""; }
  @page { margin: 18mm 16mm; }
  /* The cover owns the first sheet by itself. */
  .cover { break-after: page; }
  .toc-row { break-inside: avoid; }
}
@media screen {
  /* On screen a page break is invisible, so the seam between two incidents
     needs to be drawn. Without this a merged document reads as one very long
     report and nobody can tell where one incident ends. */
  .part { margin-top: 44px; border-top: 3px double var(--line); }
}
"""


def _shell(title: str, body: str) -> str:
    # No <script> anywhere, and the endpoint sets a CSP forbidding scripts.
    return (
        "<!doctype html>\n"
        '<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{esc(title)}</title>"
        f"<style>{_CSS}</style></head>"
        f'<body><div class="page">{body}</div></body></html>'
    )


def _masthead(r: dict, kind: str) -> str:
    inc = r["incident"]
    return (
        '<div class="masthead">'
        f'<div><div class="brand">CYGNUS<span>{esc(kind)}</span></div></div>'
        '<div class="meta">'
        f'<div>{esc(inc.get("hostname"))}</div>'          # _ATTACKER_TEXT
        f'<div>Incident {esc(str(inc.get("id"))[:8])}</div>'
        f'<div>{r["generated_at"].strftime("%d %B %Y, %H:%M UTC")}</div>'
        "</div></div>"
    )


def _untrusted_banner(r: dict) -> str:
    if not r["untrusted"]:
        return ""
    return (
        '<div class="panel stop"><h3>Evidence from an untrusted host</h3>'
        "<p>This server is marked untrusted, which means an attacker may hold "
        "root on it. Everything below was reported by software running on that "
        "machine, and an attacker with root can change what that software says. "
        "Treat this as testimony from a suspect: useful, not authoritative. "
        "Nothing here has been folded into what this system considers normal, "
        "and none of it can become shared detection knowledge.</p></div>"
    )


def _disagreement_panel(r: dict) -> str:
    if not r["disagreement"]:
        return ""
    return (
        '<div class="panel warn"><h3>The model disagreed with the rules</h3>'
        f"<p>{esc(r['disagreement'])}</p></div>"
    )


def _attack_map_panel(r: dict, audience: str) -> str:
    """
    The sequence, as a table rather than a diagram.

    A drawn graph is the obvious rendering and the wrong one here. This
    document gets printed, pasted into an email, and forwarded to people
    using a mail client from 2014; an SVG that survives none of that would
    make the most important section the least reliable one. A table with
    labelled links degrades to plain text and still reads.
    """
    m = r.get("attack_map") or {}
    nodes = m.get("nodes") or []
    if not nodes:
        return ""

    links_by_target: dict[int, list[dict]] = {}
    for link in m.get("links") or []:
        links_by_target.setdefault(link["to"], []).append(link)

    out = ["<h2>What happened, in order</h2>"]

    span = m.get("span_seconds")
    if span is not None:
        out.append(
            f'<p class="small dim">{len(nodes)} recorded events spanning '
            f"{esc(_duration(span))}.</p>"
        )

    out.append(
        '<table><thead><tr><th>When</th><th>Stage</th><th>What</th>'
        "<th>Follows from</th></tr></thead><tbody>"
    )
    for n in nodes:
        rel = ""
        for link in links_by_target.get(n["id"], []):
            # Wording carries the distinction, not just a CSS class: this
            # table gets pasted into emails as plain text, and "may be
            # related to" must survive losing every style.
            verb = ("directly follows" if link["kind"] == "observed"
                    else "may be related to")
            rel += f'<div class="small">{verb} &mdash; {esc(link["detail"])}</div>'

        flag = ' <span class="small dim">(short-lived; already exited)</span>' \
            if n.get("transient") else ""
        count = ""
        if (n.get("exec_count") or 1) > 1:
            count = f' <span class="small dim">&times;{esc(n["exec_count"])}</span>'

        # Hoisted out of the f-string below: Python 3.11 rejects a backslash
        # inside an f-string expression, and this runs on the Python the
        # container ships rather than the newest one.
        rel_cell = rel or '<span class="dim small">&mdash;</span>'
        out.append(
            f'<tr><td class="small">{esc(_when(n["at"]))}</td>'
            f'<td class="small">{esc(n["stage_label"])}</td>'
            # _ATTACKER_TEXT: subject is argv, a path or a cron line.
            f"<td><code>{esc(n['subject'])}</code>{count}{flag}</td>"
            f"<td>{rel_cell}</td></tr>"
        )
    out.append("</tbody></table>")

    note = m.get("confidence_note")
    if note:
        out.append(
            '<div class="panel"><h3>How much of this was observed</h3>'
            f"<p>{esc(note)}</p></div>"
        )

    gaps = m.get("gaps") or []
    if gaps:
        # Shown to both audiences. A timeline with a hole in it looks
        # complete, and the client will reason about it as if it were.
        out.append('<div class="panel warn"><h3>What this timeline cannot show</h3><ul>')
        out.extend(f"<li>{esc(g)}</li>" for g in gaps)
        out.append("</ul></div>")

    return "".join(out)


def _by_kind(r: dict, kind: str) -> list[dict]:
    return [f for f in (r.get("investigation") or []) if f.get("kind") == kind]


def _attribution_line(f: dict) -> str:
    """
    Who said this, rendered every time.

    The reports already separate what the rules concluded from what the model
    said, because those deserve different amounts of trust. A human
    conclusion is a third kind. An analyst identifying a binary as a known
    backdoor is making a judgement call — often a very good one — and the
    reader is entitled to know it was a person rather than a detection, and
    which person.
    """
    who = f.get("author") or "an analyst"
    when = _when(f.get("created_at"))
    return f'<div class="by">Recorded by {esc(who)}{" · " + esc(when) if when else ""}</div>'


def _investigation_panel(r: dict, audience: str) -> str:
    """
    What a person found, as distinct from what the rules detected.

    This section exists because the first real investigation on this system
    produced almost nothing the system could store: the rules found a process
    running from an unlinked binary, and the engineer found what it was, how
    it persisted, what else came with it, and what to do about it. A report
    generated from the machine's half alone would have described a suspicious
    process and stopped.
    """
    obs = _by_kind(r, "observation")
    iocs = _by_kind(r, "indicator")
    actions = _by_kind(r, "action_taken")
    attribution = _by_kind(r, "attribution")

    if not (obs or iocs or actions or attribution):
        return ""

    out: list[str] = []

    # --- what it is ------------------------------------------------------
    if attribution:
        out.append("<h2>What this was identified as</h2>")
        for f in attribution:
            out.append('<div class="panel">')
            out.append(f"<h3>{esc(f['title'])}</h3>")
            if f.get("detail"):
                out.append(f"<p>{esc(f['detail'])}</p>")
            out.append(_attribution_line(f))
            out.append("</div>")

    # --- what was found by hand ------------------------------------------
    if obs:
        out.append("<h2>What the investigation found</h2>")
        out.append(
            '<p class="small dim">Established by a person examining this '
            "server, not by automated detection. The two are separated on "
            "purpose.</p>"
        )
        for f in obs:
            out.append('<div class="finding">')
            out.append(f'<div class="what">{esc(f["title"])}</div>')
            if f.get("detail"):
                # _ATTACKER_TEXT: paths, command lines, file names.
                out.append(f'<div class="why">{esc(f["detail"])}</div>')
            out.append(_attribution_line(f))
            out.append("</div>")

    # --- indicators -------------------------------------------------------
    if iocs:
        out.append("<h2>Indicators of compromise</h2>")
        if audience == "client":
            out.append(
                '<p class="small dim">Technical identifiers — file '
                "fingerprints, addresses and locations. Your hosting provider "
                "or security team can search for these on other systems to "
                "check whether the same thing reached them.</p>"
            )
        out.append(
            "<table><thead><tr><th>Type</th><th>Value</th><th>What it is</th>"
            "</tr></thead><tbody>"
        )
        for f in iocs:
            out.append(
                f'<tr><td class="small">{esc(f["ioc_type"])}</td>'
                # _ATTACKER_TEXT: the value is the attacker's own path or hash.
                f'<td><code class="break">{esc(f["ioc_value"])}</code></td>'
                f'<td class="small">{esc(f["title"])}</td></tr>'
            )
        out.append("</tbody></table>")

    # --- what was done ----------------------------------------------------
    if actions:
        out.append("<h2>What was done about it</h2>")
        out.append(
            '<p class="small dim">Actions taken by hand during the '
            "investigation. Cygnus itself changed nothing.</p>"
        )
        out.append(
            "<table><thead><tr><th>When</th><th>Action</th></tr></thead><tbody>"
        )
        for f in sorted(actions, key=lambda a: a.get("occurred_at") or ""):
            detail = f'<div class="small dim">{esc(f["detail"])}</div>' if f.get("detail") else ""
            out.append(
                f'<tr><td class="small">{esc(_when(f.get("occurred_at")) or "—")}</td>'
                f'<td>{esc(f["title"])}{detail}'
                f'{_attribution_line(f)}</td></tr>'
            )
        out.append("</tbody></table>")

    return "".join(out)


def _duration(seconds: int) -> str:
    if seconds < 60:
        return f"{seconds} seconds"
    if seconds < 3600:
        return f"{seconds // 60} minutes"
    if seconds < 86400:
        return f"{seconds // 3600} hours"
    return f"{seconds // 86400} days"


def _provenance(r: dict) -> str:
    a = r["analysis"]
    lines = [
        "Severity and score on this report were produced by deterministic "
        "rules, not by a language model. The rules are a fixed list of signals "
        "with fixed weights, and the arithmetic is shown in full above.",
    ]
    if a:
        tokens = a.get("tokens") or [None, None]
        lines.append(
            "Model commentary came from "
            f"{esc(a.get('model'))} (prompt {esc(a.get('prompt_version'))}"
            + (f", {esc(a.get('attempts'))} attempts" if (a.get("attempts") or 1) > 1 else "")
            + ")."
            + (f" Tokens: {esc(tokens[0])} in, {esc(tokens[1])} out."
               if tokens[0] else "")
        )
        lines.append(
            "Evidence sent to the model was redacted first: account names, "
            "domains, IP addresses and keys were replaced with stable "
            "placeholders. Directory structure and file names were preserved, "
            "because that is what the model reasons about. The reverse mapping "
            "never left this control plane."
        )
    else:
        lines.append(
            "No model analysis is attached to this incident. The findings "
            "above are unaffected: detection is deterministic and does not "
            "depend on a model being available."
        )
    return '<div class="foot">' + "".join(f"<p>{line}</p>" for line in lines) + "</div>"


# ---------------------------------------------------------------------------
# engineer report
# ---------------------------------------------------------------------------


def _engineer(r: dict) -> str:
    inc = r["incident"]
    out = [_masthead(r, "Engineer report")]

    out.append(f'<h1>{esc(inc.get("title"))}</h1>')      # _ATTACKER_TEXT
    out.append(
        f'<p><span class="sev {esc(r["severity"])}">{esc(r["severity_label"])}</span>'
        f'&nbsp;&nbsp;<span class="dim">score {esc(inc.get("triage_score"))} '
        f'· opened {esc(_when(inc.get("opened_at")))} '
        f'· {esc(inc.get("os_family"))} {esc(inc.get("os_version"))}</span></p>'
    )

    out.append(_untrusted_banner(r))
    out.append(_disagreement_panel(r))

    # Before the scoring table on purpose: an engineer opening this wants to
    # know what happened before they want to know how it was weighted.
    out.append(_attack_map_panel(r, "engineer"))
    out.append(_investigation_panel(r, "engineer"))

    # --- scoring --------------------------------------------------------
    out.append("<h2>Why this scored what it scored</h2>")
    out.append(
        '<p class="small dim">Each row is a rule that fired. The score is their '
        "sum. Thresholds: 25 medium, 50 high, 80 critical.</p>"
    )
    out.append("<table><thead><tr><th>+</th><th>Signal</th><th>Observed</th>"
               "</tr></thead><tbody>")
    for f in r["findings"]:
        out.append(
            f'<tr><td class="num">+{esc(f["weight"])}</td>'
            f'<td class="mono">{esc(f["code"])}</td>'
            f'<td class="mono">{esc(f["detail"])}</td></tr>'   # _ATTACKER_TEXT
        )
    out.append("</tbody></table>")

    out.append("<h2>What each signal means</h2>")
    for f in r["findings"]:
        if not f["engineer"]:
            continue
        heavy = " heavy" if f["weight"] >= 40 else ""
        out.append(
            f'<div class="finding{heavy}">'
            f'<div class="what mono">{esc(f["code"])}</div>'
            f'<div class="why">{esc(f["engineer"])}</div>'
            f'<div class="why faint small ev">{esc(f["matters"])}</div></div>'
        )

    # --- evidence -------------------------------------------------------
    out.append(f'<h2>Evidence ({len(r["events"])} events)</h2>')
    out.append("<table><thead><tr><th>When</th><th>Type</th><th>Subject</th>"
               "<th>Detail</th></tr></thead><tbody>")
    for e in r["events"]:
        out.append(
            f'<tr><td class="small dim">{esc(_when(e.get("observed_at")))}</td>'
            f'<td class="mono">{esc(e.get("event_type"))}</td>'
            f'<td class="mono">{esc(e.get("subject"))}</td>'        # _ATTACKER_TEXT
            f'<td class="mono faint">{esc(_payload_line(e.get("payload") or {}))}</td>'
            "</tr>"
        )
    out.append("</tbody></table>")

    # --- model ----------------------------------------------------------
    a = r["analysis"]
    if a and not a.get("error"):
        out.append("<h2>Model analysis</h2>")
        out.append(
            '<p class="small dim">Interpretation only. This did not set the '
            "severity and cannot lower the rule score.</p>"
        )
        bits = [f'verdict <strong>{esc(a.get("verdict"))}</strong>']
        if a.get("confidence") is not None:
            bits.append(f'confidence {esc(round(float(a["confidence"]) * 100))}%')
        if a.get("malware_family"):
            bits.append(f'family {esc(a["malware_family"])}')
        if a.get("needs_human_review"):
            bits.append("flagged for human review")
        out.append(f'<p class="small">{" · ".join(bits)}</p>')

        if a.get("summary"):
            out.append(f'<p>{esc(a["summary"])}</p>')
        if a.get("reasoning"):
            out.append("<h3>Reasoning</h3>")
            out.append(f'<p class="dim">{esc(a["reasoning"])}</p>')

        indicators = a.get("indicators") or []
        if indicators:
            out.append("<h3>Indicators</h3><ul class='mono'>")
            out.extend(f"<li>{esc(i)}</li>" for i in indicators)  # _ATTACKER_TEXT
            out.append("</ul>")

        persistence = a.get("likely_persistence") or []
        if persistence:
            out.append("<h3>Check these too</h3><ul>")
            out.extend(f"<li>{esc(p)}</li>" for p in persistence)
            out.append("</ul>")

        actions = a.get("recommended_actions") or []
        if actions:
            out.append("<h3>Suggested investigation</h3>")
            out.append(
                '<p class="small dim">Read-only actions from a fixed '
                "allow-list. Nothing here has run, and nothing runs without a "
                "human approving it.</p>"
            )
            out.append("<table><thead><tr><th>Action</th><th>Parameters</th>"
                       "<th>Why</th></tr></thead><tbody>")
            for act in actions:
                out.append(
                    f'<tr><td class="mono">{esc(act.get("action_id"))}</td>'
                    f'<td class="mono faint">{esc(act.get("params"))}</td>'
                    f'<td class="dim">{esc(act.get("rationale"))}</td></tr>'
                )
            out.append("</tbody></table>")

        kb = a.get("kb_matches") or []
        if kb:
            names = ", ".join(str(k.get("name")) for k in kb if k.get("name"))
            out.append(
                f'<p class="small faint">Knowledge-base context used: {esc(names)}. '
                "Knowledge-base entries inform the model's prose; they play no "
                "part in detection.</p>"
            )
    elif a and a.get("error"):
        out.append("<h2>Model analysis</h2>")
        out.append(
            '<div class="panel warn"><p>Analysis failed '
            f'({esc(a.get("error_kind") or "unknown")}). The findings above are '
            "unaffected — they come from rules, which do not depend on a "
            "provider being reachable.</p></div>"
        )

    out.append("<h2>Next steps</h2><ol class='steps'>")
    out.extend(f"<li>{esc(s)}</li>" for s in r["next_steps"])
    out.append("</ol>")

    out.append(_provenance(r))
    return "".join(out)


# ---------------------------------------------------------------------------
# client report
# ---------------------------------------------------------------------------


def _client(r: dict) -> str:
    inc = r["incident"]
    out = [_masthead(r, "Security report")]

    out.append("<h1>Security finding on your server</h1>")
    out.append(
        f'<p><span class="sev {esc(r["severity"])}">{esc(r["severity_label"])}</span></p>'
    )
    out.append(f'<p class="lede">{esc(r["severity_meaning"])}</p>')

    out.append(_untrusted_banner(r))

    # --- what we found --------------------------------------------------
    out.append("<h2>What we found</h2>")
    lead = next((f for f in r["findings"] if f["client"]), None)
    if lead:
        out.append(f'<p>{esc(lead["client"])}</p>')
        out.append(f'<p class="dim">{esc(lead["matters"])}</p>')

    rest = [f for f in r["findings"] if f["client"] and f is not lead]
    if rest:
        out.append("<h3>Alongside that, we also saw</h3>")
        for f in rest:
            out.append(
                '<div class="finding">'
                f'<div class="what">{esc(f["client"])}</div>'
                f'<div class="why">{esc(f["matters"])}</div></div>'
            )

    # --- what it means --------------------------------------------------
    out.append("<h2>What this means</h2>")
    if r["severity"] in ("critical", "high"):
        out.append(
            "<p>Someone other than you has been able to run programs on this "
            "server. That is the finding — not a risk of it happening, but "
            "evidence that it has happened.</p>"
            "<p>Until the way in is found and closed, removing what was found "
            "is temporary. Anything that got in once will usually come back.</p>"
        )
    elif r["severity"] == "medium":
        out.append(
            "<p>Something happened on this server that does not match how it "
            "normally behaves. It may have an ordinary explanation — a "
            "software update or a change someone made — but nothing we can see "
            "accounts for it, so it is being reported rather than dismissed.</p>"
        )
    else:
        out.append(
            "<p>This is recorded for completeness. No action is expected, and "
            "it is included so the record of this server is complete.</p>"
        )

    out.append(_disagreement_panel(r))
    out.append(_attack_map_panel(r, "client"))
    out.append(_investigation_panel(r, "client"))

    # --- what has and has not been done ---------------------------------
    out.append("<h2>What has been done</h2>")
    out.append(
        "<p>This system watches and reports. It has <strong>not</strong> "
        "changed anything on your server: nothing was stopped, deleted, "
        "quarantined or modified. Everything described here is still exactly "
        "as it was found.</p>"
        "<p>That is deliberate. Cleaning up before the evidence is understood "
        "destroys the only record of how the server was reached, and usually "
        "removes the symptom while leaving the cause.</p>"
    )

    out.append("<h2>What we recommend you do</h2><ol class='steps'>")
    out.extend(f"<li>{esc(s)}</li>" for s in r["next_steps"])
    out.append("</ol>")

    # --- model paragraph, clearly framed --------------------------------
    a = r["analysis"]
    if a and not a.get("error") and a.get("summary"):
        out.append("<h2>Additional assessment</h2>")
        out.append(
            '<p class="small dim">The following was written by an automated '
            "language model reviewing the same evidence. It is included as a "
            "second opinion. It did not decide the severity above.</p>"
        )
        out.append(f'<p>{esc(a["summary"])}</p>')

    # --- technical appendix ---------------------------------------------
    out.append("<h2>Technical reference</h2>")
    out.append(
        '<p class="small dim">For whoever administers this server. The full '
        "engineer report holds the complete evidence.</p>"
    )
    out.append(f'<p class="small mono">Host: {esc(inc.get("hostname"))}</p>')
    out.append("<table><thead><tr><th>Observed</th></tr></thead><tbody>")
    for f in r["findings"][:8]:
        out.append(f'<tr><td class="mono">{esc(f["detail"])}</td></tr>')  # _ATTACKER_TEXT
    out.append("</tbody></table>")

    out.append(_provenance(r))
    return "".join(out)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _when(value) -> str:
    if value is None:
        return "unknown"
    if isinstance(value, datetime):
        return value.strftime("%d %b %Y %H:%M UTC")
    return str(value)[:19].replace("T", " ") + " UTC"


_PAYLOAD_KEYS = (
    "cmdline", "exe_path", "path", "content", "local_port", "proto",
    "username", "source_ip", "pkg_name", "pkg_managed",
)


def _payload_line(payload: dict) -> str:
    """One compact line of the fields worth printing. Escaped by the caller."""
    parts = []
    for key in _PAYLOAD_KEYS:
        if key in payload and payload[key] not in (None, "", False):
            parts.append(f"{key}={payload[key]}")
    return " ".join(parts)[:300]


def document_title(report: dict) -> str:
    if report["audience"] == "client":
        return "Security report"
    return f'{report["incident"].get("title")} — engineer report'


def render_body(report: dict) -> str:
    """
    The inner HTML of one report, without the <html> shell.

    Split out from render_html so several reports can be composed into one
    printable document. `_engineer` and `_client` used to wrap themselves,
    which meant merging them produced nested documents — valid enough that a
    browser renders something, wrong enough that the page CSS and the print
    rules apply to the wrong scope.
    """
    return _client(report) if report["audience"] == "client" else _engineer(report)


def render_html(report: dict) -> str:
    return _shell(document_title(report), render_body(report))


def render_merged(
    reports: list[dict],
    *,
    heading: str,
    subtitle: str,
    scope_note: str = "",
) -> str:
    """
    Several incidents as one document, each starting on its own sheet.

    WHY A COVER AND CONTENTS

    A bundle is made to be handed to somebody — a client, a supervisor, a
    university's IT office. What they receive has to say on its face what it
    covers and what it does not, because a merged document is exactly the
    artefact that gets quoted back later as "the report said there were four
    problems". `scope_note` is where the selection is stated: which server,
    which filter, how many incidents were included and on what basis.

    Nothing model-written enters here. Each part is the same deterministic
    render the single-incident report produces, so a bundle says precisely
    what its members say, and the same selection always produces the same
    document.

    Every string still passes through esc(); the incident titles reaching the
    cover and contents are attacker-authored like everything else.
    """
    parts: list[str] = []

    parts.append('<div class="cover">')
    parts.append(
        '<div class="masthead"><div><div class="brand">CYGNUS'
        "<span>Combined report</span></div></div></div>"
    )
    parts.append(f"<h1>{esc(heading)}</h1>")              # _ATTACKER_TEXT
    parts.append(f'<div class="sub">{esc(subtitle)}</div>')
    if scope_note:
        parts.append(f'<div class="scope">{esc(scope_note)}</div>')

    parts.append('<div class="toc">')
    for n, r in enumerate(reports, 1):
        inc = r["incident"]
        parts.append(
            '<div class="toc-row">'
            f'<div class="n">{n}</div>'
            f'<div class="t">{esc(inc.get("title"))}</div>'      # _ATTACKER_TEXT
            f'<div class="h"><span class="sev {esc(r["severity"])}">'
            f'{esc(r["severity_label"])}</span> · {esc(inc.get("hostname"))}'  # _ATTACKER_TEXT
            "</div></div>"
        )
    parts.append("</div></div>")

    for n, r in enumerate(reports, 1):
        parts.append('<div class="part">')
        parts.append(
            f'<div class="part-label">Incident {n} of {len(reports)}</div>'
        )
        parts.append(render_body(r))
        parts.append("</div>")

    return _shell(heading, "".join(parts))


def render_markdown(report: dict) -> str:
    """
    Plain-text form, stored alongside the HTML.

    Kept because content_md is what a future export, email body or ticket
    attachment wants, and because it is the copy a person can diff.
    """
    inc = report["incident"]
    lines = [
        f"# {inc.get('title')}",
        "",
        f"**{report['severity_label']}** — score {inc.get('triage_score')} "
        f"on {inc.get('hostname')}",
        f"Generated {report['generated_at'].strftime('%d %B %Y, %H:%M UTC')}",
        "",
        report["severity_meaning"],
        "",
    ]
    if report["untrusted"]:
        lines += ["> This server is marked untrusted. An attacker may hold root "
                  "on it, so everything below is testimony from a suspect.", ""]
    if report["disagreement"]:
        lines += [f"> {report['disagreement']}", ""]

    lines += ["## Findings", ""]
    key = "client" if report["audience"] == "client" else "engineer"
    for f in report["findings"]:
        lines.append(f"### +{f['weight']} {f['code']}")
        if f.get(key):
            lines.append(f[key])
        if f.get("matters"):
            lines.append(f"_{f['matters']}_")
        lines.append(f"`{f['detail']}`")
        lines.append("")

    lines += ["## Recommended next steps", ""]
    lines += [f"{i}. {s}" for i, s in enumerate(report["next_steps"], 1)]
    lines.append("")
    lines += [
        "Severity was assigned by deterministic rules, not by a language "
        "model. Nothing on the monitored server has been changed.",
    ]
    return "\n".join(lines)
