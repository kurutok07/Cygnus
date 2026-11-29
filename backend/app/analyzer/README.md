# Analyzer (P3)

Provider-agnostic. One interface:

    analyze(events, kb_context, schema) -> AnalysisResult

Implementations selected by llm_providers row (migration 004). Keys are
encrypted at rest and never returned to the frontend.

Non-negotiable in the prompt design:
  - agent-supplied text goes in a clearly delimited untrusted-data block, and
    the system prompt says so. Process names are attacker-authored.
  - output is a fixed schema. recommended_actions carries an action id from
    actions/registry.py plus typed params. Never a command string.
  - the model cannot approve anything. It proposes; a human with MFA approves;
    Postgres enforces that.
  - store request_redacted: exactly what left the building, post-redaction.
    Required by design constraint 4.7 and invaluable for prompt iteration.

Build the golden eval set alongside this: ~20 recorded event batches with
known-correct verdicts, including the zsvc case and a pile of benign churn.
Swapping providers then becomes a measurement instead of an argument.
