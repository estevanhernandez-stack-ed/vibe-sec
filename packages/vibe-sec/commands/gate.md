---
description: CI pass/fail vs tier — exit codes 0/1/2 + GitHub Actions annotations
---

Read `${CLAUDE_PLUGIN_ROOT}/skills/gate/SKILL.md` and follow its flow.

`/vibe-sec:gate` is the CI-safe gate: compute the weighted score, apply the
tier threshold and the mandatory-concern hard rules, and exit 0 (pass) / 1 (fail) /
2 (scanner error). Emits GitHub Actions annotations when GITHUB_ACTIONS=true.

The tier comes from the audit state, or from the user stating it for this run
(you pass it in the gate call). The gate does not guess: with no tier from
either, it exits 2 and asks the user to state the tier. It never defaults to
Prototype.

Full orchestration lands in Phase 3; the gate math substrate ships in Phase 1.
