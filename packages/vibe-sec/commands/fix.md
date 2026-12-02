---
description: Confidence-routed remediation with destructive-action overrides
---

Read `${CLAUDE_PLUGIN_ROOT}/skills/fix/SKILL.md` and follow its flow.

A bare `/vibe-sec:fix` lists what it would do and changes nothing. Every change
is shown as a diff and applied only after the user says yes to that change.
`git rm --cached` is never run without naming the exact files and getting a
yes, and a dirty working tree is called out before anything is applied.

`/vibe-sec:fix` routes remediation by confidence: ≥0.90 quick fix, 0.70-0.89 stage,
<0.70 inline. Destructive actions (secret rotation, auth-logic changes, RLS edits,
history rewrites) never auto-apply regardless of confidence. Fix engine lands in Phase 3.
