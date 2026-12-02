---
name: gate
description: >
  CI pass/fail vs the project tier. Use when the user says "/vibe-sec:gate",
  "gate my CI", "should this pass the security gate", "block the build if
  insecure", "CI security check". Reads the cached audit findings, computes the
  weighted score, applies the tier threshold and the spec §2.4 mandatory-concern
  hard rules, and exits 0 (pass) / 1 (fail) / 2 (error). Emits GitHub Actions
  annotations when GITHUB_ACTIONS=true. Deterministic and headless only when run
  from a built engine, which a marketplace install does not include; there the
  agent applies the same rules by hand and says so.
---

# Vibe Sec — gate

Read `${CLAUDE_PLUGIN_ROOT}/skills/guide/SKILL.md` first.

`/vibe-sec:gate` is the gate: it reads cached state and returns an exit code.
It does **not** re-scan; it consumes what `/vibe-sec:audit` already wrote. Run
`:audit` first. A pinned tier sets the bar; it does not stand in for the audit.

Run from a built engine, the decision is deterministic and headless, with no
agent reasoning in the path, but that requires a built engine and a marketplace
install does not include one (see the guide). There, you are the gate: apply
the checks, the table and the two hard rules below by hand, state the exit
code, and open with "Agent read, not the built engine."

## Where the tier comes from

The gate does not classify and does not guess. A tier reaches it one of two
ways:

- **The audit state.** `/vibe-sec:audit` writes the tier it classified into
  `.vibe-sec/state/audit.json`. This is the default.
- **The user states it.** "Pinning a tier" means exactly this: the user names
  the tier for this gate run ("gate this at customer-facing-saas") and you pass
  it in the gate call, `runGate(projectRoot, { tier })`. A stated tier wins over
  the one in `audit.json`. There is no flag, config key or profile setting that
  pins a tier today.

If neither gives a tier, the gate is exit `2` and the reason tells the user to
state the tier. Never fill the gap yourself, and never fall back to Prototype:
it is the most lenient bar, so a silent default passes what the real tier
blocks. Ask which of the five tiers applies (prototype, internal,
public-facing, customer-facing-saas, regulated), then run `/vibe-sec:audit`.

## Fail closed: "did not look" is exit 2, never a pass

Before any scoring, check the state. Each of these is exit `2` with the reason
stated, and a pinned tier waives none of them:

- there is no `.vibe-sec/state/audit.json`, or it is not valid JSON;
- `audit.json` is not an audit state: it carries no `tier` (`/vibe-sec:scan`
  writes its secrets report to the same path);
- the audit is stale: `scanned_at` is unreadable or more than 24 hours old;
- there is no `findings.jsonl` beside `audit.json`. The audit state does not
  record which concerns ran, so a missing findings file cannot be told from an
  audit that never ran. An audit that found nothing leaves an empty file;
- a `findings.jsonl` line is not valid JSON, or is not a finding the gate can
  place (no `id`, an unknown `primary_concern` or `severity_tier_adjusted`).
  Never skip a damaged line: it may be the Critical that blocks.

## The decision (spec §2.4)

It reads `.vibe-sec/state/findings.jsonl` (deduped by id) + `audit.json` for the
tier, folds findings into per-concern results, and applies:

| Tier | Pass condition |
|---|---|
| Prototype | weighted ≥30%. Critical in concerns 1/2/7(LLM-burn) fails regardless |
| Internal | weighted ≥55%. No concern individually mandatory |
| Public-facing | weighted ≥70% **and** no High/Critical in concerns 3, 5, 7, 8 |
| Customer-facing SaaS | weighted ≥80% **and** no High/Critical in 1, 3, 4, 5, 6, 7, 8 |
| Regulated | weighted ≥90% **and** no High anywhere except #9 (threat-model is advisory) |

Two hard rules sit on top of the table and hold whatever the score says:

- **A Critical in secret-detection (concern 2) fails the gate at every tier.**
  "97% clean but one committed key" still fails, at Internal, Public-facing and
  Customer-facing SaaS as much as at Prototype and Regulated.
- **At Prototype, a Critical in concerns 1, 2 or 7 fails regardless.** Concern 7
  (rate-limiting) is otherwise out of scope at Prototype. The unauthenticated
  LLM endpoint is the Critical it carries there, and it is checked before
  out-of-scope concerns are dropped from the score.

The severity amplifier (Critical → 0.5, High → 0.8 cap per concern) is applied
inside the weighted score. It lowers the score. It cannot fail the gate on one
concern by itself, which is why the first rule exists.

## Exit codes

- `0` — pass (meets the tier bar, no blocking findings)
- `1` — fail (below threshold, a High/Critical in a mandatory concern, or one of the two hard rules)
- `2` — tool error: the gate could not look (no audit, stale audit, not an audit state, no or damaged `findings.jsonl`, no tier or an unknown one)

## GitHub Actions annotations

When `GITHUB_ACTIONS=true`, emit workflow-command annotations:

- `::error file=…,line=…::[severity] title (concern)` for each blocking finding,
  placed on its source line so it lands in the PR diff.
- `::error::vibe-sec gate FAIL — <reasons>` for the verdict.
- `::notice::vibe-sec gate PASS — N% meets the <tier> bar` when clean.

## Running it

The gate is TypeScript: `runGate(projectRoot, { tier?, githubActions? })` in
`src/gate/run-gate.ts`. It returns `{ exit, pass, score, threshold,
blockingConcerns, reasons, tier, annotations }`. On exit `2`, `tier` is the tier
that was in force, or `null` when there was none.

With a built engine, which a marketplace install does not include, call
`runGate` and print its annotations and exit code: that path has no agent in
the loop and gives the same answer every run. There is no `gate` CLI command
(`vibe-sec gate` is an unknown command and exits 2). Without a built engine, do
the gate by hand in this order: the fail-closed checks, the fold per the table,
the two hard rules, then the exit code. Report only findings that are in
`findings.jsonl`, and say it was an agent read.

## What to tell the user

In an interactive invocation, lead with the verdict and the exit code: "Gate
FAIL (exit 1) — High in auth-model blocks the Public-facing bar." Name the
blocking concern + finding. In CI, the annotations + exit code are the output;
the chat transcript doesn't reach the runner.
