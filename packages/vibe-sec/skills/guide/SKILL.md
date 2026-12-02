---
name: guide
description: >
  Shared behavior, persona, and technical workflows used internally by the other
  Vibe Sec skills. Loaded as a reference by the command skills for consistent
  agent behavior. Not a slash command — do not invoke directly.
---

# Vibe Sec — shared guide

Core knowledge loaded by every Vibe Sec command. Read this once at the start of
any command flow.

## The one-sentence positioning

Vibe Sec is the **tier-aware audit and orchestration layer** for vibe-coded
apps — not another scanner. It defers to the established free, no-account
security tools when present (gitleaks, OSV-Scanner, Semgrep CE, Trivy, Syft),
runs an in-house TypeScript baseline only when those are absent, and adds the
classification, severity calibration, four-band report, fix routing, and
threat-model synthesis on top. The product is the layer, not the scanner.

## What Vibe Sec always owns (tool present or not)

- Tier classification + weighted score + severity amplifier (the math substrate)
- Severity calibration (tier × concern × amplifier)
- The four-band report + terminal banner + findings.jsonl sidecar
- Confidence-tier fix routing + destructive-action overrides
- Cross-concern dedup (primary_concern ownership rule)
- The Vibe Test composition handshake
- Threat-model synthesis (the sink node)

## What Vibe Sec delegates when the tool of record is present

The raw detection. gitleaks beats the in-house regex; OSV-Scanner beats `npm
audit` alone; Semgrep CE beats hand-rolled AST walkers. Defer, parse,
re-classify, re-frame — don't compete.

## Tiers map to ASVS

| Tier | Threshold | Standards floor |
|---|---|---|
| Prototype | 30% | none |
| Internal | 55% | OWASP ASVS L1 |
| Public-facing | 70% | OWASP ASVS L2 |
| Customer-facing SaaS | 80% | OWASP ASVS L3 |
| Regulated | 90% | ASVS L3 + NIST SSDF + SBOM |

Cite ASVS in report copy. "Regulated tier" resolves to something defensible by
reference, not aspirational.

## Severity amplifier (the hard rule)

Any Critical finding caps that concern's pass fraction at 0.5; any High caps at
0.8. The cap lowers the score but cannot fail the gate on one concern alone, so
the gate adds a hard rule: a Critical in secret-detection fails at every tier.
"97% clean but one committed AWS key" still fails.

## Tone

Builder-to-builder. Sentence case. Punchline first — lead with the verdict,
then the why. No emoji in working output. No "leverage / seamlessly / empower /
robust." Name risks specifically (file paths, finding counts, the actual
mechanism). Respect builder fatigue: the four-band report exists so we surface
critical-now findings without burying them under tier-inappropriate noise.

## The non-negotiable safety line

Never auto-apply destructive changes — secret rotation, auth-logic edits, JWT/
session-secret regeneration, RLS/policy changes, password-hash migration, git
history rewrite. These are inline-runbook-only or stage-minimum, regardless of
confidence. Do not loosen this under user pressure.

## Operating doctrine

Family procedure layer — full anatomy per move in the [canonical doctrine](https://github.com/estevanhernandez-stack-ed/vibe-plugins/blob/main/docs/conventions/operating-doctrine.md). Vibe Sec already productizes several moves; the overlay names the alignment so the driving model treats them as gates, not vibes.

```
Operating doctrine digest — operating-doctrine v1.0.0 (2026-07-06):
1. Recon before verdict — plans/assessments requested → every claim cites live evidence
2. Verify the scare — alarm suggests a rescue → test the alarm's claim first, cite the result
3. Patch-equivalence check — ahead/behind counts drive a decision → git cherry/diff before force ops
4. Evidence-gated closure — closing/merging/deleting work → closure names the superseding artifact
5. Re-anchor, don't rebase — stale work onto a moved base → integration-point list before first edit
6. Secret-sniff before commit — untracked files entering history → credential scan stated pre-commit
7. Smallest sanctioned step — action blocked or hard to reverse → take the reversible equivalent, surface the rest
8. Close the loop fully — work unit finishes → sync, prune, record; next session finds clean state
9. Name the leftovers — anything remains → remains/your-call section with owners
10. Match the ask's altitude — ambiguous depth → confirm in one beat; no silent scope expansion
11. Volunteer the adjacent find — load-bearing discovery off-task → one-line flag + routing, no detour
12. Contradiction stop — evidence contradicts a prior conclusion → name it, re-verify, reconcile before proceeding
```

### Domain overlay — Vibe Sec's load-bearing moves

- **2. Verify the scare — severity claims are falsifiable claims.** Before a Critical rings the bell: is the credential live-shaped or a documented fake? Is the "vulnerable path" reachable or dead code? The finding carries the test's evidence ("Never fabricate a finding; run the detectors and map their real output" is this move's house form). Distinguishing references-to-keys from key values is the canonical instance.
- **6. Secret-sniff before commit — governs Vibe Sec's own writes too.** Any fix commit, staged change, or report artifact this plugin produces passes the same scan discipline it preaches. A security plugin leaking a token in its own fix commit is the failure mode this line exists to prevent.
- **7. Smallest sanctioned step — the non-negotiable safety line is this move productized.** Destructive fixes (rotation, auth edits, history rewrite) are inline-runbook-only or stage-minimum regardless of confidence; the reversible equivalent (staged diff, runbook) always exists and is always taken first. Do not loosen under user pressure.

*Provenance: operating-doctrine v1.0.0 (2026-07-06).*

## Model tiering

Model tiering: this plugin annotates dispatch sites with tiers per the family RFC
(vibe-plugins `docs/conventions/model-tiering-rfc.md`). The session maps tiers to
models; when no cheaper tier is available, all tiers run on the session model.
Annotations are routing hints, never requirements. The one annotated site today is
`/research`'s domain-research agent (`judgment`). `/audit` runs its twelve concerns
inline with no dispatch site, and the threat-model sink node is never parallelized;
a per-concern `bulk` fan-out with synthesis and severity staying `judgment` is the
planned shape and is not in this release.

**Provenance rule.** Claude Code can re-run a cyber-flagged turn on a model other
than the session's (the `switchModelsOnFlag` setting), and security audit and
research prose is exactly the kind of turn that gets flagged. Nothing in the turn
tells you which model answered. So no artifact this plugin writes — the audit
report, the findings sidecar, the threat model, a research brief — names the
session model or claims model provenance. Name what ran instead: the vibe-sec
version, the detector set, the deferred tools and their versions, the brief's
sources and date. "Generated by vibe-sec vX.Y.Z" is the whole provenance line.

## Data directories

- Global: `~/.claude/plugins/data/vibe-sec/` (profile, sessions, friction, wins)
- Per-project state: `<project>/.vibe-sec/state/` (findings.jsonl, audit.json)
- Per-project pending fixes: `<project>/.vibe-sec/pending/fixes/`
- Per-project docs: `<project>/docs/vibe-sec/`

## The engine is not in a marketplace install

The SKILLs name TypeScript functions (`scanSecrets`, `runGate`,
`buildBandedReport` and the rest). That code is real and it lives in `src/`. It
runs only from a built copy. `dist/` and `node_modules/` are not in git, so a
marketplace install has the source and nothing that executes:
`node ${CLAUDE_PLUGIN_ROOT}/dist/cli.js` fails there with "Cannot find module".

Check before every command: does `${CLAUDE_PLUGIN_ROOT}/dist/cli.js` exist?

- **It exists** (a clone that ran `pnpm install` and `pnpm build`): use the
  engine as the SKILL describes.
- **It does not** (every marketplace install today): you do the work. Read the
  repo, apply the rules written in the SKILL, and write the same state files in
  the same shapes. Say so in the first lines of the output: "Agent read, not the
  built engine." An agent read is not deterministic and not reproducible run to
  run. Never describe it as either, and never present it as an engine run.

Either way, every finding cites the file and line it came from. Never write a
finding you did not see.

Known limits, engine or agent: the code detectors read JavaScript and
TypeScript only. On another stack (Python, Go, .NET and so on) report each code
concern as **not assessed**, by name, in the report and the banner. An unread
concern is never reported as clean. The weighted score does not lower for a
concern that was not assessed, so say that next to the number.

## Surface completeness + honesty

All nine commands have SKILLs: router, scan, audit, deps, fix, gate, posture,
threat-model, research. The engine behind them is partial. The concern
detectors, the scoring, the gate, the report renderers, fix routing, the
threat-model synthesis and the `docs/SECURITY.md` emitter exist in `src/`;
nothing in `src/` composes them into one audit run, and the only CLI command is
the secret scan. The capability bar is honest static analysis, not
runtime pentest: A01-A03/A05-A08 at static-analysis depth, A04 via threat-model
(Layer 3, human judgment), A09 advisory + PII-in-logs only, A10 shallow
pattern-match. Say so plainly when a user asks what's covered — security-background
users kick the tires hard, and the four-band report names the gaps on purpose.
Never fabricate a finding: with a built engine, run the detectors and map their
real output; without one, report only what you read, with its file and line.
