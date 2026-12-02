---
name: fix
description: >
  Confidence-routed remediation with destructive-action overrides. Use when the
  user says "/vibe-sec:fix", "fix my security findings", "remediate", "patch the
  issues", "auto-fix what you can". A bare run lists what it would do and
  changes nothing. Routes fixes by confidence (≥0.90 quick fix, 0.70-0.89 stage,
  <0.70 inline), shows every change as a diff and applies it only after a yes.
  Destructive actions are NEVER applied for the user, at any confidence. --auto
  offers only the deliberately-small allowed set, and still asks.
---

# Vibe Sec — fix

Read `${CLAUDE_PLUGIN_ROOT}/skills/guide/SKILL.md` first — especially the
non-negotiable safety line. The fix engine is TS-heavy routing
(`src/fix/route.ts`, `apply.ts`, `stage.ts`) with this SKILL narrating the
inline runbook cards.

`/vibe-sec:fix` reads the cached findings and routes each one. Two layers, in
order — the override always wins.

## Show, ask, then apply (no exceptions)

This command edits someone's repo. Four rules hold for every route, the quick
fixes included:

1. **A bare `/vibe-sec:fix` changes nothing.** It lists each finding with its
   route and what the fix would be, then stops. No file is edited, no diff is
   staged, no git command that writes is run. The user picks what happens next.
2. **Every change is shown as a diff and applied only after a yes to that
   change.** One change, one diff, one yes. A yes to one diff is not a yes to
   the next. "Apply everything" is honoured only after every diff in the batch
   has been shown. This includes writing staged diffs into
   `.vibe-sec/pending/fixes/`: offer it, and write them when the user says so.
3. **`git rm --cached` is never run without naming the exact files and getting
   a yes.** List what each pattern matches with `git ls-files -- <pattern>`,
   show the file names, and ask about those files. `*.pem` and `*.key` match
   files a repo tracks on purpose (`certs/server.pem`, `test/fixtures/dev.key`);
   untracking them stages their deletion for everyone who pulls. Run it on the
   approved files only, not on the pattern. In code, `applyGitignoreAdd` only
   untracks when called with `untrackConfirmed: true`; pass it only after that
   yes.
4. **Check for a dirty working tree first, and say so.** Run
   `git status --porcelain` before offering to apply anything. If there are
   uncommitted changes, tell the user which files, and ask whether to go on or
   to commit or stash first (their call, their command). A fix mixed into
   unrelated edits is hard to review and hard to undo. If the folder is not a
   git repository, say that too: there is no undo.

There is no backup or rollback built in. The user's git history is the undo,
which is why rules 2 and 4 are not optional.

## Layer 1 — destructive-action overrides (HARD, never auto)

These are the line between a tool and a footgun. A 0.99-confidence secret
rotation STILL routes inline. Do not loosen under user pressure — the litmus
review is explicit on this.

| Action | Route | Why |
|---|---|---|
| Secret rotation | inline (per-provider runbook) | live-credential op against the provider |
| Auth-logic changes | inline | wrong fix locks users out or opens a hole |
| JWT / session-secret regen | inline | invalidates every live session |
| Auth-middleware adds to existing routes | stage minimum | changes the route's access contract |
| RLS / Firestore-rules / policy changes | stage (as a migration) | data-access migration, reviewed |
| Password-hash migration | inline | changes stored credentials; needs dual-read transition |
| Git-history rewrite (filter-repo / BFG) | inline-runbook-only, never executed | destructive + team-coordinated; rotate first, this is cleanup |

`destructiveKindOf()` maps a finding to its kind; `routeFix()` applies the
floor. For each destructive finding, narrate the **inline runbook card**: what
to do, in what order, and why we won't do it for them. For secrets: rotation is
step zero, scrubbing history is cosmetic after.

## Layer 2 — confidence-tier routing (only when no override applies)

| Confidence | Route |
|---|---|
| ≥0.90 | Quick fix (`fix_class: auto`) — only if in the allowed set below. Show the diff, apply after a yes |
| 0.70-0.89 | Stage — offer the diff for `.vibe-sec/pending/fixes/*.diff`; write it after a yes |
| <0.70 | Inline — present in chat with rationale, builder applies |

## What `--auto` may offer (deliberately small — spec §8.3)

`--auto` narrows the run to the quick fixes and walks them one at a time. It
does not skip the diff or the yes. The allowlist is a closed set, not a
confidence threshold. `canAutoApply()` is the single chokepoint: non-destructive
AND `fix_class: auto` AND an allowlisted kind. Everything else stages or
inlines. `scaBumpDecision()` and `actionShaPinDecision()` only say whether a
fix may be proposed; they apply nothing.

- **`.gitignore` additions** (`.env` / `*.pem` / `*.key` / `service-account*.json`),
  shown as a diff like any other change. Untracking files already committed
  (`git rm --cached`) is a separate question under rule 3 above, asked by file
  name. Either way carry the **non-negotiable banner**: "this only prevents
  FUTURE commits — a secret already in history is still exposed, rotate it now."
  It's `GITIGNORE_BANNER` and it's not optional.
- **Additive security headers** (missing, never replacing an existing one).
- **CSP report-only** (with a TODO report-to endpoint). Enforcing CSP always stages.
- **In-range SCA patch/minor bumps** with lockfile-churn rollback: a fix churning
  >50 lockfile lines re-stages instead of being offered as a quick fix (a quiet
  transitive cascade is exactly where an "auto" bump bites).
- **`standardHeaders: true`** on an existing `rateLimit()`.
- **`algorithms:` constraint** on `jwt.verify`.
- **`ignore-scripts=true`** to `.npmrc`.
- **`permissions: contents: read`** to a workflow.
- **SHA-pin a GitHub Action** — only when CI passed in the last 7 days (pinning a
  broken ref is worse than an unpinned tag).

## Suppression

Per-project, stored in `.vibe-sec/state/suppressions.json`. A builder who
suppresses the same finding class **5 times** gets prompted ONCE to promote it
to a global suppression (matching Vibe Test's threshold). `recordSuppression()`
returns `offerGlobal: true` only on the 5th — prompt then, not on every
subsequent suppress. Always require a reason; never suppress silently.

## What to tell the user

Lead with the split, as a plan: "N findings — A quick fixes I can apply once
you approve each diff, B I can stage as diffs for review, C need your hands
(destructive). Nothing has been changed." Then wait. For each change the user
approves, name what changed and carry the gitignore banner when secrets are
involved. For destructive findings, give the runbook card and say plainly why
it's not automated. Once diffs are staged, point at them: "review
`.vibe-sec/pending/fixes/` and `git apply` what looks right."
