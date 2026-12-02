// Gate runner — CI pass/fail over cached findings (spec §2.4; checklist 3.5).
//
// Deterministic + headless. Reads the cached findings.jsonl (deduped by id),
// folds them into per-concern results, runs evaluateGate() from the scoring
// substrate, and returns the exit code + GitHub Actions annotations. No scanning
// here — the gate consumes what :audit already wrote, so CI runs are fast and
// reproducible.
//
// Exit codes (spec §2.4): 0 pass / 1 fail / 2 error (no cached state, stale or
// damaged state, bad tier). Exit 2 is "the gate could not look", never a pass.
//
// The per-concern fold:
//   - rawPassFraction is approximated from the finding density per concern; the
//     amplifier (Critical → 0.5 cap, High → 0.8) does the gate-relevant work, so
//     the exact clean-fraction matters less than the severities. A concern with
//     zero findings passes at 1.0; any finding lowers it, and a High/Critical
//     caps it via the amplifier inside weightedScore().

import {
  type Concern,
  type Severity,
  type Tier,
  ALL_CONCERNS,
} from "../types.js";
import fs from "node:fs";
import type { Finding } from "../state/findings.js";
import { readFindingsDeduped, inspectFindingsFile } from "../state/findings.js";
import { readAuditState, isAuditFresh } from "../state/audit-state.js";
import { auditStatePath } from "../state/paths.js";
import {
  type ConcernResult,
  type GateResult,
  evaluateGate,
  isInScope,
  criticalOverrideConcerns,
  TIER_THRESHOLDS,
} from "../scoring/weighted-score.js";

/**
 * Fold deduped findings into one ConcernResult per concern. Suppressed findings
 * are excluded. The rawPassFraction is a simple density proxy: 1.0 when clean,
 * decaying with finding count — the amplifier (driven by `severities`) is what
 * actually gates, so this proxy only needs to be monotonic + bounded.
 *
 * `notApplicable` (GAP-09): concerns whose applicability gate reported
 * not-applicable this audit (e.g. data-posture with no persistence layer).
 * They are dropped from the fold — and therefore from the score denominator —
 * because a concern with nothing to evaluate must not count as a 1.0 pass.
 */
export function foldConcernResults(
  findings: readonly Finding[],
  tier: Tier,
  notApplicable: readonly Concern[] = [],
): ConcernResult[] {
  const na = new Set(notApplicable);
  const byConcern = new Map<Concern, Finding[]>();
  for (const f of findings) {
    if (f.suppressed) continue;
    const arr = byConcern.get(f.primary_concern) ?? [];
    arr.push(f);
    byConcern.set(f.primary_concern, arr);
  }

  const overrides = new Set(criticalOverrideConcerns(tier));
  const out: ConcernResult[] = [];
  for (const concern of ALL_CONCERNS) {
    const fs_ = byConcern.get(concern) ?? [];
    const severities: Severity[] = fs_.map((f) => f.severity_tier_adjusted);
    // A Critical in a critical-fails-regardless concern is evaluated BEFORE the
    // scope and applicability drops: the unauthenticated LLM endpoint at
    // Prototype sits in rate-limiting, which the Prototype grid skips, and a
    // critical secret is never waived. weightedScore() ignores out-of-scope
    // concerns on its own, so keeping one here does not move the score.
    const overrideNeedsIt = overrides.has(concern) && severities.includes("critical");
    if (!overrideNeedsIt) {
      if (!isInScope(concern, tier)) continue; // skip concerns never reach the gate
      if (na.has(concern)) continue; // not-applicable: out of the denominator
    }
    // Density proxy: clean → 1.0; each finding shaves toward a 0.5 floor so the
    // weighted score still moves on Medium/Low-only concerns. The amplifier does
    // the hard capping for High/Critical.
    const rawPassFraction = fs_.length === 0 ? 1 : Math.max(0.5, 1 - fs_.length * 0.1);
    out.push({ concern, rawPassFraction, severities });
  }
  return out;
}

/** How many critical-fails-regardless findings a verdict names per concern before counting the rest. */
const NAMED_PER_CONCERN = 3;

export interface GateRunResult extends GateResult {
  /**
   * The tier the gate ran at. On a tool error (exit 2) it is the tier that was
   * in force, or null when there was none: no tier is never reported as
   * Prototype.
   */
  tier: Tier | null;
  /** GitHub Actions annotation lines (emitted when GITHUB_ACTIONS=true). */
  annotations: string[];
}

function isTier(t: unknown): t is Tier {
  return typeof t === "string" && Object.prototype.hasOwnProperty.call(TIER_THRESHOLDS, t);
}

/**
 * Appended to the reason when a tier came from nowhere: not from the caller,
 * not from the audit state. The gate does not classify and does not guess; the
 * classifier's no-signal answer is Prototype, the most lenient bar, so a
 * silent default would pass what a real tier blocks.
 */
const STATE_THE_TIER =
  `, and no tier was stated for this gate run. The gate does not guess a tier and never defaults to Prototype: ` +
  `state the tier (${Object.keys(TIER_THRESHOLDS).join(", ")}), then run /vibe-sec:audit so the audit state records it`;

/**
 * Run the gate against cached state. The gate fails CLOSED: it returns exit 2
 * (tool error, with the reason) whenever it cannot tell that a fresh audit ran
 * and left a record it can read. "Did not look" is never reported as a pass:
 *   - no audit.json, or one that is not JSON;
 *   - an audit.json that is not an audit state (no tier: `vibe-sec scan` writes
 *     its report to the same path);
 *   - an audit older than the 24h freshness window (isAuditFresh);
 *   - no findings.jsonl beside audit.json. The audit state does not record
 *     which concerns ran, so a missing findings file cannot be told from an
 *     audit that never ran. An audit that found nothing leaves an empty file;
 *   - a findings.jsonl line the gate cannot read (see inspectFindingsFile).
 * A pinned tier sets the bar. It waives none of the above.
 *
 * The tier comes from the caller (`opts.tier`, a tier the user stated) or from
 * the audit state, in that order. When neither has one the gate exits 2 and
 * the reason says to state the tier. It never falls back to Prototype.
 *
 * @param projectRoot the repo root
 * @param opts.tier   override the cached tier (e.g. a CI-pinned tier)
 * @param opts.githubActions emit GH Actions annotation strings
 * @param opts.notApplicable override the cached not-applicable concern list
 * @param opts.now    clock for the freshness check (tests)
 */
export function runGate(
  projectRoot: string,
  opts: {
    tier?: Tier;
    githubActions?: boolean;
    app?: string;
    notApplicable?: readonly Concern[];
    now?: number;
  } = {},
): GateRunResult {
  const audit = readAuditState(projectRoot, opts.app);
  const tierInForce: unknown = opts.tier ?? audit?.tier;

  const toolError = (reason: string): GateRunResult => ({
    exit: 2,
    pass: false,
    score: 0,
    threshold: 0,
    blockingConcerns: [],
    reasons: [reason],
    tier: isTier(tierInForce) ? tierInForce : null,
    annotations: opts.githubActions ? [`::error::vibe-sec gate: ${reason}`] : [],
  });
  // With no tier from the caller, a missing or tier-less audit state means no
  // tier anywhere: say so, and say what to do about it.
  const noAudit = (what: string, withTier: string): GateRunResult =>
    toolError(opts.tier === undefined ? what + STATE_THE_TIER : `${what} — ${withTier}`);

  if (!fs.existsSync(auditStatePath(projectRoot, opts.app))) {
    return noAudit("no cached audit found", "run /vibe-sec:audit first");
  }
  if (!audit || typeof audit !== "object") {
    return noAudit("audit.json is unreadable (not valid JSON)", "run /vibe-sec:audit to rewrite it");
  }
  if (typeof audit.tier !== "string") {
    return noAudit(
      "audit.json is not an audit state: it carries no tier (a secrets-scan report is written to the same path)",
      "run /vibe-sec:audit first",
    );
  }
  const tier = opts.tier ?? audit.tier;
  if (!isTier(tier)) {
    return toolError(
      `unknown tier "${String(tier)}" — the tier must be one of ${Object.keys(TIER_THRESHOLDS).join(", ")}`,
    );
  }
  if (!isAuditFresh(audit, opts.now)) {
    return toolError(
      `cached audit is stale: scanned_at "${String(audit.scanned_at)}" is unreadable or more than 24h old — re-run /vibe-sec:audit`,
    );
  }
  const findingsFile = inspectFindingsFile(projectRoot, opts.app);
  if (!findingsFile.exists) {
    return toolError(
      "audit.json has no findings.jsonl beside it, so the gate cannot tell a clean audit from one that never ran — re-run /vibe-sec:audit",
    );
  }
  if (findingsFile.problems.length > 0) {
    const first = findingsFile.problems[0]!;
    const more = findingsFile.problems.length - 1;
    return toolError(
      `findings.jsonl line ${first.line} ${first.problem}${more > 0 ? ` (and ${more} more damaged line${more === 1 ? "" : "s"})` : ""} — the gate will not score a damaged record; re-run /vibe-sec:audit`,
    );
  }

  const findings = readFindingsDeduped(projectRoot, opts.app);
  // Not-applicable concerns (GAP-09): explicit override wins, else the cached
  // audit's record — so headless CI runs honor the applicability gate too.
  const notApplicable = opts.notApplicable ?? audit.not_applicable_concerns ?? [];
  const results = foldConcernResults(findings, tier, notApplicable);
  const gate = evaluateGate(tier, results);

  // Name the findings behind a critical-fails-regardless verdict, so the reason
  // says which key or endpoint failed the gate and where it is. The first
  // NAMED_PER_CONCERN are named; the rest are counted.
  for (const concern of criticalOverrideConcerns(tier)) {
    if (!gate.blockingConcerns.includes(concern)) continue;
    const critical = findings.filter(
      (f) => !f.suppressed && f.primary_concern === concern && f.severity_tier_adjusted === "critical",
    );
    for (const f of critical.slice(0, NAMED_PER_CONCERN)) {
      const loc = f.file ? ` (${f.file}${f.line ? `:${f.line}` : ""})` : "";
      gate.reasons.push(`critical in "${concern}": ${f.title}${loc}`);
    }
    if (critical.length > NAMED_PER_CONCERN) {
      gate.reasons.push(`and ${critical.length - NAMED_PER_CONCERN} more critical in "${concern}"`);
    }
  }

  const annotations = opts.githubActions ? buildAnnotations(gate, findings, tier) : [];

  return { ...gate, tier, annotations };
}

/**
 * Build GitHub Actions workflow-command annotations. `::error::` for blocking
 * findings + the gate verdict, `::warning::` for the score gap. File/line are
 * included when present so annotations land on the right lines in the PR diff.
 */
export function buildAnnotations(
  gate: GateResult,
  findings: readonly Finding[],
  tier: Tier,
): string[] {
  const out: string[] = [];

  if (gate.pass) {
    out.push(`::notice::vibe-sec gate PASS — ${(gate.score * 100).toFixed(0)}% meets the ${tier} bar`);
    return out;
  }

  // The blocking findings (High/Critical in mandatory concerns) get error
  // annotations on their source lines.
  const blocking = new Set(gate.blockingConcerns);
  for (const f of findings) {
    if (f.suppressed) continue;
    if (!blocking.has(f.primary_concern)) continue;
    if (f.severity_tier_adjusted !== "high" && f.severity_tier_adjusted !== "critical") continue;
    const loc = f.file
      ? ` file=${f.file}${f.line ? `,line=${f.line}` : ""}`
      : "";
    out.push(`::error${loc}::[${f.severity_tier_adjusted}] ${f.title} (${f.primary_concern})`);
  }

  // The verdict line.
  out.push(
    `::error::vibe-sec gate FAIL — ${gate.reasons.join("; ")}`,
  );
  return out;
}
