import { describe, it, expect, beforeEach, afterEach } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { runGate, foldConcernResults, buildAnnotations } from "./run-gate.js";
import { appendFindings, makeFinding, type Finding } from "../state/findings.js";
import { writeAuditState, type AuditState } from "../state/audit-state.js";
import { auditStatePath, findingsPath } from "../state/paths.js";
import { evaluateGate } from "../scoring/weighted-score.js";
import type { Concern, Severity, Tier } from "../types.js";
import { secretToFinding, llmEndpointToFinding, resetFindingIds } from "../detectors/to-findings.js";

let tmp: string;
beforeEach(() => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), "vibe-sec-gate-"));
});
afterEach(() => {
  fs.rmSync(tmp, { recursive: true, force: true });
});

function mk(concern: Concern, sev: Severity, tier: Tier = "public-facing"): Finding {
  return makeFinding({
    id: `${concern}-${sev}-${Math.random()}`,
    primary_concern: concern,
    severity_base: sev,
    severity_tier_adjusted: sev,
    confidence: 0.9,
    finding_type: "x",
    title: `${concern} ${sev}`,
    description: "d",
    tier,
    fix_class: "stage",
    tool_of_record: "in-house",
    file: "src/x.ts",
    line: 4,
  });
}

function seedAudit(tier: Tier, gatePass = false): void {
  const state: AuditState = {
    schema_version: 1,
    scanned_at: new Date().toISOString(),
    tier,
    tier_confidence: 0.9,
    score: 0.5,
    gate_pass: gatePass,
    counts: { critical: 0, high: 0, medium: 0, low: 0 },
    findings_total: 0,
    tools_used: ["in-house"],
  };
  writeAuditState(tmp, state);
}

describe("3.5 gate — exit codes", () => {
  it("exits 1 on a High in a mandatory concern (public-facing: auth-model)", () => {
    seedAudit("public-facing");
    appendFindings(tmp, [mk("auth-model", "high")]);
    const res = runGate(tmp);
    expect(res.exit).toBe(1);
    expect(res.pass).toBe(false);
    expect(res.blockingConcerns).toContain("auth-model");
  });

  it("exits 1 on a Critical in a mandatory concern", () => {
    seedAudit("public-facing");
    appendFindings(tmp, [mk("config-posture", "critical")]);
    const res = runGate(tmp);
    expect(res.exit).toBe(1);
    expect(res.blockingConcerns).toContain("config-posture");
  });

  it("exits 0 when clean (no findings, score meets the bar)", () => {
    seedAudit("internal");
    // The audit ran and found nothing: it leaves an empty findings.jsonl. Without
    // that file the gate cannot tell clean from never-ran and exits 2 (review PS-3).
    appendFindings(tmp, []);
    // No findings → every in-scope concern passes at 1.0 → score 1.0 ≥ 0.55.
    const res = runGate(tmp);
    expect(res.exit).toBe(0);
    expect(res.pass).toBe(true);
  });

  it("exits 0 when only Low/Medium findings keep the score above the bar", () => {
    seedAudit("internal");
    appendFindings(tmp, [mk("config-posture", "low"), mk("supply-chain", "low")]);
    const res = runGate(tmp);
    // Low findings don't trip the amplifier; internal bar is 55%.
    expect(res.exit).toBe(0);
  });

  it("exits 2 on error — no cached audit and no pinned tier", () => {
    const res = runGate(tmp);
    expect(res.exit).toBe(2);
    expect(res.reasons[0]).toContain("no cached audit");
  });

  // Was "a pinned tier override lets the gate run without a cached audit". That
  // is the hole review PS-3 names: a pinned tier sets the bar, it does not stand
  // in for the audit (the no-audit case is pinned in the fail-closed block below).
  it("a pinned tier overrides the cached tier", () => {
    seedAudit("internal");
    appendFindings(tmp, [mk("auth-model", "high")]);
    expect(runGate(tmp).exit).toBe(0); // Internal: no mandatory concern, score above 55%
    const res = runGate(tmp, { tier: "public-facing" });
    expect(res.tier).toBe("public-facing");
    expect(res.exit).toBe(1); // blocked on the High in a Public-facing mandatory concern
  });
});

describe("3.5 gate — GitHub Actions annotations", () => {
  it("emits ::error:: annotations for blocking findings + the verdict when GITHUB_ACTIONS", () => {
    seedAudit("public-facing");
    appendFindings(tmp, [mk("auth-model", "critical")]);
    const res = runGate(tmp, { githubActions: true });
    expect(res.annotations.some((a) => a.startsWith("::error"))).toBe(true);
    expect(res.annotations.some((a) => a.includes("file=src/x.ts") && a.includes("line=4"))).toBe(true);
    expect(res.annotations.some((a) => a.includes("gate FAIL"))).toBe(true);
  });

  it("emits a ::notice:: pass annotation when clean", () => {
    seedAudit("internal");
    appendFindings(tmp, []); // a clean audit's record (review PS-3)
    const res = runGate(tmp, { githubActions: true });
    expect(res.annotations.some((a) => a.startsWith("::notice::") && a.includes("PASS"))).toBe(true);
  });

  it("emits no annotations when githubActions is false", () => {
    seedAudit("public-facing");
    appendFindings(tmp, [mk("auth-model", "high")]);
    expect(runGate(tmp).annotations).toHaveLength(0);
  });
});

describe("3.5 gate — concern fold + Regulated 'no High anywhere'", () => {
  it("folds findings to in-scope concern results only", () => {
    const results = foldConcernResults([mk("auth-model", "high")], "public-facing");
    expect(results.every((r) => r.concern !== "tier-thresholds")).toBe(true);
    expect(results.find((r) => r.concern === "auth-model")?.severities).toContain("high");
  });

  it("Regulated fails on a High in any detector concern (Conflict 3 = C)", () => {
    // supply-chain isn't 'mandatory' below Regulated, but Regulated = no High anywhere.
    const results = foldConcernResults([mk("supply-chain", "high", "regulated")], "regulated");
    const gate = evaluateGate("regulated", results);
    expect(gate.pass).toBe(false);
    expect(gate.blockingConcerns).toContain("supply-chain");
  });
});

describe("3.5 buildAnnotations — direct", () => {
  it("notice-only on pass", () => {
    const gate = { exit: 0 as const, pass: true, score: 0.9, threshold: 0.7, blockingConcerns: [], reasons: [] };
    const out = buildAnnotations(gate, [], "public-facing");
    expect(out).toHaveLength(1);
    expect(out[0]).toContain("PASS");
  });
});

// Regression (review PS-2), through runGate on real state. Mirrors
// out/lane-P-sec/gate-math.mjs cases 1 and 3.
describe("gate — a critical secret fails every tier; the Prototype 1/2/7 rule sees out-of-scope concerns (review PS-2)", () => {
  const ALL_TIERS: Tier[] = ["prototype", "internal", "public-facing", "customer-facing-saas", "regulated"];

  function criticalSecret(tier: Tier): Finding {
    resetFindingIds();
    return secretToFinding(
      {
        pattern: "AWS_ACCESS_KEY_ID",
        severity: "critical",
        file: "src/config.ts",
        line: 1,
        column: 1,
        match: "AKIAAB…4567",
        preview: "",
        remediation: "rotate",
      },
      tier,
    );
  }

  it.each(ALL_TIERS)("one committed critical key and nothing else: exit 1 at %s", (tier) => {
    seedAudit(tier);
    appendFindings(tmp, [criticalSecret(tier)]);
    const res = runGate(tmp);
    expect(res.exit).toBe(1);
    expect(res.pass).toBe(false);
    expect(res.blockingConcerns).toContain("secret-detection");
  });

  it("names the finding in a reason line", () => {
    seedAudit("internal");
    appendFindings(tmp, [criticalSecret("internal")]);
    const res = runGate(tmp);
    expect(res.reasons.some((r) => r.includes("Possible secret: AWS_ACCESS_KEY_ID") && r.includes("src/config.ts:1"))).toBe(true);
  });

  it("names the first three findings and counts the rest", () => {
    seedAudit("internal");
    appendFindings(tmp, [1, 2, 3, 4, 5].map(() => mk("secret-detection", "critical", "internal")));
    const res = runGate(tmp);
    expect(res.reasons.filter((r) => r.startsWith('critical in "secret-detection":'))).toHaveLength(3);
    expect(res.reasons).toContain('and 2 more critical in "secret-detection"');
  });

  it("annotates the key on its source line in GitHub Actions", () => {
    seedAudit("customer-facing-saas");
    appendFindings(tmp, [criticalSecret("customer-facing-saas")]);
    const res = runGate(tmp, { githubActions: true });
    expect(res.annotations.some((a) => a.startsWith("::error file=src/config.ts,line=1::[critical]"))).toBe(true);
  });

  it("a suppressed critical secret does not block", () => {
    seedAudit("internal");
    appendFindings(tmp, [{ ...criticalSecret("internal"), suppressed: true, suppressed_reason: "test fixture" }]);
    expect(runGate(tmp).exit).toBe(0);
  });

  it("a not-applicable override cannot waive a critical secret", () => {
    seedAudit("internal");
    appendFindings(tmp, [criticalSecret("internal")]);
    expect(runGate(tmp, { notApplicable: ["secret-detection"] }).exit).toBe(1);
  });

  it("an unauthenticated LLM endpoint (critical, rate-limiting) fails at Prototype", () => {
    seedAudit("prototype");
    resetFindingIds();
    const f = llmEndpointToFinding(
      { finding_type: "llm-endpoint-unauthenticated", sdk: "openai", file: "app/api/chat/route.ts", line: 3, detail: "no auth" },
      "prototype",
    );
    expect(f.primary_concern).toBe("rate-limiting");
    expect(f.severity_tier_adjusted).toBe("critical");
    appendFindings(tmp, [f]);
    const res = runGate(tmp);
    expect(res.exit).toBe(1);
    expect(res.blockingConcerns).toContain("rate-limiting");
    expect(res.reasons.some((r) => r.includes("app/api/chat/route.ts:3"))).toBe(true);
    expect(res.score).toBe(1); // rate-limiting stays out of the Prototype denominator
  });

  it("a Critical in an out-of-scope concern that is not 1/2/7 still does not fail Prototype", () => {
    seedAudit("prototype");
    appendFindings(tmp, [mk("owasp-survey", "critical", "prototype")]);
    expect(runGate(tmp).exit).toBe(0);
  });

  it("the fold keeps an out-of-scope concern only when the override needs it", () => {
    const withCritical = foldConcernResults([mk("rate-limiting", "critical", "prototype")], "prototype");
    expect(withCritical.find((r) => r.concern === "rate-limiting")?.severities).toEqual(["critical"]);
    const withLow = foldConcernResults([mk("rate-limiting", "low", "prototype")], "prototype");
    expect(withLow.some((r) => r.concern === "rate-limiting")).toBe(false);
  });
});

// Regression (review PS-3 with X1-3(a)): "clean" and "did not look" were the
// same output. The gate now fails closed (exit 2, with a reason) whenever it
// cannot tell that a fresh audit ran and left a readable record. A pinned tier
// waives none of it.
describe("gate — fails closed on missing, stale or damaged state (review PS-3, X1-3a)", () => {
  const HOUR = 60 * 60 * 1000;

  function seedAuditAt(tier: Tier, scannedAt: string): void {
    writeAuditState(tmp, {
      schema_version: 1,
      scanned_at: scannedAt,
      tier,
      tier_confidence: 0.9,
      score: 1,
      gate_pass: true,
      counts: { critical: 0, high: 0, medium: 0, low: 0 },
      findings_total: 0,
      tools_used: [],
    });
  }

  it("no audit.json: exit 2, and a pinned tier does not waive it", () => {
    appendFindings(tmp, [mk("config-posture", "low")]);
    const res = runGate(tmp, { tier: "public-facing" });
    expect(res.exit).toBe(2);
    expect(res.pass).toBe(false);
    expect(res.reasons[0]).toContain("no cached audit");
  });

  it("audit.json with a tier and no findings.jsonl (nothing recorded as run): exit 2", () => {
    seedAudit("customer-facing-saas");
    const res = runGate(tmp);
    expect(res.exit).toBe(2);
    expect(res.pass).toBe(false);
    expect(res.reasons[0]).toContain("findings.jsonl");
  });

  it("a fresh audit that found nothing and wrote an empty findings.jsonl passes", () => {
    seedAudit("customer-facing-saas");
    appendFindings(tmp, []); // the audit's record that it ran and found nothing
    expect(fs.existsSync(findingsPath(tmp))).toBe(true);
    const res = runGate(tmp);
    expect(res.exit).toBe(0);
    expect(res.pass).toBe(true);
  });

  it("a fresh audit with a findings file and no blocking findings still passes", () => {
    seedAudit("public-facing");
    appendFindings(tmp, [mk("supply-chain", "low"), mk("crypto-pii", "medium")]);
    expect(runGate(tmp).exit).toBe(0);
  });

  it("a stale audit (older than 24h) is exit 2, with or without a pinned tier", () => {
    seedAuditAt("customer-facing-saas", "2026-06-01T00:00:00.000Z");
    appendFindings(tmp, []);
    const res = runGate(tmp, { githubActions: true });
    expect(res.exit).toBe(2);
    expect(res.reasons[0]).toContain("stale");
    expect(res.annotations).toEqual([`::error::vibe-sec gate: ${res.reasons[0]}`]);
    expect(runGate(tmp, { tier: "prototype" }).exit).toBe(2);
  });

  it("freshness is the 24h window isAuditFresh defines", () => {
    const scanned = Date.parse("2026-12-01T00:00:00.000Z");
    seedAuditAt("internal", new Date(scanned).toISOString());
    appendFindings(tmp, []);
    expect(runGate(tmp, { now: scanned + 23 * HOUR }).exit).toBe(0);
    expect(runGate(tmp, { now: scanned + 25 * HOUR }).exit).toBe(2);
  });

  it("an audit.json with an unreadable scanned_at is not fresh", () => {
    seedAuditAt("internal", "yesterday-ish");
    appendFindings(tmp, []);
    expect(runGate(tmp).exit).toBe(2);
  });

  it("a secrets-scan report in audit.json is not an audit state, even with a pinned tier", () => {
    // The shape `vibe-sec scan` writes to the same path: no tier, no scanned_at.
    fs.mkdirSync(path.dirname(auditStatePath(tmp)), { recursive: true });
    fs.writeFileSync(
      auditStatePath(tmp),
      JSON.stringify({
        version: 1,
        scanner: "vibe-sec",
        scannerVersion: "0.2.0",
        toolOfRecord: "in-house",
        scannedAt: new Date().toISOString(),
        rootDir: tmp,
        filesScanned: 3,
        counts: { critical: 1, high: 0, medium: 0, low: 0 },
        findings: [],
      }),
    );
    for (const res of [runGate(tmp), runGate(tmp, { tier: "regulated" })]) {
      expect(res.exit).toBe(2);
      expect(res.reasons[0]).toContain("not an audit state");
    }
  });

  it("an audit.json that is not JSON is exit 2", () => {
    fs.mkdirSync(path.dirname(auditStatePath(tmp)), { recursive: true });
    fs.writeFileSync(auditStatePath(tmp), "{ not json");
    const res = runGate(tmp, { tier: "internal" });
    expect(res.exit).toBe(2);
    expect(res.reasons[0]).toContain("audit.json");
  });

  it("a truncated findings.jsonl line is exit 2, not a dropped finding", () => {
    seedAudit("public-facing");
    appendFindings(tmp, [mk("auth-model", "critical")]);
    expect(runGate(tmp).exit).toBe(1); // intact: the critical blocks
    const file = findingsPath(tmp);
    const raw = fs.readFileSync(file, "utf8");
    fs.writeFileSync(file, raw.slice(0, raw.length - 40) + "\n"); // interrupted write
    const res = runGate(tmp);
    expect(res.exit).toBe(2);
    expect(res.reasons[0]).toContain("findings.jsonl line 1");
  });

  it("a line that parses but is not a finding the gate can place is exit 2", () => {
    seedAudit("public-facing");
    appendFindings(tmp, [mk("supply-chain", "low")]);
    // A critical wrapped by a bad merge: valid JSON, no concern or severity at the top level.
    fs.appendFileSync(findingsPath(tmp), JSON.stringify({ conflict: mk("auth-model", "critical") }) + "\n");
    const res = runGate(tmp);
    expect(res.exit).toBe(2);
    expect(res.reasons[0]).toContain("findings.jsonl line 2");
  });

  it("blank lines in findings.jsonl are not damage", () => {
    seedAudit("internal");
    appendFindings(tmp, [mk("supply-chain", "low")]);
    fs.appendFileSync(findingsPath(tmp), "\n\n");
    expect(runGate(tmp).exit).toBe(0);
  });

  it("a tier that is not one of the five is exit 2", () => {
    seedAudit("internal");
    appendFindings(tmp, []);
    const res = runGate(tmp, { tier: "enterprise" as Tier });
    expect(res.exit).toBe(2);
    expect(res.reasons[0]).toContain("tier");
  });
});

// Regression (review PS-7): with no signals the classifier lands on Prototype,
// the most lenient bar, and the gate's own no-tier error reported
// `tier: "prototype"`. The gate never guesses: a tier comes from the audit
// state or from the caller, and when neither has one it is a tool error whose
// reason tells the user to state the tier.
describe("gate — no tier is a tool error, not Prototype (review PS-7)", () => {
  const FIVE = ["prototype", "internal", "public-facing", "customer-facing-saas", "regulated"];

  function expectStateTheTier(res: ReturnType<typeof runGate>): void {
    expect(res.exit).toBe(2);
    expect(res.pass).toBe(false);
    expect(res.reasons).toHaveLength(1);
    expect(res.reasons[0]).toMatch(/state the tier/);
    expect(res.reasons[0]).toMatch(/does not guess/);
    expect(res.reasons[0]).toMatch(/never defaults to Prototype/);
    for (const t of FIVE) expect(res.reasons[0]).toContain(t);
    expect(res.tier).toBeNull();
  }

  it("no audit.json and no tier from the caller", () => {
    const res = runGate(tmp);
    expectStateTheTier(res);
    expect(res.reasons[0]).toContain("no cached audit");
  });

  it("an audit.json that carries no tier, and no tier from the caller", () => {
    seedAudit("internal");
    const state = JSON.parse(fs.readFileSync(auditStatePath(tmp), "utf8"));
    delete state.tier;
    fs.writeFileSync(auditStatePath(tmp), JSON.stringify(state));
    appendFindings(tmp, []);
    expectStateTheTier(runGate(tmp));
  });

  it("a null tier in audit.json is no tier", () => {
    seedAudit("internal");
    const state = JSON.parse(fs.readFileSync(auditStatePath(tmp), "utf8"));
    fs.writeFileSync(auditStatePath(tmp), JSON.stringify({ ...state, tier: null }));
    appendFindings(tmp, []);
    expectStateTheTier(runGate(tmp));
  });

  it("says the same thing in the GitHub Actions annotation", () => {
    const res = runGate(tmp, { githubActions: true });
    expect(res.annotations).toEqual([`::error::vibe-sec gate: ${res.reasons[0]}`]);
  });

  it("a tool error never reports a placeholder tier: it reports the tier in force, or null", () => {
    // Tier known from the caller, audit missing.
    expect(runGate(tmp, { tier: "regulated" }).tier).toBe("regulated");
    // Tier known from the audit state, audit stale.
    writeAuditState(tmp, {
      schema_version: 1,
      scanned_at: "2026-06-01T00:00:00.000Z",
      tier: "customer-facing-saas",
      tier_confidence: 0.9,
      score: 1,
      gate_pass: true,
      counts: { critical: 0, high: 0, medium: 0, low: 0 },
      findings_total: 0,
      tools_used: [],
    });
    const stale = runGate(tmp);
    expect(stale.exit).toBe(2);
    expect(stale.tier).toBe("customer-facing-saas");
    // A tier that is not one of the five is not a tier.
    expect(runGate(tmp, { tier: "enterprise" as Tier }).tier).toBeNull();
  });

  it("a tier stated by the caller is used as given, with the audit present", () => {
    seedAudit("prototype");
    appendFindings(tmp, [mk("auth-model", "high")]);
    expect(runGate(tmp).exit).toBe(0); // Prototype, as the audit recorded
    const res = runGate(tmp, { tier: "customer-facing-saas" });
    expect(res.tier).toBe("customer-facing-saas");
    expect(res.exit).toBe(1);
  });
});
