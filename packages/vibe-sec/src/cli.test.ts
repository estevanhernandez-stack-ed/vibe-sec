import { describe, it, expect, beforeEach, afterEach } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { runCli, type CliIo } from "./cli.js";
import type { ToolProbe } from "./orchestration/tool-registry.js";

// Force the in-house Layer A path so exit codes are deterministic and
// comparable to the legacy CLI (which is pure-regex, no external tools).
// The default probe shells out to gitleaks if installed — not what these
// parity tests are asserting.
const noTools: ToolProbe = (tool) => ({ name: tool, present: false, version: null });
const inHouse = { probe: noTools };

let tmp: string;
beforeEach(() => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), "vibe-sec-cli-"));
});
afterEach(() => {
  fs.rmSync(tmp, { recursive: true, force: true });
});

const AWS = "AKIA" + "ABCDEFGHIJ234567";
const STRIPE_TEST = "sk_test_" + "0123456789abcdefABCDEF99";

function silentIo(): CliIo {
  return { stdout: () => {}, stderr: () => {}, isTty: false };
}

// Resolve the standalone CLI's built entry so we can compare exit codes
// against it. The pre-0.7.0 pure-JS CLI (src/index.js) was replaced by the
// tier-aware TS CLI in d69d7cb; this path went stale with it and the parity
// suite sat red from the v0.7.0 tag until the v0.7.1 repair (GAP-04 class:
// no pre-tag gate caught it). Parity now runs against the sibling's build,
// and skips loudly when the sibling isn't built rather than failing on a
// fresh clone.
const here = path.dirname(fileURLToPath(import.meta.url));
const standaloneCli = path.resolve(here, "..", "..", "vibe-sec-cli", "dist", "cli.js");
const standaloneBuilt = fs.existsSync(standaloneCli);

// Spawn with PATH stripped to node's own directory so the standalone CLI
// cannot find gitleaks/trufflehog and deterministically takes the in-house
// Layer A path — mirroring the `inHouse` probe forced on the re-export side.
function strippedPathEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (k.toUpperCase() !== "PATH") env[k] = v;
  }
  env["PATH"] = path.dirname(process.execPath);
  return env;
}

function standaloneExit(args: string[]): number {
  try {
    execFileSync(process.execPath, [standaloneCli, ...args], {
      stdio: "ignore",
      env: strippedPathEnv(),
    });
    return 0;
  } catch (ex) {
    return (ex as { status?: number }).status ?? -1;
  }
}

describe("CLI exit-code contract", () => {
  it("clean tree → exit 0", () => {
    fs.writeFileSync(path.join(tmp, "hello.ts"), "export const x = 1;\n");
    expect(runCli(["node", "cli", "--root", tmp], silentIo(), inHouse)).toBe(0);
  });

  it("AWS leak at default min-severity (high) → exit 1", () => {
    fs.writeFileSync(path.join(tmp, "config.js"), `const k = "${AWS}";`);
    expect(runCli(["node", "cli", "--root", tmp], silentIo(), inHouse)).toBe(1);
  });

  it("medium-only finding at default min-severity (high) → exit 0", () => {
    // Stripe TEST key is medium; with --min-severity high it should not breach.
    fs.writeFileSync(path.join(tmp, "billing.ts"), `const k = "${STRIPE_TEST}";`);
    expect(runCli(["node", "cli", "--root", tmp], silentIo(), inHouse)).toBe(0);
  });

  it("medium finding with --min-severity medium → exit 1", () => {
    fs.writeFileSync(path.join(tmp, "billing.ts"), `const k = "${STRIPE_TEST}";`);
    expect(
      runCli(["node", "cli", "--root", tmp, "--min-severity", "medium"], silentIo(), inHouse),
    ).toBe(1);
  });

  it("invalid --min-severity → exit 2", () => {
    expect(
      runCli(["node", "cli", "--root", tmp, "--min-severity", "bananas"], silentIo(), inHouse),
    ).toBe(2);
  });

  it("--help → exit 0", () => {
    expect(runCli(["node", "cli", "--help"], silentIo())).toBe(0);
  });

  it("--version → exit 0", () => {
    expect(runCli(["node", "cli", "--version"], silentIo())).toBe(0);
  });
});

// Regression (review PS-5): on the gitleaks path the report carried gitleaks'
// raw `Match` in `preview`, so the full secret was written to audit.json and
// printed under --json. `.vibe-sec/` was also left for a blanket `git add`.
describe("the scan report never holds the raw secret (review PS-5)", () => {
  const gitleaksPresent: ToolProbe = (tool) => ({
    name: tool,
    present: tool === "gitleaks",
    version: tool === "gitleaks" ? "8.30.1" : null,
  });
  const gitleaksReport = (): string =>
    JSON.stringify([
      {
        RuleID: "aws-access-token",
        File: "config.js",
        StartLine: 1,
        StartColumn: 12,
        Secret: AWS,
        Match: `const k = "${AWS}"`,
        Description: "Identified a pattern that may indicate AWS credentials.",
      },
    ]);

  function initRepoWithLeak(): void {
    const git = (args: string[]): void => {
      execFileSync("git", args, { cwd: tmp, stdio: "ignore" });
    };
    git(["init", "-q"]);
    git(["config", "user.email", "test@example.com"]);
    git(["config", "user.name", "Test"]);
    git(["config", "commit.gpgsign", "false"]);
    fs.writeFileSync(path.join(tmp, "config.js"), `const k = "${AWS}";`);
    git(["add", "-A"]);
    git(["commit", "-q", "-m", "init"]);
  }

  it("writes no byte of the secret to audit.json or to --json stdout", () => {
    initRepoWithLeak();
    let stdout = "";
    const io: CliIo = { stdout: (s) => (stdout += s), stderr: () => {}, isTty: false };
    const code = runCli(["node", "cli", "--root", tmp, "--json"], io, {
      probe: gitleaksPresent,
      runner: () => gitleaksReport(),
    });
    expect(code).toBe(1);
    const written = fs.readFileSync(path.join(tmp, ".vibe-sec", "state", "audit.json"), "utf8");
    expect(JSON.parse(written).toolOfRecord).toBe("gitleaks");
    expect(JSON.parse(written).findings).toHaveLength(1);
    expect(written).not.toContain(AWS);
    expect(stdout).not.toContain(AWS);
  });

  it("writes .vibe-sec/.gitignore so the state folder is not committed by a blanket git add", () => {
    initRepoWithLeak();
    runCli(["node", "cli", "--root", tmp], silentIo(), inHouse);
    expect(fs.readFileSync(path.join(tmp, ".vibe-sec", ".gitignore"), "utf8")).toBe("*\n");
    const status = execFileSync("git", ["status", "--porcelain"], { cwd: tmp, encoding: "utf8" });
    expect(status).not.toContain(".vibe-sec");
  });

  it("does not write an ignore file for a report sent outside .vibe-sec/", () => {
    fs.writeFileSync(path.join(tmp, "hello.ts"), "export const x = 1;\n");
    runCli(["node", "cli", "--root", tmp, "--output", path.join(tmp, "out", "report.json")], silentIo(), inHouse);
    expect(fs.existsSync(path.join(tmp, "out", "report.json"))).toBe(true);
    expect(fs.existsSync(path.join(tmp, "out", ".gitignore"))).toBe(false);
    expect(fs.existsSync(path.join(tmp, ".vibe-sec"))).toBe(false);
  });
});

describe.skipIf(!standaloneBuilt)("exit-code parity with the standalone CLI", () => {
  it("clean tree: standalone 0 === re-export 0", () => {
    fs.writeFileSync(path.join(tmp, "hello.ts"), "export const x = 1;\n");
    const standalone = standaloneExit(["--root", tmp, "--output", path.join(tmp, "standalone.json")]);
    const reexport = runCli(
      ["node", "cli", "--root", tmp, "--output", path.join(tmp, "re.json")],
      silentIo(),
      inHouse,
    );
    expect(standalone).toBe(0);
    expect(reexport).toBe(standalone);
  });

  it("AWS leak: standalone 1 === re-export 1", () => {
    fs.writeFileSync(path.join(tmp, "config.js"), `const k = "${AWS}";`);
    const standalone = standaloneExit(["--root", tmp, "--output", path.join(tmp, "standalone.json")]);
    const reexport = runCli(
      ["node", "cli", "--root", tmp, "--output", path.join(tmp, "re.json")],
      silentIo(),
      inHouse,
    );
    expect(standalone).toBe(1);
    expect(reexport).toBe(standalone);
  });

  it("invalid arg: standalone 2 === re-export 2", () => {
    const standalone = standaloneExit(["--min-severity", "bananas", "--root", tmp]);
    const reexport = runCli(
      ["node", "cli", "--root", tmp, "--min-severity", "bananas"],
      silentIo(),
      inHouse,
    );
    expect(standalone).toBe(2);
    expect(reexport).toBe(standalone);
  });
});

// Regression (review X1-3b): an unknown first argument fell through to the
// default scan, so `vibe-sec gate` ran the secrets scan, exited on secrets
// only, and overwrote the audit state in audit.json with the scan report,
// after which the real gate had no audit to read.
describe("unknown commands, and the scan report beside an audit state (review X1-3b)", () => {
  function captureIo(): { io: CliIo; err: () => string; out: () => string } {
    let err = "";
    let out = "";
    return {
      io: { stdout: (s) => (out += s), stderr: (s) => (err += s), isTty: false },
      err: () => err,
      out: () => out,
    };
  }

  const auditFile = (): string => path.join(tmp, ".vibe-sec", "state", "audit.json");
  const scanFile = (): string => path.join(tmp, ".vibe-sec", "state", "scan.json");

  /** The audit state `/vibe-sec:audit` writes: it has a `tier`. */
  function seedAuditState(): string {
    const state = {
      schema_version: 1,
      scanned_at: new Date().toISOString(),
      tier: "public-facing",
      tier_confidence: 0.9,
      score: 0.4,
      gate_pass: false,
      counts: { critical: 1, high: 0, medium: 0, low: 0 },
      findings_total: 1,
      tools_used: ["vibe-sec"],
    };
    fs.mkdirSync(path.dirname(auditFile()), { recursive: true });
    const text = JSON.stringify(state, null, 2) + "\n";
    fs.writeFileSync(auditFile(), text);
    return text;
  }

  it("`gate` is an unknown command: exit 2, says so, writes nothing", () => {
    fs.writeFileSync(path.join(tmp, "config.js"), `const k = "${AWS}";`);
    const c = captureIo();
    expect(runCli(["node", "cli", "gate", "--root", tmp], c.io, inHouse)).toBe(2);
    expect(c.err()).toContain('unknown command "gate"');
    expect(c.out()).toBe("");
    expect(fs.existsSync(path.join(tmp, ".vibe-sec"))).toBe(false);
  });

  it("`gate` leaves an existing audit state byte-identical", () => {
    const before = seedAuditState();
    expect(runCli(["node", "cli", "gate", "--root", tmp], silentIo(), inHouse)).toBe(2);
    expect(fs.readFileSync(auditFile(), "utf8")).toBe(before);
    expect(fs.existsSync(scanFile())).toBe(false);
  });

  it("an unknown command after an option, or after `scan`, is still unknown", () => {
    expect(runCli(["node", "cli", "--root", tmp, "gate"], silentIo(), inHouse)).toBe(2);
    expect(runCli(["node", "cli", "scan", "posture", "--root", tmp], silentIo(), inHouse)).toBe(2);
    expect(fs.existsSync(path.join(tmp, ".vibe-sec"))).toBe(false);
  });

  it("`scan` and the legacy `audit` alias are still the scan", () => {
    fs.writeFileSync(path.join(tmp, "hello.ts"), "export const x = 1;\n");
    expect(runCli(["node", "cli", "scan", "--root", tmp], silentIo(), inHouse)).toBe(0);
    expect(runCli(["node", "cli", "audit", "--root", tmp], silentIo(), inHouse)).toBe(0);
    expect(runCli(["node", "cli", "--root", tmp, "scan"], silentIo(), inHouse)).toBe(0);
  });

  it("the scan does not overwrite an audit state: its report goes to scan.json beside it", () => {
    const before = seedAuditState();
    fs.writeFileSync(path.join(tmp, "config.js"), `const k = "${AWS}";`);
    const c = captureIo();
    expect(runCli(["node", "cli", "--root", tmp], c.io, inHouse)).toBe(1); // exit code unchanged
    expect(fs.readFileSync(auditFile(), "utf8")).toBe(before);
    const report = JSON.parse(fs.readFileSync(scanFile(), "utf8"));
    expect(report.scanner).toBe("vibe-sec");
    expect(report.findings.length).toBeGreaterThan(0);
    expect(c.err()).toContain("holds an audit state");
    expect(c.out()).toContain(path.join(".vibe-sec", "state", "scan.json")); // the banner names the real file
  });

  it("with no audit state the report path is unchanged: audit.json, overwritten run to run", () => {
    fs.writeFileSync(path.join(tmp, "hello.ts"), "export const x = 1;\n");
    runCli(["node", "cli", "--root", tmp], silentIo(), inHouse);
    expect(JSON.parse(fs.readFileSync(auditFile(), "utf8")).scanner).toBe("vibe-sec");
    runCli(["node", "cli", "--root", tmp], silentIo(), inHouse); // a scan report has no tier: replaced
    expect(JSON.parse(fs.readFileSync(auditFile(), "utf8")).scanner).toBe("vibe-sec");
    expect(fs.existsSync(scanFile())).toBe(false);
  });

  it.skipIf(!standaloneBuilt)("the built standalone CLI agrees: `gate` exits 2 and touches nothing", () => {
    const before = seedAuditState();
    expect(standaloneExit(["gate", "--root", tmp])).toBe(2);
    expect(fs.readFileSync(auditFile(), "utf8")).toBe(before);
  });
});
