import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  detectToolOfRecord,
  SECRET_TOOL_CANDIDATES,
  type ToolProbe,
} from "./tool-registry.js";
import {
  parseGitleaksJson,
  parseTrufflehogJsonl,
  type CommandRunner,
} from "./defer.js";
import { scanSecrets } from "../detectors/secrets/index.js";

let tmp: string;
beforeEach(() => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), "vibe-sec-defer-"));
});
afterEach(() => {
  fs.rmSync(tmp, { recursive: true, force: true });
});

const AWS = "AKIA" + "ABCDEFGHIJ234567";

function writeAwsLeak(): void {
  fs.writeFileSync(path.join(tmp, "config.js"), `const k = "${AWS}";`, "utf8");
}

// A second key-shaped string, assembled at runtime like the first.
const AWS_2 = "AKIA" + "ZYXWVUTSRQ765432";

function git(args: string[]): string {
  return execFileSync("git", args, { cwd: tmp, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
}

/** Make tmp a real git repository (gitleaks only runs inside one; review PS-4). */
function initRepo(): void {
  git(["init", "-q"]);
  git(["config", "user.email", "test@example.com"]);
  git(["config", "user.name", "Test"]);
  git(["config", "commit.gpgsign", "false"]);
}

function commitAll(msg: string): void {
  git(["add", "-A"]);
  git(["commit", "-q", "-m", msg]);
}

/** What gitleaks reports for the committed config.js written by writeAwsLeak. */
function gitleaksConfigJsReport(file = "config.js"): string {
  return JSON.stringify([
    { RuleID: "aws-access-key", File: file, StartLine: 1, StartColumn: 11, Secret: AWS, Match: `const k = "${AWS}"` },
  ]);
}

// Mock probes.
const gitleaksPresent: ToolProbe = (tool) => ({
  name: tool,
  present: tool === "gitleaks",
  version: tool === "gitleaks" ? "8.18.0" : null,
});
const noToolsPresent: ToolProbe = (tool) => ({ name: tool, present: false, version: null });

describe("tool-of-record detection", () => {
  it("detects gitleaks first when present (priority order)", () => {
    const presence = detectToolOfRecord(SECRET_TOOL_CANDIDATES, gitleaksPresent);
    expect(presence?.name).toBe("gitleaks");
    expect(presence?.version).toBe("8.18.0");
  });

  it("returns null when no candidate tool is present", () => {
    expect(detectToolOfRecord(SECRET_TOOL_CANDIDATES, noToolsPresent)).toBeNull();
  });
});

describe("gitleaks JSON adapter", () => {
  it("parses gitleaks findings into the neutral shape", () => {
    const json = JSON.stringify([
      {
        RuleID: "aws-access-key",
        File: "src\\config.js",
        StartLine: 12,
        StartColumn: 11,
        Secret: AWS,
        Match: `const k = "${AWS}"`,
        Description: "AWS Access Key",
      },
    ]);
    const findings = parseGitleaksJson(json);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.severity).toBe("critical"); // aws → critical
    expect(findings[0]!.file).toBe("src/config.js"); // backslash normalized
    expect(findings[0]!.match).not.toBe(AWS); // masked
    expect(findings[0]!.line).toBe(12);
  });

  it("returns [] on unparseable gitleaks output", () => {
    expect(parseGitleaksJson("not json")).toEqual([]);
  });

  // Regression (review PS-5): `preview` was gitleaks' raw `Match`, which is the
  // source text with the secret in it, so the unmasked key reached audit.json.
  const anyFieldContains = (f: object, needle: string): boolean =>
    Object.values(f).some((v) => String(v).includes(needle));

  it("masks the secret inside preview and keeps the surrounding context", () => {
    const [f] = parseGitleaksJson(
      JSON.stringify([
        { RuleID: "aws-access-token", File: "config.js", StartLine: 1, StartColumn: 12, Secret: AWS, Match: `const k = "${AWS}"` },
      ]),
    );
    expect(anyFieldContains(f!, AWS)).toBe(false);
    expect(f!.preview).toBe(`const k = "${AWS.slice(0, 6)}…${AWS.slice(-4)}"`);
  });

  it("masks every occurrence when the secret repeats in the match", () => {
    const [f] = parseGitleaksJson(
      JSON.stringify([{ RuleID: "aws-access-token", File: "a.js", StartLine: 1, Secret: AWS, Match: `a="${AWS}"; b="${AWS}"` }]),
    );
    expect(anyFieldContains(f!, AWS)).toBe(false);
  });

  it("masks the whole match when gitleaks gives no Secret field", () => {
    const [f] = parseGitleaksJson(JSON.stringify([{ RuleID: "aws-access-token", File: "a.js", StartLine: 1, Match: AWS }]));
    expect(anyFieldContains(f!, AWS)).toBe(false);
  });

  it("masks the whole match when the Secret is not found inside it", () => {
    const [f] = parseGitleaksJson(
      JSON.stringify([{ RuleID: "aws-access-token", File: "a.js", StartLine: 1, Secret: AWS, Match: `const k = "${AWS_2}"` }]),
    );
    expect(anyFieldContains(f!, AWS)).toBe(false);
    expect(anyFieldContains(f!, AWS_2)).toBe(false);
  });

  it("masks before truncating, so a secret straddling the 160-char cut is not half-shown", () => {
    const pad = "x".repeat(150);
    const [f] = parseGitleaksJson(
      JSON.stringify([{ RuleID: "aws-access-token", File: "a.js", StartLine: 1, Secret: AWS, Match: `${pad}"${AWS}"` }]),
    );
    expect(f!.preview.length).toBeLessThanOrEqual(160);
    // Unmasked, characters 7-9 of the key would sit inside the first 160.
    expect(f!.preview).not.toContain(AWS.slice(0, 9));
  });
});

describe("trufflehog JSONL adapter", () => {
  it("marks verified findings critical", () => {
    const jsonl = [
      JSON.stringify({
        DetectorName: "AWS",
        Raw: AWS,
        Verified: true,
        SourceMetadata: { Data: { Filesystem: { file: "a.ts", line: 3 } } },
      }),
      JSON.stringify({
        DetectorName: "Generic",
        Raw: "maybe",
        Verified: false,
        SourceMetadata: { Data: { Filesystem: { file: "b.ts", line: 9 } } },
      }),
    ].join("\n");
    const findings = parseTrufflehogJsonl(jsonl);
    expect(findings).toHaveLength(2);
    expect(findings[0]!.severity).toBe("critical");
    expect(findings[1]!.severity).toBe("high");
  });
});

// Regression (WSYATM gate run, 2026-10-02): on Windows `npm`, `npx`, `pnpm` and
// `yarn` are .cmd shims. execFileSync refuses to spawn a .cmd without a shell
// (EINVAL since Node 18.20 / 20.12), so the dependency scan silently reported
// "not performed". Real binaries (gitleaks.exe, git.exe) need no shell.
describe("spawnOptionsFor (Windows shims)", () => {
  it("uses a shell for npm-style shims on win32 only", async () => {
    const { spawnOptionsFor } = await import("./defer.js");
    expect(spawnOptionsFor("npm", "win32").shell).toBe(true);
    expect(spawnOptionsFor("npx", "win32").shell).toBe(true);
    expect(spawnOptionsFor("pnpm", "win32").shell).toBe(true);
    expect(spawnOptionsFor("yarn", "win32").shell).toBe(true);
    expect(spawnOptionsFor("gitleaks", "win32").shell).toBe(false);
    expect(spawnOptionsFor("npm", "linux").shell).toBe(false);
    expect(spawnOptionsFor("npm", "darwin").shell).toBe(false);
  });
});

describe("scanSecrets orchestration", () => {
  it("takes the deferral path when gitleaks is present (mocked)", () => {
    initRepo(); // gitleaks is skipped outside a git repository (review PS-4)
    writeAwsLeak();
    const fakeRunner: CommandRunner = (cmd) => {
      expect(cmd).toBe("gitleaks");
      return JSON.stringify([
        {
          RuleID: "aws-access-key",
          File: "config.js",
          StartLine: 1,
          StartColumn: 11,
          Secret: AWS,
          Match: `const k = "${AWS}"`,
        },
      ]);
    };
    const result = scanSecrets(tmp, { probe: gitleaksPresent, runner: fakeRunner });
    expect(result.deferred).toBe(true);
    expect(result.toolOfRecord).toBe("gitleaks");
    expect(result.findings).toHaveLength(1); // both scanners saw it: reported once
    expect(result.filesScanned).toBe(1); // the tree scan always runs beside gitleaks
  });

  it("falls back to in-house Layer A when no tool is present", () => {
    writeAwsLeak();
    const result = scanSecrets(tmp, { probe: noToolsPresent });
    expect(result.deferred).toBe(false);
    expect(result.toolOfRecord).toBe("in-house");
    expect(result.findings.some((f) => f.pattern === "AWS_ACCESS_KEY_ID")).toBe(true);
  });

  // Regression (WSYATM gate run, 2026-10-02): gitleaks exits 1 when it FINDS
  // leaks and still writes its JSON report to stdout. The default runner throws
  // on any non-zero exit, so the deferral threw and the orchestrator fell back
  // to Layer A, silently discarding every gitleaks result. Exit 1 with stdout
  // is the success-with-findings case, not a failure.
  it("keeps gitleaks results when it exits 1 with a JSON report on stdout", () => {
    initRepo();
    writeAwsLeak();
    const exit1Runner: CommandRunner = (cmd) => {
      expect(cmd).toBe("gitleaks");
      const err = new Error("Command failed: gitleaks detect") as Error & { status: number; stdout: string };
      err.status = 1;
      err.stdout = JSON.stringify([
        { RuleID: "aws-access-key", File: "config.js", StartLine: 1, StartColumn: 11, Secret: AWS, Match: `const k = "${AWS}"` },
      ]);
      throw err;
    };
    const result = scanSecrets(tmp, { probe: gitleaksPresent, runner: exit1Runner });
    expect(result.deferred).toBe(true);
    expect(result.toolOfRecord).toBe("gitleaks");
    expect(result.findings).toHaveLength(1);
  });

  it("still falls back when the runner throws with a non-1 status or no stdout", () => {
    initRepo();
    writeAwsLeak();
    const crashRunner: CommandRunner = () => {
      const err = new Error("spawn gitleaks ENOENT") as Error & { status: number | null; stdout: string };
      err.status = null;
      err.stdout = "";
      throw err;
    };
    const result = scanSecrets(tmp, { probe: gitleaksPresent, runner: crashRunner });
    expect(result.deferred).toBe(false);
    expect(result.toolOfRecord).toBe("in-house");
  });

  it("falls back to in-house when the deferral throws", () => {
    initRepo();
    writeAwsLeak();
    const throwingRunner: CommandRunner = () => {
      throw new Error("gitleaks blew up");
    };
    const result = scanSecrets(tmp, { probe: gitleaksPresent, runner: throwingRunner });
    expect(result.deferred).toBe(false);
    expect(result.toolOfRecord).toBe("in-house");
    expect(result.findings.length).toBeGreaterThan(0);
  });
});

// Regression (review PS-4): `gitleaks detect` reads git history only. With
// gitleaks on PATH the orchestrator ran nothing else, so a folder that is not a
// git repository, and any file not yet committed, was never read and the scan
// reported clean. The working tree is always scanned in-house now; gitleaks adds
// the history view when there is a repository for it to read.
describe("scanSecrets covers the working tree when gitleaks is present (review PS-4)", () => {
  it("reports a key in a non-git folder, and does not run gitleaks there", () => {
    writeAwsLeak();
    const calls: string[] = [];
    // What gitleaks 8.30.1 returns in a folder with no repository: exit 0, "[]".
    const runner: CommandRunner = (cmd) => {
      calls.push(cmd);
      return "[]";
    };
    const result = scanSecrets(tmp, { probe: gitleaksPresent, runner });
    expect(result.findings.some((f) => f.file === "config.js" && f.line === 1)).toBe(true);
    expect(calls).not.toContain("gitleaks");
    expect(result.deferred).toBe(false);
    expect(result.toolOfRecord).toBe("in-house");
  });

  it("reports a key in an uncommitted file in a git repo", () => {
    initRepo();
    fs.writeFileSync(path.join(tmp, "README.md"), "# Project\n", "utf8");
    commitAll("init");
    // Written, never committed: gitleaks' history walk cannot see it.
    fs.writeFileSync(path.join(tmp, "new-feature.js"), `const aws_access_key_id = "${AWS_2}";\n`, "utf8");
    const calls: string[] = [];
    const runner: CommandRunner = (cmd) => {
      calls.push(cmd);
      return "[]"; // nothing in history
    };
    const result = scanSecrets(tmp, { probe: gitleaksPresent, runner });
    expect(calls).toContain("gitleaks");
    expect(result.deferred).toBe(true);
    expect(result.toolOfRecord).toBe("gitleaks");
    expect(result.findings.some((f) => f.file === "new-feature.js" && f.line === 1)).toBe(true);
    expect(result.filesScanned).toBeGreaterThan(0);
  });

  it("reports a finding both scanners see once, alongside one only the tree scan sees", () => {
    initRepo();
    writeAwsLeak();
    commitAll("add config");
    fs.writeFileSync(path.join(tmp, "new-feature.js"), `const aws_access_key_id = "${AWS_2}";\n`, "utf8");
    const runner: CommandRunner = () => gitleaksConfigJsReport();
    const result = scanSecrets(tmp, { probe: gitleaksPresent, runner });
    const atConfig = result.findings.filter((f) => f.file === "config.js" && f.line === 1);
    expect(atConfig).toHaveLength(1);
    expect(atConfig[0]!.pattern).toBe("aws-access-key"); // gitleaks' record is kept
    expect(result.findings.filter((f) => f.file === "new-feature.js")).toHaveLength(1);
    expect(result.findings).toHaveLength(2);
  });

  it("matches the same file when gitleaks reports it by a repo-root-relative path", () => {
    initRepo();
    writeAwsLeak();
    commitAll("add config");
    // Scanning a package folder inside a larger repo: gitleaks paths carry the prefix.
    const runner: CommandRunner = () => gitleaksConfigJsReport("packages\\api\\config.js");
    const result = scanSecrets(tmp, { probe: gitleaksPresent, runner });
    expect(result.findings).toHaveLength(1);
  });
});
