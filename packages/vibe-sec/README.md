# Vibe Sec

**Security scanner and fix generator for vibe-coded apps.**

Vibe-coded applications ship with a predictable, classifiable set of security gaps. Vibe Sec scans for the fingerprint, prioritizes findings by app type and deployment context, and generates fixes proportional to what the app actually needs — not to an abstract security ideal.

## Status

Vibe Sec is a Claude Code plugin: nine commands whose SKILLs carry the rules for a tier-calibrated security audit across twelve concerns (secrets, dependencies, auth, config and the rest), plus a pass/fail gate, fix routing and a threat model. The TypeScript in `src/` implements the detectors, the scoring and the gate, but a marketplace install does not include a built copy of it, so there the agent does the work by reading your repo against those rules, and says so in its output. Known limits: the code detectors read JavaScript and TypeScript only, a concern that cannot be assessed on your stack is reported as not assessed (the score does not lower for it, so read the report and not only the number), and the gate exits 2 when there is no fresh audit to read.

[framework.md](./framework.md) is the original design thesis. Where it and this section differ, this section is current.

## What it will do (v1)

- **Layer 1 — Hygiene:** Secrets detection, `.gitignore` audit, security headers, dependency CVE audit, CORS config review, security-related `console.log` leakage
- **Layer 2 — Architecture:** Auth flow review, input validation detection, authorization check audit
- **Automated fixes** for Layer 1 findings with confidence ≥ 0.9
- **Guided fix templates** for Layer 2 findings
- **CI check command** that pass/fails against the app's security tier
- **Classification-driven prioritization** — same finding might be critical for a payment API and informational for a static site
- **Level 2 self-evolution** — persistent profile + session memory

## What it won't be (v1)

- A penetration testing tool
- A WAF or runtime security solution
- A compliance certification tool (maps to frameworks, doesn't certify)
- A replacement for professional security review on high-stakes systems

## Relationship to other Vibe plugins

- **Vibe Doc** — Vibe Sec findings feed into threat model doc generation
- **Vibe Test** — Vibe Sec findings suggest security-specific test cases for Vibe Test
- **Vibe Cartographer** — the security verification step in `/checklist` is where Vibe Sec plugs in for the full development lifecycle

## License

MIT
