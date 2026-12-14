## AppSec Pipeline on OWASP Juice Shop

A GitHub Actions security pipeline that runs **SAST, secret scanning and dependency scanning** on every push, uploads results to GitHub Code Scanning, and is paired with **manual triage** that separates exploitable vulnerabilities from scanner noise.

Target: a fork of [OWASP Juice Shop](https://github.com/juice-shop/juice-shop), an intentionally vulnerable web application used for security training. The original project README is preserved in [README.juice-shop.md](README.juice-shop.md).

> ⚠️ Juice Shop is deliberately insecure. Do not deploy it anywhere reachable from the internet.

## Pipeline

```mermaid
flowchart LR
    A[git push / PR] --> B[GitHub Actions]
    B --> C[Semgrep<br/>SAST]
    B --> D[gitleaks<br/>secrets, full history]
    B --> E[Trivy<br/>dependencies / CVEs]
    C --> F[SARIF upload]
    D --> F
    E --> F
    F --> G[GitHub Code Scanning]
    G --> H[Manual triage<br/>FINDINGS.md]
```

| Stage | Tool | What it checks |
|---|---|---|
| SAST | [Semgrep](https://semgrep.dev) (`p/owasp-top-ten`, `p/javascript`, `p/typescript`) | Risky code patterns: injection, `eval`, insecure config |
| Secret scanning | [gitleaks](https://github.com/gitleaks/gitleaks) | Keys, tokens and passwords across the **entire git history** |
| SCA | [Trivy](https://github.com/aquasecurity/trivy) | Third-party npm packages with known vulnerabilities |

Design choices:
- **Least-privilege workflow token** (`contents: read`, `security-events: write`).
- **Scans report, don't block.** Findings go to the Security tab for triage instead of failing every build on a codebase that is vulnerable by design.
- **Full-history secret scanning.** Deleting a file doesn't remove a secret, so every commit is scanned.
- **Lockfile generated in CI** with `--ignore-scripts` so Trivy sees exact dependency versions without running package install scripts.

Workflow: [`.github/workflows/security-scan.yml`](.github/workflows/security-scan.yml)

## Results

| Scanner | Alerts (initial run) | Alerts (after tuning) |
|---|---|---|
| Semgrep | [37] | [27] |
| gitleaks | [223] | [53] |
| Trivy | [69] | [69] |
| **Total** | **[329]** | **[149]** | [-55%] |

Tuning: Reduced open alerts from 329 to 149 (−55%). Excluded test/ and data/static/codefixes/ after sampling confirmed demo credentials and never-executed training snippets, and suppressed one confirmed false positive (F-01) by fingerprint. Infrastructure code stayed in scope since it contained two real findings (F-04, F-05).

## Highlighted findings

Full write-ups with evidence and remediation: **[FINDINGS.md](FINDINGS.md)**

| ID | Scanner | Finding | Verdict |
|---|---|---|---|
| F-01 | gitleaks | "Generic API key" in a deleted `.travis.yml` from the project's old CI history | False positive: encrypted Travis CI value |
| F-02 | Trivy | Critical code injection in `marsdb` (GHSA-5mrr-rgp6-x4gr), no patched version | True positive: traced to 3 call sites, 2 exploitable (data exposure, DoS); 1 mitigated by `Number()` |
| F-03 | Semgrep | `eval()` on user-controlled username in `routes/userProfile.ts` | True positive: stored server-side template injection → RCE, plus stored XSS |

## Key takeaways

- **The scanners complement each other.** Each found a class of issue the others couldn't see: dependencies, code patterns, secrets in history.
- **Scanners flag patterns; triage confirms impact.** Trivy rated marsdb critical, but only code tracing showed which call sites were actually exploitable.
- **Severity labels don't compare across tools.** Prioritization needs reachability and impact rather than raw scanner ratings.
- **Noise concentrates in a few rules.** Most gitleaks alerts came from one generic rule hitting test data and translations, so tuning is the first job after adding a scanner.

## Roadmap

- [x] **Stage 1:** SAST, secret scanning and SCA in CI with triage
- [ ] **Stage 2:** Python integration that pulls findings from the GitHub API, deduplicates them and opens tickets in ServiceNow
- [ ] **Stage 3:** Deploy to AWS with Terraform via GitHub OIDC; add IaC scanning (KICS)
- [ ] **Stage 4:** Dashboard and alerting for pipeline health; failure runbooks

## Credits

Built on [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) by Björn Kimminich and contributors (MIT License). Pipeline, configuration and triage by [Travis Myers](https://github.com/travisrm).
