# AppSec Pipeline on OWASP Juice Shop

A GitHub Actions security pipeline that runs **SAST, secret scanning and dependency scanning** on every push, **tunes out noise** based on sampled evidence, and **routes grouped findings into ServiceNow** as de-duplicated tickets through a Python integration. Every finding is backed by **manual triage** that separates exploitable vulnerabilities from scanner noise.

Target: a fork of [OWASP Juice Shop](https://github.com/juice-shop/juice-shop), an intentionally vulnerable web application used for security training. The original project README is preserved in [README.juice-shop.md](README.juice-shop.md).

> ⚠️ Juice Shop is deliberately insecure. Do not deploy it anywhere reachable from the internet.

## At a glance

| Stage | Result |
|---|---|
| Raw scanner alerts | **329** |
| After evidence-based tuning | **149** (−55%) |
| After grouping into actionable tickets | **73** ServiceNow incidents |
| Findings triaged in depth | **5** ([FINDINGS.md](FINDINGS.md)) |

## Architecture

```mermaid
flowchart LR
    A[git push / PR] --> B[GitHub Actions]
    B --> C[Semgrep<br/>SAST]
    B --> D[gitleaks<br/>secrets, full history]
    B --> E[Trivy<br/>dependencies]
    C --> F[SARIF upload]
    D --> F
    E --> F
    F --> G[GitHub Code Scanning]
    G --> H[Python integration<br/>fetch · normalize · group]
    H --> I[ServiceNow<br/>incidents, de-duplicated]
    G --> J[Manual triage<br/>FINDINGS.md]
```

## 1. Scanning pipeline

| Stage | Tool | What it checks |
|---|---|---|
| SAST | [Semgrep](https://semgrep.dev) (`p/owasp-top-ten`, `p/javascript`, `p/typescript`) | Risky code patterns: injection, `eval`, insecure config, Terraform misconfiguration |
| Secret scanning | [gitleaks](https://github.com/gitleaks/gitleaks) | Keys, tokens and passwords across the **entire git history** |
| SCA | [Trivy](https://github.com/aquasecurity/trivy) | Third-party npm packages with known vulnerabilities |

Design choices:
- **Least-privilege workflow token** (`contents: read`, `security-events: write`).
- **Scans report, don't block.** Findings go to the Security tab for triage instead of failing every build on a codebase that is vulnerable by design.
- **Full-history secret scanning.** Deleting a file doesn't remove a secret, so every commit is scanned.
- **Lockfile generated in CI** with `--ignore-scripts`, so Trivy sees exact dependency versions without running package install scripts.

Workflow: [`.github/workflows/security-scan.yml`](.github/workflows/security-scan.yml)

## 2. Noise reduction

| Scanner | Before | After | Change |
|---|---|---|---|
| gitleaks | 223 | 53 | −76% |
| Semgrep | 37 | 27 | −27% |
| Trivy | 69 | 69 | — (grouped in step 3 instead) |
| **Total** | **329** | **149** | **−55%** |

How:
- **Measured before excluding.** Counted alerts per folder first. Translation files held 0 alerts, so they were *not* excluded; `test/` held 76% of secret alerts.
- **Sampled before suppressing.** Opened alerts from each candidate folder: test "passwords" were demo-user values (one was the test user's email, Base64-encoded), and a TOTP seed traced back to seeded demo data. `data/static/codefixes/` holds training-game snippets that are displayed, never executed.
- **Excluded by folder, suppressed by fingerprint.** `test/` and `data/static/codefixes/` excluded in [`.gitleaks.toml`](.gitleaks.toml) and [`.semgrepignore`](.semgrepignore); the one confirmed false positive outside them (F-01) suppressed by its exact fingerprint in [`.gitleaksignore`](.gitleaksignore).
- **Kept infrastructure code in scope**, because it contained two real findings (F-04, F-05).
- **Caught a regression.** A custom `.semgrepignore` replaces Semgrep's built-in defaults, so the first tuning commit *added* two alerts in `test/` until it was restored.
- **Did not use Trivy's `--ignore-unfixed`.** It would have hidden marsdb (F-02), a critical vulnerability with no patched version.

## 3. ServiceNow integration

A Python script ([`integration/`](integration/)) turns code scanning alerts into ServiceNow incidents.

1. **Fetch** all open alerts from the GitHub Code Scanning REST API, following pagination.
2. **Normalize** each alert into a flat record (number, tool, package, rule, severity, file, line, link), handling fields that are missing or null.
3. **Group** findings so that **one ticket = one fix**, turning **149 open alerts into 73 tickets** (−51%):

   | Tool | Grouped by | Why |
   |---|---|---|
   | Trivy | package | It flags packages with known vulnerabilities, and one fix (upgrading to a secure version or switching packages) resolves every CVE in that package, e.g. 25 `tar` CVEs → 1 ticket |
   | Semgrep | rule + file | It flags risky code; rewriting that pattern safely in one file is one fix |
   | gitleaks | rule + file + line | Each secret needs one rotation; false positives were already filtered out during tuning |

4. **Create** an incident per group, with urgency/impact set from the **worst** severity in the group.
5. **De-duplicate:** each group's key is hashed into a fixed-length `correlation_id`; before creating a ticket, the script checks for an *active* incident with that ID. Re-running creates nothing new; a finding that reappears after its ticket closes gets a fresh ticket.

Security choices:
- **No credentials in code.** GitHub and ServiceNow credentials come from environment variables.
- **Least-privilege GitHub token:** fine-grained, this repo only, code scanning read-only.
- **Dedicated ServiceNow integration account** (`appsec_integration`): API-only (no UI login), with only the `itil` and `snc_basic_auth_api_access` roles, instead of `admin`.

**Troubleshooting note:** the first ServiceNow call returned `401` despite a correct password. I verified the stored password matched exactly, reproduced the failure with `curl` to rule out my code, and traced it to a platform change: new ServiceNow instances block Basic auth unless the account has the `snc_basic_auth_api_access` role.

### Running it

```powershell
pip install requests
$env:GITHUB_TOKEN = '...'      # fine-grained, code scanning read-only
$env:SN_INSTANCE  = 'devXXXXX'
$env:SN_USER      = 'appsec_integration'
$env:SN_PASSWORD  = '...'
python integration/fetch_alerts.py
```

## Highlighted findings

Full write-ups with evidence and remediation: **[FINDINGS.md](FINDINGS.md)**

| ID | Source | Finding | Verdict |
|---|---|---|---|
| F-01 | gitleaks | "Generic API key" in a deleted `.travis.yml` from the project's old CI history | False positive: encrypted Travis CI value |
| F-02 | Trivy | Critical code injection in `marsdb` (GHSA-5mrr-rgp6-x4gr), no patched version | True positive: traced to 3 call sites, 2 exploitable (data exposure, DoS); 1 mitigated by `Number()` |
| F-03 | Semgrep | `eval()` on user-controlled username in `routes/userProfile.ts` | True positive: stored server-side template injection → RCE, plus stored XSS |
| F-04 | Semgrep | Internet-facing AWS load balancer forwards plain HTTP instead of redirecting to HTTPS | True positive in config; not deployed, low current risk |
| F-05 | Manual review | Hardcoded TLS private key in Terraform | True positive: key must be treated as compromised and rotated |

## Key takeaways

- **The scanners complement each other.** Each found a class of issue the others couldn't: dependencies, code patterns, secrets in history.
- **Scanners flag patterns; triage confirms impact.** Trivy rated marsdb critical, but only code tracing showed which call sites were actually exploitable.
- **Severity labels don't compare across tools.** Prioritization needs reachability and impact, not raw scanner ratings.
- **Measure before tuning, and re-measure after.** The data overturned my guess about where the noise was, and the "after" count caught a regression.
- **Tickets should map to fixes, not alerts.** Grouping cut 149 alerts to 73 actionable tickets without hiding anything.

## Roadmap

- [x] **Stage 1:** SAST, secret scanning and SCA in CI with triage
- [x] **Noise reduction:** evidence-based exclusions and fingerprint suppression
- [x] **Stage 2:** GitHub → ServiceNow integration with grouping and de-duplication
- [ ] **Stage 3:** Deploy to AWS with Terraform via GitHub OIDC; add IaC scanning (KICS)
- [ ] **Stage 4:** Retries and rate-limit handling, scheduled runs, pipeline health alerts and runbooks

## Credits

Built on [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) by Björn Kimminich and contributors (MIT License). Pipeline, configuration, integration and triage by [Travis Myers](https://github.com/travisrm).
