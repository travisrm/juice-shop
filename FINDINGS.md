# Security Findings Triage

Pipeline: `.github/workflows/security-scan.yml` (Semgrep SAST, gitleaks secret scanning, Trivy SCA)
Target: fork of [OWASP Juice Shop](https://github.com/juice-shop/juice-shop), an intentionally vulnerable web app

## Summary
Counts are open alerts before → after tuning. Triage covers findings examined in depth.

| Source | Alerts (before → after) | Triaged | True positive | False positive |
|---|---|---|---|---|
| Semgrep (SAST) | 37 → 27 | 2 | 2 (F-03, F-04) | 0 |
| gitleaks (secrets) | 223 → 53 | 1 | 0 | 1 (F-01) |
| Trivy (SCA) | 69 → 69 | 1 | 1 (F-02) | 0 |
| Manual review | — | 1 | 1 (F-05) | 0 |
| **Total** | **329 → 149** | **5** | **4** | **1** |

## Triaged findings

### F-00: <short title, e.g. "SQL injection in login route">
- Scanner / rule: Scanner `<rule id>`
- Location: `routes/login.ts:34`
- Severity (scanner): High
- Verdict: True positive | False positive | Accepted risk
- Evidence: What in the code proves the verdict. Does user input actually reach this line? Is it sanitized first?
- Impact: What an attacker could do if this is real.
- Remediation: The specific code change (e.g. "use a parameterized query instead of string concatenation"), with a snippet if short.

### F-01: Generic API key in historical .travis.yml
- Scanner / rule: gitleaks generic-api-key
- Location: .travis.yml:8 @ commit 8a47427 (file since deleted)
- Severity (scanner): Warning
- Verdict: False positive
- Evidence: Value is a Travis CI secure entry, encrypted with Travis's repo-specific public key and only decryptable by Travis. The file was removed when the project left Travis CI.
- Impact: None. The ciphertext can't be used to authenticate.
- Remediation: None needed. Dismiss as "False positive" in GitHub with a short note. General lesson: a real secret found in history must be rotated, not just deleted.

### F-02: Code injection via marsdb $where (GHSA-5mrr-rgp6-x4gr)
- Scanner / rule: Trivy GHSA-5mrr-rgp6-x4gr
- Location: dependency marsdb@0.6.11; reachable from routes/chat.ts:150:   return await db.reviewsCollection.find({ $where: 'this.product == ' + productId }) as Review[]
routes/showProductReviews.ts:36:   db.reviewsCollection.find({ $where: 'this.product == ' + id }).then((reviews: Review[]) => {
routes/trackOrder.ts:18:   db.ordersCollection.find({ $where: `this.orderId === '${id}'` }).then((order: any) => {
- Severity (scanner): Critical
- Verdict: True positive, reachable
- Evidence: marsdb runs $where strings through JavaScript's Function constructor. 
   - chat.ts:150, not exploitable, mitigated by Number(id) in line 149
   - trackOrder.ts:18, req.params.id is only truncated to 60 characters (when the reflected-XSS challenge is enabled, the default) and then placed inside quotes in the $where string. A payload like ' || true || ' breaks out of the quotes. chat.ts:150 is mitigated by Number(id). 
   - showProductReviews.ts:36, req.params.id is only truncated to 40 characters (when the NoSQL challenge is enabled, the default) and concatenated unquoted into $where, so input runs directly as JavaScript. The route's timing check (>2 s) shows the intended exploit is denial of service.
- Impact: 
   - Remote code execution / NoSQL injection: read or alter data, potentially take over the server. trackOrder.ts -> Any visitor can read every customer's order data, and run arbitrary JavaScript inside the query engine (60-character limit).
   - Denial of service: Because Node is single-threaded, one request can block the server for all users. showProductReviews.ts -> Any visitor can send a short loop and overload the server (40 character limit)
- Remediation: (1) Replace $where with an equality query, find({ orderId: String(id) }), so input is compared as a value and never executed. (2) Always apply the allowlist regex, not just when the challenge is off. (3) Long term, replace marsdb; it has no patched version.
- Reachable sinks: showProductReviews.ts:36 and trackOrder.ts:18 (with challenge enabled, enabled by default). chat.ts:150 is mitigated: input is converted with Number() before concatenation.

### F-03: Server-side template injection → RCE via eval() on username
- Scanner / rule: Semgrep javascript.lang.security.audit.code-string-concat
- Location: routes/userProfile.ts:65
- Severity (scanner): Error (highest)
- Verdict: True positive. Exploitable in the default configuration.
- Evidence: username comes from the user's saved profile (user.username). If it contains #{...}, the inner text is extracted with substring(2, length - 1) and passed to eval(). The ESLint no-eval rule is deliberately disabled on that line. The result is then put into the page's HTML without escaping.
- Impact: Stored RCE on the server (any authenticated user can run arbitrary JavaScript as the app process), plus stored XSS against anyone who views the profile.
- Remediation: Remove eval, and never execute user-supplied text. HTML-escape the username before putting it in the template (or use a template engine that escapes by default). In CI, block eval and require security review for any eslint-disable on security rules.

### F-04: Internet-facing load balancer serves plain HTTP with no redirect to HTTPS
- Scanner / rule: Semgrep terraform.aws.security.insecure-load-balancer-tls-version.insecure-load-balancer-tls-version
- Location: terraform/networking.tf:160, infrastructure/terraform/networking.tf :160, data/static/codefixes/iacLeakedKeyChallenge_3_correct.tf :159 (duplicate files)
- Severity (scanner): Warning
- Verdict: True positive. The configuration is insecure as written.
- Context: Part of Juice Shop's intentionally vulnerable "Misplaced IaC Files" and "Vulnerable Infrastructure" challenges, which are not deployed by default. Nothing in the actual website runs the Terraform. In a real deployment, this would expose all HTTP traffic to interception.
- Evidence:
   - 'aws_lb_listener "http"' (line 160): listens on port 80 with 'protocol = "HTTP"' and default_action 'type = "forward"', so plaintext traffic is passed to the app instead of redirected.
   - 'aws_lb "juice_shop"' (line 124): 'internal = false', internet-facing.
   - Security group ingress (line 72): port 80 open to 0.0.0.0/0 (any IPv4 address).
   - 'aws_lb_listener "https"' (line 187) already uses 'ELBSecurityPolicy-TLS13-1-2-2021-06', so the TLS version in Semgrep's message is not the issue. The issue is that port 80 never sends users to it.
- Deployment: Terraform file is never called and the live website is not verifiable. In a real environment I would confirm with curl -I (expect 301) and aws elbv2 describe-listeners
- Impact: A malicious actor on the network path (public wifi, ISP) could read or modify data sent via HTTP, performing a man-in-the-middle attack. They could steal login credentials, session tokens, personal data in requests. Current real world risk is low as this terraform file is not deployed, but someone could deploy this later as infrastructure code gets copied and reused.
- Remediation: For best practice we should change the default action type to "redirect"  and redirect to port 443, HTTPS and status_code="HTTP_301" per the lb_listener terraform documentation. Lower urgency due to not being an actively exploitable vulnerability.
- OWASP: A02: Security Misconfiguration + A04: Cryptographic Failures

### F-05: Hardcoded TLS private key in Terraform
- Scanner / rule: Manual review (found while triaging F-04). gitleaks: flagged
- Location: `infrastructure/terraform/networking.tf:168` and `terraform/networking.tf:168` (identical files), plus display-only variants in `data/static/codefixes/iacLeakedKeyChallenge_*.tf`
- Severity (assessed): High
- Verdict: True positive. The private key is committed to the repo in plaintext.
- Context: Intentionally planted for Juice Shop's "Login Cloud Admin" challenge (commit `e434ba50`, "based on RSA key leak"); the line is tagged `vuln-code-snippet vuln-line iacLeakedKeyChallenge`. The Terraform is not deployed by default (see F-04).
- Evidence: `aws_iam_server_certificate "juice_shop_tls"` sets `private_key` to an inline `-----BEGIN RSA PRIVATE KEY-----` string instead of loading it from a secret store. This is the certificate the HTTPS listener in F-04 uses.
- Impact: Anyone with read access to the repo, or to any clone or fork of it, has the server's private key. They could impersonate the site to users and intercept HTTPS traffic. Deleting the line doesn't help; the key stays in git history.
- Remediation: Treat the key as compromised: revoke the certificate and issue a new key pair. Remove the key from code and load it from a secret store (e.g., AWS Secrets Manager), or use an AWS Certificate Manager (ACM) certificate so no private key is handled in code. Add a pre-commit secret scan to block private keys.
- OWASP: A04 Cryptographic Failures

## What I learned
- Where the scanners overlapped or disagreed
   - Each scanner looks at a different layer, so they complemented more than they overlaped. Ex: Trivy flagged marsdb, but didn't check if Juice Shop used the exploitable part. Semgrep did not catch the dangerous code, so it still had to be researched. Each scanner used it's own severity scale: Trivy: Critical, Semgrep: Error, gitleaks: Warning. You can't sort 314 alerts across three tools by severity and trust the order.
- Most common causes of false positives
   - Most noice came from gitleaks "generic-api-key", producing most alerts, mostly from test data, translations and encrypted CI values.
- What I'd tune in the pipeline next (rule exclusions, severity thresholds, failing the build on High)
   - Tune gitleaks with an allowlist, fail the build on new High/Critical findings only, and check whether a Semgrep rule for $where concatenation would catch the gap Trivy exposed.
- What I did tune in the pipeline
   - Measure before excluding anything: my guess that translation files were noisy was wrong (0 alerts), while test/ held 76% of secret alerts.
   - A custom .semgrepignore replaces Semgrep's defaults, so my first tuning change added two alerts until I re-excluded test/.
   - Trivy's 69 alerts can't be reduced by excluding folders; they're real packages. Grouping them by package is a ticketing problem (Stage 2).

## What I learned (Updated)
- **The scanners complemented each other more than they overlapped.** Trivy found a vulnerable dependency (marsdb), Semgrep found dangerous code (`eval` on user input), and gitleaks found secret-like values in git history. No single tool would have found all three.
- **Scanners flag patterns; people confirm impact.** Trivy rated marsdb critical, but only tracing the code showed which of three `$where` calls were exploitable (2 of 3; `chat.ts` was protected by `Number()`).
- **Severity labels don't compare across tools.** Each scanner uses its own scale, so prioritization needs a common standard (reachability + impact), not the raw labels.
- **Config findings need different questions than code findings.** For Terraform, the question isn't "where does input come from?" but "who can reach this, and is it actually deployed?" (F-04).
- **Manual review still finds things.** The hardcoded private key (F-05) turned up while reading the code for F-04.
- **Age isn't evidence either way.** An old secret can still be live, and a long-unrotated one isn't proof it's fake. What matters is whether it grants access to a real system.
- **Measure before tuning, and re-measure after.** My guess that translation files were noisy was wrong (0 alerts), while `test/` held 76% of secret alerts. A custom `.semgrepignore` replaced Semgrep's defaults and briefly *added* alerts, which only the "after" count revealed.
- **Some noise reduction hides real risk.** Trivy's `--ignore-unfixed` would have suppressed marsdb, a critical vulnerability with no patch.
