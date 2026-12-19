# Security

## 1. Model in one paragraph

Customer data never touches the control plane, and cloud credentials never leave the agent host. The control plane is a coordination and
evidence system; the agent is the only component that reads or writes customer data. Humans authenticate to the product with product-owned
identities. Machines authenticate with keys. Anything that can move data must be signed by the control plane **and** approved by a second person, and
the agent re-verifies both before acting.

## 2. Authentication and access control

| Control | Implementation |
|---|---|
| Passwords | Argon2id (argon2-cffi defaults); 12-128 characters; block list of common passwords plus optional breached-password file; must not contain the email name; no composition rules (NIST SP 800-63B approach) |
| MFA | TOTP mandatory for every account; replay-protected (each 30 s step usable once); +/-1 step tolerance. Secrets stored AES-256-GCM encrypted with the data key |
| Recovery | 10 single-use recovery codes, stored as HMAC with the data key; shown once |
| Login | Identifier-first; one generic error for unknown user, wrong password, wrong code, locked or disabled account; a dummy hash is verified for unknown users to equalise timing |
| Brute force | 5 failures lock the account 15 minutes; 20 login attempts per 5 minutes per IP. Every failure is audited |
| Sessions | 256-bit random token, only its SHA-256 stored; idle timeout 30 min, absolute 8 h; revoked on password change, deactivation, admin action; `HttpOnly`, `SameSite=Strict`, `Secure`, `__Host-` prefix |
| CSRF | Per-session token on every state-changing form; double-submit cookie for pre-login forms |
| RBAC | Three roles, one per user (DB constraint). Server-side checks on every route; engineers get 404 (not 403) for others' jobs |
| Step-up | Approving or rejecting a plan, and changing a password, re-check password + a fresh TOTP |
| Separation of duties | Creator cannot approve; approver role is separate from engineer; MFA reset needs a second admin; last admin cannot be removed |
| One-time links | Invite / re-enrol / reset tokens are 256-bit, single-use, expiring, stored hashed, superseded when re-issued |

## 3. Web application hardening

* CSP `default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`: **no inline script or style anywhere**
  (a test fails the build if one appears). The only script (`static/app.js`) implements copy-to-clipboard.
* HSTS, `X-Content-Type-Options`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, restrictive `Permissions-Policy`, `Cache-Control: no-store`.
* No third-party assets: no CDN, fonts, analytics (a test checks all templates and static files).
* Output encoding by Jinja2 autoescape; flash messages come from a fixed server-side map, never from user input.
* API docs/OpenAPI endpoints disabled. Rate limiting is in-process (single worker by design).

## 4. Agent trust model

| Property | How |
|---|---|
| Agent identity | Single-use registration token (24 h) -> long random agent key; only its hash is stored; revocable |
| Server identity | Agent **pins** the control plane's Ed25519 key fingerprint at registration and aborts on mismatch |
| Job authenticity | Each job spec is signed (Ed25519), has an expiry (15 min) and is addressed to one agent |
| Authorisation | Migration specs embed an **approval proof** signed by the control plane: job id, plan hash, approver, creator, expiry. The agent refuses if the signature, job, plan hash, expiry, decision or approver!=creator check fails |
| Sovereignty | The agent applies its own local allow-list (regions, OVHcloud endpoint form) independently of what the spec says |
| Least data | Agent reports only counts, sizes and flag totals; the control plane whitelists and coerces every field and drops anything else (a test sends object names and verifies they are never stored) |
| Credential handling | Read from environment variables on the agent host, passed to rclone via its environment, never on a command line, never transmitted, never in logs or audit |
| Safe operations | `rclone copy` only (never sync/delete); target buckets are never created implicitly; verification via `rclone check --one-way`; error text is classified, not forwarded |
| Transport | HTTPS required (plain HTTP only to localhost); optional mTLS at the edge; agent has no listening port |

## 5. Audit

Append-only (database triggers reject UPDATE/DELETE) and hash-chained (each event includes the previous event's SHA-256). `Verify chain` recomputes everything.
Secrets are redacted by key name before storage. Recorded: sign-ins and failures, lockouts, MFA events, invitations, role changes, resets, agent lifecycle, job creation,
sovereignty violations, discovery, approvals (with plan hash), migration start/finish, break-glass CLI use.
The log proves tampering **happened** only if the head hash is also kept somewhere the database owner cannot edit; export it on a schedule.

## 6. Cryptography summary

Argon2id (passwords) | AES-256-GCM (TOTP secrets, AAD-bound) | HMAC-SHA-256 (recovery codes) | SHA-256 (session/one-time token storage, audit chain, plan hash) |
Ed25519 (job and approval signatures) | TLS 1.3 at the edge (Caddy). All from the `cryptography` and `argon2-cffi` libraries; nothing home-made.

## 7. Known limitations (read before using with real data)

1. **Not tested against real Azure or OVHcloud.** The rclone backends are exercised only through the local backend; the Azure/S3 option mapping follows the rclone and OVHcloud documentation but is unproven here.
2. **Docker images, Compose files and the Caddy configs have not been built or run.** PostgreSQL is untested.
3. **Archive-tier detection is not implemented**: the agent always reports `archive_tier = 0`, so archived Azure blobs would surface as copy errors, not as a planning blocker.
4. **Declared, not discovered, regions.** The source region comes from the agent's configuration; V1 does not query Azure Resource Manager to confirm where a storage account really lives. The target check uses the endpoint host (`s3.<region>.io.cloud.ovh.net`), which is derived from the OVHcloud documentation.
5. **The "AI assessment" is rule-based.** Planning is explainable heuristics; estimates are uncalibrated.
6. **Audit is tamper-evident, not tamper-proof** (section 5). Account lockout can be used to annoy a user (a deliberate trade-off).
7. **In-process rate limiting and a single writer.** Do not run several control-plane replicas.
8. **No email.** One-time links are delivered by an admin. **No SSO** (OIDC/SAML tables are reserved, empty).
9. **Agent key theft** lets an attacker poll for jobs and submit false status for that agent until revoked; it cannot forge a signed or approved job. Use mTLS and revoke on suspicion.
10. **Agent host compromise** exposes the credentials that host holds. Scope them tightly. The `rclone-bin` PyPI wheel is a convenient build of rclone; for regulated production, pin and verify an rclone release you have vetted.
11. **Hash fallbacks:** if source and target share no checksum type, `rclone check` verifies size only; the result message says how many objects.
12. No penetration test or independent review has been done.

## 8. Regulatory mapping (supporting evidence, not certification)

This table shows where the product *supports* controls an organisation must still own in its own risk framework. Using it does not by itself make anyone compliant.

| Regulation | Supporting capability |
|---|---|
| **NIS2** (Art. 21 measures) | MFA for all users; access control and least privilege; cryptography at the edge (TLS 1.3) and at rest for secrets (AES-256-GCM); logging and monitoring evidence; supply-chain hygiene via pinned dependencies. *Gap:* data-at-rest encryption of the customer's buckets and customer-managed keys are configured on Azure/OVHcloud, not by this tool |
| **DORA** (ICT risk, third-party, resilience) | Continuous audit logging; documented approval and change control with separation of duties; reversible copy-only method (source untouched) supports exit planning; evidence export via audit log. *Gap:* no automated fallback/exit orchestration, register-of-information, or incident reporting in V1 |
| **GDPR** (Art. 5, 25, 32, 44+) | Data minimisation by design (no object names or contents in the control plane); EU-only target enforcement; access controls and audit. *Gap:* transfer analysis for the source cloud, DPAs and RoPA remain organisational duties |
| **Cyber Resilience Act** | Pinned dependency versions, no unused network calls, secure defaults, reproducible tests. *Gap:* no SBOM generation, vulnerability-handling process or signed releases yet |

## 9. Reporting and hardening follow-ups

Before production: independent security review/pen test; build and sign releases with an SBOM; add external anchoring of the audit head; add SSO and email delivery if required;
add Azure Resource Manager lookup to verify source regions; implement archive-tier detection; calibrate estimates with pilot data.
