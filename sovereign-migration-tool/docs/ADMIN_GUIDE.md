# Admin guide

## 1. Roles and permissions

One role per person in V1 (enforced by a database constraint). An admin cannot change or deactivate their own account, and the last active admin cannot be removed.

| Capability | Tenant admin | Migration engineer | Compliance approver |
|---|:-:|:-:|:-:|
| Sign in with password + TOTP | yes | yes | yes |
| Create jobs, re-run discovery | no | yes (own) | no |
| See jobs | all | own only | all |
| Start / cancel a job | any job | own | no |
| Approve or reject a plan | no | no | yes (not own jobs) |
| Invite / deactivate users, change roles | yes | no | no |
| Reset passwords (issue link) | yes | no | no |
| Request MFA reset / decide one raised by another admin | yes | no | no |
| Register / revoke agents | yes | no | no |
| Read tenant audit log, verify chain | yes | no | yes |
| View sovereignty settings | yes | no | no |

Separation of duties built in: a job's creator can never approve it; an MFA reset needs two different admins; approvals need a fresh password + TOTP.

## 2. The admin portal

| Page | Path | What it does |
|---|---|---|
| Dashboard | `/dashboard` | Active/invited users, agents online, pending admin approvals, recent jobs and activity |
| Users | `/admin/users` | Invite (email, name, role). Lists status, MFA state, last sign-in |
| User detail | `/admin/users/<id>` | Change role; new invitation link; password-reset link; sign out everywhere; deactivate / reactivate; request MFA reset; recent events |
| Approvals | `/admin/approvals` | Second-admin decisions. You cannot decide your own request |
| Agents | `/admin/agents` | Create one-time registration token (shows the key fingerprint to pin); see online/offline, version, host, reported profiles; revoke |
| Sovereignty | `/admin/sovereignty` | Read-only: allowed OVH regions and endpoint suffixes, source-region enforcement, hard guarantees, signing-key fingerprint and public key |
| Audit | `/audit` | Tenant events, filter by action, paginate, **Verify chain** |

Links (invitation, reset, re-enrolment) are shown once, single use, stored only as hashes. V1 has no outbound email; you deliver the link yourself over a trusted channel.

## 3. Everyday procedures

**Onboard a person:** Users -> Invite -> copy the link -> send it. They set password and authenticator and save recovery codes.
Status goes *invited -> active*. If the link expires, open their user page and issue a new one.

**Offboard:** User detail -> Deactivate. All their sessions end immediately. Their audit history stays.

**Change a role:** User detail -> Change role. Both the revoke and the grant are audited.

**Forgotten password:** User detail -> Password reset link. The person needs their authenticator as well.

**Lost authenticator and recovery codes:** User detail -> Request MFA reset (give a reason). A *different* admin opens Approvals and approves.
Approval wipes the password and authenticator, revokes sessions and shows a re-enrolment link to hand over.

**Single-admin tenant / no second admin available (break-glass):** on the control-plane host:
```bash
docker compose exec control-plane python -m smt reset-mfa --email someone@example.eu
```
The action is written to the audit log as `cli / break-glass`. Restrict shell access to the host accordingly. Add a second admin as soon as possible.

**Register an agent:** Agents -> name -> Create. Copy token and fingerprint (token valid 24 h, single use). See `docs/USER_GUIDE.md` section 5.

**Revoke an agent** (host compromised, decommissioned): Agents -> Revoke. Its key stops working immediately and its active jobs are cancelled.

**Verify audit integrity:** Audit -> Verify chain (or `python -m smt verify-audit`, exit code 2 on failure). Record the head hash somewhere outside the system
(monthly, in a signed report or ticket); that is what makes silent rewriting detectable even by someone with database access.

## 4. Sovereignty controls

Set by environment variables (a deliberate, reviewable deployment change, not a UI toggle):

* `SMT_ALLOWED_TARGET_REGIONS` (default `gra,rbx,sbg,eu-west-par,eu-south-mil,de,waw`) and `SMT_ALLOWED_TARGET_SUFFIXES` (default `.io.cloud.ovh.net`).
  Narrow these to the regions you actually use.
* `SMT_ENFORCE_SOURCE_EU=true` with `SMT_ALLOWED_SOURCE_REGIONS` (Azure EU regions). Verify the list against your tenant.
* Each agent has its **own** local allow-list in `agent.yaml`. Keep it at least as strict as the control plane's; the agent enforces both independently.

Details and limits: `docs/SOVEREIGNTY.md`.

## 5. Configuration reference (control plane)

| Variable | Default | Meaning |
|---|---|---|
| `SMT_DATA_DIR` | `./data` | SQLite DB, data key, signing key |
| `SMT_DATA_KEY` | generated file | 32-byte urlsafe-base64 key encrypting TOTP secrets. **Back up separately** |
| `SMT_SIGNING_KEY_PATH` | `<data>/signing_key.pem` | Ed25519 key signing job specs and approvals |
| `SMT_DATABASE_URL` | SQLite in data dir | SQLAlchemy URL. PostgreSQL is supported by design but untested |
| `SMT_BASE_URL` | `https://localhost:8443` | Used to build invitation links |
| `SMT_COOKIE_SECURE` | `true` | Secure `__Host-` cookies. `false` only for local HTTP development |
| `SMT_TRUST_PROXY` | `false` | Take client IP from the reverse proxy's `X-Forwarded-For` (rightmost). Only behind your own proxy |
| `SMT_SESSION_IDLE_MINUTES` / `_ABSOLUTE_HOURS` | 30 / 8 | Session limits |
| `SMT_MAX_FAILED_LOGINS` / `SMT_LOCKOUT_MINUTES` | 5 / 15 | Account lockout |
| `SMT_APPROVAL_TTL_HOURS` | 72 | How long an approval stays usable |
| `SMT_INVITE_TTL_HOURS` / `SMT_RESET_TTL_HOURS` / `SMT_REGISTRATION_TTL_HOURS` | 72 / 24 / 24 | One-time link lifetimes |
| `SMT_SPEC_TTL_MINUTES` / `SMT_LEASE_MINUTES` | 15 / 10 | Signed job validity; agent lease before a job is reclaimed |
| `SMT_AGENT_ONLINE_SECONDS` | 90 | Agent counts as online if seen within this window |
| `SMT_BREACHED_PASSWORDS_FILE` | none | Optional list of breached passwords (one lowercase per line) |
| `SMT_EST_EFFICIENCY` / `SMT_EST_TRANSFERS` / `SMT_EST_OBJ_PER_SEC` | 0.7 / 8 / 10 | Planner heuristics. Calibrate (below) |
| `SMT_ALLOW_LOCAL_PROFILES` | `false` | Demo only. Never in production |

### Calibrating the estimate
The window is `bytes / (throughput x efficiency) + objects / (transfers x objects-per-second)`. These constants are assumptions. In a pilot, compare
estimated and actual durations over several jobs and tune the three `SMT_EST_*` values (and the agent's `transfers`) until the error is acceptable.

## 6. Operating notes

* **Single process.** Run exactly one control-plane process (the audit chain writer and rate limiter assume it). Scale by making that process reliable, not by adding replicas.
* **Backups.** Back up the data directory (DB, `signing_key.pem`) *and* `SMT_DATA_KEY` separately. Losing the data key means every user must re-enrol MFA; losing the signing key means re-pinning every agent.
* **Key rotation** is not automated in V1. Rotating the signing key means generating a new key, re-registering agents with the new pin, and voiding pending approvals.
* **Health:** `GET /healthz`. **Logs:** application logs to stdout; security events are in the audit log, not only in logs.
* **Time:** keep hosts on NTP; TOTP and expiry checks depend on it.
