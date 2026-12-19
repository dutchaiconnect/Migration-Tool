# User guide

Who does what:

| Role | Does |
|---|---|
| **Tenant admin** | Invites people, registers agents, reads the audit log, sets nothing about individual migrations |
| **Migration engineer** | Creates migration jobs, reads the plan, starts the migration after approval, watches progress |
| **Compliance approver** | Reviews the plan and approves or rejects it. Cannot create jobs |

A job moves through: **Discovery queued -> Discovery running -> Awaiting approval -> Approved -> Migration queued -> Migrating -> Completed**
(or Rejected, Failed, Cancelled, Stalled, "Plan ready (blocked)").

---

## 1. First sign-in (everyone)

1. Your admin sends you a one-time link. Open it. It works once and expires after 72 hours.
2. **Step 1:** choose a password (at least 12 characters; a passphrase works well; no symbol rules).
3. **Step 2:** scan the QR code with an authenticator app (FreeOTP, Aegis, any TOTP app), type the 6-digit code.
4. **Save the 10 recovery codes** shown on the next screen. They appear once. Each works one time if you lose your phone.
5. Click through to sign-in. Enter email, then password and the current 6-digit code.

Your login is separate from Azure and OVHcloud. You never type a cloud password or key into this product.

Lost your phone and codes? Ask an admin to request an **MFA reset** (a second admin must approve), then re-enrol with the new link.
Forgot your password? Ask an admin for a **password reset link**; you also need your authenticator.

Account page (`/account`): change password, see and revoke your active sessions. Sessions end after 30 minutes idle or 8 hours total.

---

## 2. Migration engineer: running a migration

### Before you start (one-off, with your admin)
An **agent** must be running in your network and registered (section 5). It holds the Azure and OVH credentials and tells the portal
which *profile names* it has (for example `azure-prod`, `ovh-gra`). You pick profiles by name; you never see or enter secrets.

### Step by step
1. **Dashboard -> New migration job.**
2. Fill in: job name; **source profile** and **source container** (Azure); **target profile** and **target bucket** (OVHcloud).
   Source and target must come from the same agent. The target bucket must already exist (the tool never creates buckets).
3. **Create job and start discovery.** The portal checks sovereignty immediately. A target outside the EU allow-list, or an endpoint that
   is not an OVHcloud endpoint, is refused with the reason and logged.
4. **Watch discovery** (page refreshes itself every 10 seconds; the agent picks the job up within ~10 seconds):
   - 0 Credentials: the agent checks it can reach source and target.
   - 1 Inventory: counts objects and sizes. Object names never leave your network.
   - 2 Handshake: writes, reads back and deletes a 1 MiB test object on the target; measures throughput.
   - 3-5 Classification, Estimate, Plan: computed by the portal from those aggregates.
5. **Read the plan.** Readiness score, object count, data volume, estimated window, and findings:
   - **BLOCKER**: cannot be approved (for example names longer than 1024 bytes, archive-tier objects, failed handshake). Fix the cause and **Re-run discovery**.
   - **WARNING / ATTENTION**: approvable, but the approver sees them.
   - The estimated window is a rough heuristic until calibrated in a pilot. Treat it as an order of magnitude.
6. **Wait for approval.** You cannot approve your own job. The approver is bound to the plan fingerprint shown on the page.
7. When the status is **Approved**, press **Start migration**. (Approvals expire after 72 hours; re-run discovery if it lapses.)
8. **Monitor.** Progress bar, bytes and objects, errors. **Cancel job** stops it at the agent's next report.
9. **Result.** The agent copies with `rclone copy` (never deletes anything), then runs `rclone check --one-way`.
   *Completed* means zero differences and zero errors. Otherwise *Failed* with counts. The History panel lists every event.

If a job is *Stalled* the agent stopped reporting (crashed or lost connectivity). Restart the agent and use **Re-run discovery**; copy is
idempotent so already-copied objects are skipped.

---

## 3. Compliance approver: reviewing a plan

1. **Dashboard** shows the approval queue. Open a job.
2. Review: route (source -> target and regions), sovereignty panel, findings, estimate, plan fingerprint.
3. Enter your **password and a fresh authenticator code** (the portal re-checks you for every decision).
4. **Approve plan** or **Reject plan** (a comment is required to reject).
5. Your decision is cryptographically signed and bound to that exact plan. If the plan changes, the approval is void. The agent independently
   refuses to run if anything does not match.

You cannot approve a job you created. Everything you do is in the audit log (**Audit**).

---

## 4. Tenant admin: day-to-day

See `docs/ADMIN_GUIDE.md` for full detail. Typical tasks: **Users -> Invite** (you receive a link to hand over, email is not built in);
**Agents -> Register** (token shown once); **Approvals** (decide MFA-reset requests raised by another admin); **Audit -> Verify chain**.

---

## 5. Registering an agent (admin + a host in your network)

1. **Admin portal -> Agents -> Create registration token.** Copy the token and the key fingerprint (shown once; expires in 24 hours).
2. On a Linux host that can reach Azure, OVHcloud and the portal over HTTPS (outbound only):
   ```bash
   cp agent/agent.example.yaml agent.yaml      # edit control_plane_url and the profiles
   export AZURE_STORAGE_KEY=... OVH_ACCESS_KEY=... OVH_SECRET_KEY=...   # secrets stay on this host
   python -m smt_agent -c agent.yaml register --token <token> --pin <fingerprint>
   python -m smt_agent -c agent.yaml run
   ```
   (Or use the agent Docker image, see `docs/DEPLOYMENT.md`.)
3. Registration refuses to proceed if the server's signing-key fingerprint does not match the pin. The agent then shows as **online** in Agents.
4. Create the OVHcloud S3 credentials with the narrowest scope you can (one user, access limited to the target bucket(s)).

---

## 6. Ten-minute local walkthrough (no cloud accounts)

This uses two local folders as "Azure" and "OVHcloud" with the real portal, agent and rclone. It is for learning and demos only.

```bash
./scripts/run-dev.sh                  # terminal 1: prints the admin invite link and the key fingerprint
```

1. Open the printed link in a browser, enrol (password + authenticator).
2. As admin: **Users -> Invite** an engineer and an approver. Open each link in a *separate private window* and enrol them.
3. As admin: **Agents -> Create registration token** (name it `demo`). Copy the token.
4. Prepare data and the agent config (terminal 2, in the repo root):
   ```bash
   mkdir -p demo/azure/invoices demo/ovh/invoices-eu && echo "hello" > demo/azure/invoices/a.txt
   cat > demo/agent.yaml <<YAML
   control_plane_url: http://localhost:8000
   allow_local_profiles: true
   state_file: $PWD/demo/agent-state.json
   profiles:
     - {name: azure-demo, type: local, root: $PWD/demo/azure, region: westeurope}
     - {name: ovh-demo,   type: local, root: $PWD/demo/ovh,   region: gra}
   YAML
   . .venv/bin/activate && export PYTHONPATH=agent
   python -m smt_agent -c demo/agent.yaml register --token <token> --pin <fingerprint from terminal 1>
   python -m smt_agent -c demo/agent.yaml run          # leave running
   ```
5. As engineer: **New migration job**: source `azure-demo`, container `invoices`; target `ovh-demo`, bucket `invoices-eu`.
6. Within ~10 s the job shows *Awaiting approval* with a plan.
7. As approver: open the job, enter password + code, **Approve plan**.
8. As engineer: **Start migration**. Watch it reach *Completed*; `demo/ovh/invoices-eu/a.txt` now exists and `demo/azure` is untouched.
9. As admin: **Audit -> Verify chain**. Try tampering with something in the DB and verify again to see the chain break.

Demo mode (`SMT_ALLOW_LOCAL_PROFILES=true`) must never be enabled in production; the Sovereignty page shows a red warning if it is on.

---

## 7. Troubleshooting

| Symptom | Likely cause |
|---|---|
| Job stays *Discovery queued* | Agent offline (check Agents page), or it reports no profile with those names |
| Create job says "Sovereignty check failed" | Target region/endpoint outside the allow-list, or Azure source outside EU regions |
| *Discovery failed*: "authentication or authorisation failed" | Wrong or expired key on the agent host (the control plane never sees it); fix the env var and re-run |
| *Discovery failed*: "container or bucket not found" | Name typo, or the target bucket does not exist yet |
| Handshake BLOCKER | Target credentials lack write permission, or network/TLS problem to the OVH endpoint |
| Job *Failed*: "Agent refused the job" | The agent's own policy rejected it (region, endpoint, or approval mismatch). The message names the check |
| Cannot sign in, correct details | Account locked for 15 minutes after 5 failures, or the authenticator clock is off by more than ~30 s |
