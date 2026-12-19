# Deployment

Two parts are deployed separately: the **control plane** (anywhere you control in the EU, or on-premises) and one or more **agents**
(inside the network that can reach the data). The agent never accepts inbound connections.

> **Status:** the application and its tests have been run; the Docker images and Compose files in `deploy/` have **not been built or run**
> in the environment where this was developed (no Docker daemon). Build and smoke-test them in a staging environment first (section 6).

## 1. Prerequisites

* A Linux host (EU region or on-premises) with Docker Engine 24+ and Compose v2; 2 vCPU, 2 GB RAM and 10 GB disk are plenty.
* A DNS name (`smt.example.eu`) pointing at it, ports 80/443 open (80 only for ACME).
* For each agent: a Linux host with Python 3.11+ (or Docker) inside your network, outbound HTTPS to the control plane, Azure Blob and OVHcloud S3.
* Azure credentials for the source (storage account key or SAS URL, read-only is enough) and OVHcloud S3 credentials for the target (write access to the target bucket only).

## 2. Deploy the control plane

```bash
git clone <your copy of this repository> && cd sovereign-migration-tool/deploy
cp .env.example .env
# set SMT_DOMAIN and generate the data key:
python3 -c "import secrets,base64;print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())"   # paste as SMT_DATA_KEY
chmod 600 .env
docker compose --env-file .env up -d --build
curl -fsS https://smt.example.eu/healthz           # {"status":"ok"}
```

What this runs: the `control-plane` container (non-root, read-only filesystem, all capabilities dropped, one uvicorn worker, data in a volume)
and `caddy` (TLS 1.3 only, automatic certificates). Application cookies are `Secure`/`__Host-`, HSTS and a strict CSP are sent.

**Own certificates / air-gapped:** automatic certificates contact an ACME CA (a third party that learns only your hostname). To avoid that,
replace the `tls` block in `deploy/Caddyfile` with `tls /path/cert.pem /path/key.pem` and mount the files.

## 3. Create the first admin

```bash
docker compose exec control-plane python -m smt bootstrap --tenant "Your Organisation" --email you@example.eu --name "Your Name"
```
Open the printed one-time link, set a password, scan the QR code, save the recovery codes. The command only works on an empty installation.
Then follow `docs/ADMIN_GUIDE.md` to invite engineers and approvers. Print the key fingerprint any time with `python -m smt gen-keys`.

## 4. Deploy an agent

```bash
cd deploy
cp ../agent/agent.example.yaml agent.yaml      # set control_plane_url, regions, profiles (no secrets)
cp agent.env.example agent.env && chmod 600 agent.env    # put Azure/OVH credentials here
# In the portal: Admin -> Agents -> Create registration token. Then:
docker compose -f agent-compose.yml run --rm smt-agent register --token <token> --pin <fingerprint>
docker compose -f agent-compose.yml up -d
```
Without Docker: `pip install -r agent/requirements.txt` then `python -m smt_agent -c agent.yaml register ...` / `run` under systemd
(`User=smt-agent`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `EnvironmentFile=/etc/smt/agent.env`).

Profiles in `agent.yaml`: `azureblob` needs `options.account` and `secret_env.key` (or a `sas_url`); `s3` (OVHcloud) needs `region`,
`endpoint_host` (`s3.<region>.io.cloud.ovh.net`) and `secret_env` for `access_key_id` / `secret_access_key`. Secrets are read from the named
environment variables and passed to rclone through its environment only.

## 5. Optional hardening: mutual TLS for agents

1. Create a private CA and issue one client certificate per agent (any tool: step-ca, OpenSSL, cfssl).
2. Put the CA certificate at `deploy/agent-ca.pem`, copy `deploy/Caddyfile.mtls` over `deploy/Caddyfile`, add DNS for `agents.<domain>`, `docker compose up -d`.
3. In `agent.yaml`: `control_plane_url: https://agents.smt.example.eu`, `client_cert`, `client_key`, and `ca_bundle` if the server certificate is private.

The people-facing hostname then returns 404 for `/agent/*`, and the agent hostname serves nothing else. The application still authenticates each agent with its key
and verifies signed jobs, so mTLS is defence in depth, not the only gate. (The mTLS Caddyfile is untested; validate with `caddy validate`.)

## 6. Staging smoke test (do this before production)

1. Build both images; `docker compose up`; fetch `/healthz`.
2. Bootstrap, sign in, invite an engineer and an approver, register an agent against a test Azure container and a test OVH bucket (a few small files).
3. Run the walkthrough in `docs/USER_GUIDE.md` section 2-3 end to end; confirm the objects arrive, `rclone check` reports zero differences, and **Audit -> Verify chain** passes.
4. Confirm refusals: set a profile to a non-EU region and confirm job creation is blocked; try approving as the creator and confirm it is refused.
5. Time a representative transfer and calibrate the estimate (ADMIN_GUIDE section 5).

## 7. Backup, restore, upgrade

* **Backup:** stop or snapshot the volume (`smt-data`), copy it; store `SMT_DATA_KEY` and `signing_key.pem` separately and offline. Test a restore.
* **Restore:** recreate the volume, set the same `SMT_DATA_KEY`, start, run `python -m smt verify-audit`.
* **Upgrade:** `git pull && docker compose up -d --build`. Tables are created on start; V1 has no migration framework, so take a backup first and read release notes for schema changes.
* **PostgreSQL:** set `SMT_DATABASE_URL=postgresql+psycopg://...` and add `psycopg[binary]` to `control_plane/requirements.txt`. Append-only triggers are created for PostgreSQL too, but this path is **untested**.

## 8. Production checklist

- [ ] `SMT_COOKIE_SECURE=true`, `SMT_ALLOW_LOCAL_PROFILES` unset, Sovereignty page shows no red warning
- [ ] `.env` and `agent.env` are mode 600 and not in version control
- [ ] Data key and signing key backed up separately; restore tested
- [ ] Allow-lists narrowed to the regions you use, on the control plane **and** each agent
- [ ] At least two admins; break-glass access to the host restricted and monitored
- [ ] Agent credentials are least-privilege (read-only on Azure source, one-bucket write on OVH)
- [ ] mTLS enabled for agents (recommended) and the control plane not reachable from the open internet if it need not be
- [ ] Audit head hash exported to an external record on a schedule
- [ ] NTP on all hosts; host and container images patched; images rebuilt for security updates
