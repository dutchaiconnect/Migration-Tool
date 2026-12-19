# Sovereign Migration Tool (V1)

A provider-neutral, compliance-aware migration factory for regulated European workloads. V1 migrates
**object storage from Azure Blob Storage to OVHcloud Object Storage (S3-compatible)** under strict EU
sovereignty controls, with role-based approval and a tamper-evident audit trail.

Everything here is open source: Python, FastAPI, SQLAlchemy, Jinja2, rclone, Caddy, Docker. No external
services, CDNs, fonts, analytics or SaaS calls are used by the product.

## How it works

```
 Browser (engineer / approver / admin)
        |  HTTPS, TLS 1.3, session + MFA
        v
 +-----------------+   outbound polling only    +---------------------------+
 | CONTROL PLANE   | <------------------------- | DATA-PLANE AGENT          |
 | portal, RBAC,   |   signed job specs,        | runs in YOUR network      |
 | planner, audit  |   signed approvals         | holds cloud credentials   |
 | (no customer    | -------------------------> | runs rclone               |
 |  data, no cloud |   aggregates + status      +-------------+-------------+
 |  secrets)       |                                          |  data path (never via control plane)
 +-----------------+                          Azure Blob ---->+----> OVHcloud Object Storage (EU)
```

* **Control plane** (`control_plane/smt`): web portal, product-owned identities (password + TOTP),
  three roles, discovery planner, approval workflow, hash-chained audit log.
* **Agent** (`agent/smt_agent`): the only component that touches data. Connects outbound only,
  verifies every job's signature and approval, enforces its own EU allow-list, runs rclone.
* **Roles**: Tenant admin, Migration engineer, Compliance approver (see `docs/ADMIN_GUIDE.md`).

## Quick start (local try-out, no cloud accounts needed)

```bash
./scripts/run-dev.sh        # creates a venv, bootstraps a demo admin, serves http://localhost:8000
```

The script prints a one-time link for the first admin. Then follow **`docs/USER_GUIDE.md`, "Ten-minute
local walkthrough"**, which migrates between two local folders using the real agent and the real rclone.

## Documentation

| Document | For |
|---|---|
| `docs/USER_GUIDE.md` | Step-by-step use of the product by every role, plus a local walkthrough |
| `docs/ADMIN_GUIDE.md` | The admin portal, role permissions, operations, configuration reference |
| `docs/DEPLOYMENT.md` | Production deployment (Docker Compose + Caddy), agent install, backup, upgrade |
| `docs/SECURITY.md` | Security design, controls, regulatory mapping, known limits |
| `docs/SOVEREIGNTY.md` | What "sovereign" means here, how it is enforced, and where it is not absolute |

## Repository layout

```
control_plane/smt/      FastAPI app (routes, services, templates, static)
agent/smt_agent/        data-plane agent
deploy/                 Dockerfiles, Compose, Caddy configs, env examples
docs/  scripts/  tests/
```

## Tests

```bash
pip install -r requirements-dev.txt && pytest
```

57 tests: authentication, RBAC, job lifecycle, sovereignty guards, approval binding, audit chain,
agent verification, security headers, and end-to-end runs against a real server and real rclone
(local backend standing in for Azure and OVHcloud).

## Honest status of V1

Read `docs/SECURITY.md` section 7 and `docs/SOVEREIGNTY.md` section 5 before using this with real data.
In short: not tested against real Azure or OVHcloud accounts; Docker images and PostgreSQL untested;
the "AI assessment" is rule-based; time estimates are uncalibrated heuristics; no email sending; block
storage (rsync) is not in V1.
