# Sovereignty

## 1. What this product guarantees

1. **Targets are EU only.** A job can write only to an OVHcloud Object Storage endpoint in an allow-listed EU region.
2. **Customer data never transits the control plane.** Data flows agent -> OVHcloud. The control plane receives status and aggregates.
3. **Object names and contents are never sent to the control plane.** Only counts, sizes and flag totals.
4. **Cloud credentials never leave the customer's network.** They live in environment variables on the agent host.
5. **No third-party services in the product.** No CDN, font host, analytics, telemetry, or SaaS API. The control plane makes no outbound calls at all.
6. **Nothing is deleted.** Migration is copy-only and verification is read-only.

## 2. Data paths

| Flow | From -> to | Carries customer data? |
|---|---|---|
| Browser <-> portal | people -> control plane (TLS 1.3) | No: metadata about jobs and users |
| Agent <-> control plane | agent -> control plane (outbound HTTPS) | No: signed jobs down; status, counts, sizes up |
| Source read | Azure Blob -> agent | Yes: stays on the path to the target |
| Target write | agent -> OVHcloud S3 (EU endpoint) | Yes |
| Control plane <-> agent for any bytes of customer content | does not exist | n/a |

Where to host: put the control plane in an EU region you trust, or on-premises. The agent should run in the network closest to the data.

## 3. Where sovereignty is enforced (defence in depth)

| Layer | Check |
|---|---|
| Control plane, job creation | Target profile type `s3`; region in `SMT_ALLOWED_TARGET_REGIONS`; endpoint ends with an allowed suffix **and** is `s3.<declared-region>.io.cloud.ovh.net`; source region in the EU list when `SMT_ENFORCE_SOURCE_EU` is on. Violations are refused and audited (`sovereignty_violation_blocked`) |
| Planner | Re-flags a non-EU source as a BLOCKER; plan states the target region and that object names stay in the customer network |
| Signed spec | Carries the allow-lists, but the agent does not rely on them |
| Agent, before every job | Compares the job against the agent's **own** `agent.yaml` allow-list and profile definitions; refuses on any mismatch (region, endpoint form, local-profile misuse) |
| rclone configuration | Endpoint built only from the locally configured host; `location_constraint` and `region` from the local profile; buckets never auto-created |

The default region list comes from OVHcloud's S3 documentation: `gra`, `rbx`, `sbg`, `eu-west-par`, `eu-south-mil`, `de`, `waw`. London (`uk`) is excluded because the UK is not an EU member state.
**OVHcloud's "LIM" (Limburg) location mentioned in early planning is not in that list**; confirm with OVHcloud which Object Storage regions your contract provides before adding any region. The same domain also hosts non-EU regions, which is why the host must name the declared region.

## 4. Sub-processors and dependencies you should know about

* **TLS certificates:** the default Caddy setup requests certificates from an ACME CA, which learns your control-plane hostname (not customer data). Use your own certificates to avoid this.
* **Container and package registries:** images and Python packages are pulled at build time from public registries. Mirror and pin them in regulated environments.
* **rclone:** open source; the `rclone-bin` wheel bundles an upstream build. Prefer a vetted, checksum-verified rclone binary in production.
* **Azure (source):** reading data out of a hyperscaler is the point of the migration. Data stays where it is until copied; the tool does not move it through any third party.

## 5. Limits you should be aware of

* Source region is taken from the agent's configuration, not verified against Azure Resource Manager (planned).
* "EU region" is not the same as "EU-only legal jurisdiction". It describes physical location of the target. Whether OVHcloud's corporate and contractual structure meets your legal sovereignty bar (and what the source cloud's obligations are) is a legal assessment, not a property of this tool.
* Metadata in the control plane (job names, container and bucket names, user emails, IPs) is customer-confidential. Host it accordingly; it is not zero-knowledge.
* Backups of the control-plane volume contain that metadata and the encrypted TOTP secrets; protect them like the rest.
