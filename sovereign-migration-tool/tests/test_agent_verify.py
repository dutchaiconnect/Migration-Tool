import base64
import copy
import json
from datetime import timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from smt_agent import config as cfgmod
from smt_agent.verify import Refused, canonical, now_utc, verify_job

KEY = Ed25519PrivateKey.generate()
OTHER = Ed25519PrivateKey.generate()


def sign(obj, key=KEY):
    return base64.urlsafe_b64encode(key.sign(canonical(obj))).decode()


def cfg(tmp_path, **kw):
    y = tmp_path / "agent.yaml"
    y.write_text(f"""
control_plane_url: https://smt.example.eu
profiles:
  - {{name: az, type: azureblob, region: westeurope}}
  - {{name: ovh, type: s3, region: gra, endpoint_host: s3.gra.io.cloud.ovh.net}}
  - {{name: aws, type: s3, region: us-east-1, endpoint_host: s3.amazonaws.com}}
  - {{name: fake, type: s3, region: gra, endpoint_host: s3.gra.evil.example.com}}
  - {{name: ovhus, type: s3, region: gra, endpoint_host: s3.us-east-va.io.cloud.ovh.net}}
  - {{name: loc, type: local, root: /tmp}}
""" + "".join(f"{k}: {v}\n" for k, v in kw.items()))
    return cfgmod.load(y)


def ts(dt):
    return dt.isoformat() + "Z"


def spec(kind="discovery", target="ovh", region="gra", agent="A1", **over):
    now = now_utc()
    s = {"kind": kind, "job_id": "J1", "agent_id": agent, "issued_at": ts(now), "expires_at": ts(now + timedelta(minutes=15)),
         "source": {"profile": "az", "container": "c", "region": "westeurope"},
         "target": {"profile": target, "bucket": "b", "region": region}}
    if kind == "migration":
        proof = {"job_id": "J1", "plan_hash": "H", "decision": "approved", "approver_id": "U2", "created_by": "U1",
                 "expires_at": ts(now + timedelta(hours=1))}
        s["plan_hash"] = "H"
        s["approval"] = {"proof": proof, "signature": sign(proof)}
    s.update(over)
    return s


def env(s, key=KEY):
    return {"spec": s, "signature": sign(s, key)}


def test_valid_discovery_and_migration(tmp_path):
    c = cfg(tmp_path)
    assert verify_job(env(spec()), KEY.public_key(), "A1", c)["kind"] == "discovery"
    assert verify_job(env(spec("migration")), KEY.public_key(), "A1", c)["kind"] == "migration"


@pytest.mark.parametrize("mutate,msg", [
    (lambda e: e.update(signature=sign(e["spec"], OTHER)), "signature"),
    (lambda e: e["spec"].update(job_id="J2"), "signature"),
])
def test_bad_signatures(tmp_path, mutate, msg):
    e = env(spec())
    mutate(e)
    with pytest.raises(Refused, match=msg):
        verify_job(e, KEY.public_key(), "A1", cfg(tmp_path))


def test_wrong_agent_expired_and_unknown_kind(tmp_path):
    c = cfg(tmp_path)
    with pytest.raises(Refused, match="different agent"):
        verify_job(env(spec(agent="A2")), KEY.public_key(), "A1", c)
    old = now_utc() - timedelta(hours=1)
    with pytest.raises(Refused, match="expired"):
        verify_job(env(spec(issued_at=ts(old), expires_at=ts(old + timedelta(minutes=5)))), KEY.public_key(), "A1", c)
    with pytest.raises(Refused, match="unknown job kind"):
        verify_job(env(spec(kind="wipe")), KEY.public_key(), "A1", c)


def test_local_sovereignty_guard_is_independent_of_signed_spec(tmp_path):
    c = cfg(tmp_path)
    for tgt, region in (("aws", "us-east-1"), ("fake", "gra"), ("ovhus", "gra")):
        with pytest.raises(Refused, match="sovereignty guard"):
            verify_job(env(spec(target=tgt, region=region)), KEY.public_key(), "A1", c)
    # spec lies about the region: the agent compares against its own profile
    with pytest.raises(Refused, match="does not match"):
        verify_job(env(spec(region="sbg")), KEY.public_key(), "A1", c)
    # local profiles refused unless the agent opts in
    with pytest.raises(Refused, match="local profiles"):
        verify_job(env(spec(target="loc", region="")), KEY.public_key(), "A1", c)
    c2 = cfg(tmp_path, allow_local_profiles="true")
    verify_job(env(spec(target="loc", region="")), KEY.public_key(), "A1", c2)


def test_agent_policy_can_be_stricter_than_control_plane(tmp_path):
    c = cfg(tmp_path, allowed_target_regions="[sbg]")
    with pytest.raises(Refused, match="not allowed on this agent"):
        verify_job(env(spec()), KEY.public_key(), "A1", c)


def test_approval_checks(tmp_path):
    c = cfg(tmp_path)

    def migration(**proof_over):
        s = spec("migration")
        proof = {**s["approval"]["proof"], **proof_over}
        s["approval"] = {"proof": proof, "signature": sign(proof)}
        return env(s)

    with pytest.raises(Refused, match="same person"):
        verify_job(migration(approver_id="U1"), KEY.public_key(), "A1", c)
    with pytest.raises(Refused, match="does not match"):
        verify_job(migration(plan_hash="OTHER"), KEY.public_key(), "A1", c)
    with pytest.raises(Refused, match="does not match"):
        verify_job(migration(job_id="J9"), KEY.public_key(), "A1", c)
    with pytest.raises(Refused, match="not approved"):
        verify_job(migration(decision="rejected"), KEY.public_key(), "A1", c)
    with pytest.raises(Refused, match="expired"):
        verify_job(migration(expires_at=ts(now_utc() - timedelta(minutes=1))), KEY.public_key(), "A1", c)
    e = env(spec("migration"))
    e["spec"]["approval"]["signature"] = sign({"x": 1})
    e["signature"] = sign(e["spec"])
    with pytest.raises(Refused, match="approval signature"):
        verify_job(e, KEY.public_key(), "A1", c)
    e = env(spec("migration"))
    del e["spec"]["approval"]
    e["signature"] = sign(e["spec"])
    with pytest.raises(Refused, match="approval signature"):
        verify_job(e, KEY.public_key(), "A1", c)


def test_profiles_reported_to_control_plane_contain_no_secrets(tmp_path):
    y = tmp_path / "a.yaml"
    y.write_text("""
control_plane_url: https://x.example.eu
profiles:
  - name: azure-prod
    type: azureblob
    region: westeurope
    options: {account: acct}
    secret_env: {key: AZURE_STORAGE_KEY}
""")
    c = cfgmod.load(y)
    pub = c.profiles["azure-prod"].public()
    assert set(pub) == {"name", "type", "endpoint_host", "region"}
    assert "acct" not in str(pub) and "AZURE_STORAGE_KEY" not in str(pub)
