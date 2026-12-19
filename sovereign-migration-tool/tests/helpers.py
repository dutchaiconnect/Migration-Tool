import re

import httpx

from smt import db, users

PW = "correct horse battery staple"


def csrf_of(html: str) -> str:
    m = re.search(r'name="csrf" value="([^"]+)"', html)
    assert m, "no csrf field on page"
    return m.group(1)


def bootstrap_admin(email="admin@acme.eu"):
    db.init_db()
    with db.session_factory()() as s:
        _u, raw = users.bootstrap_admin(s, "Acme", email, "Ada Admin")
    return raw


def new_client(app) -> httpx.Client:
    c = type(app)(app.app, base_url="http://testserver")
    return c


def enroll(client, token, password=PW, clock=None):
    """Walk the invite link: password, then authenticator. Returns (totp_secret, recovery_codes)."""
    r = client.get(f"/invite/{token}")
    assert r.status_code == 200, r.text[:200]
    r = client.post(f"/invite/{token}", data={"password": password, "confirm": password, "csrf": csrf_of(r.text)})
    assert r.status_code == 200, r.text[:300]
    secret = re.search(r'<code class="mono">([A-Z2-7]+)</code>', r.text).group(1)
    r = client.post(f"/invite/{token}/mfa", data={"code": clock.code(secret), "csrf": csrf_of(r.text)})
    assert r.status_code == 200 and "recovery codes" in r.text.lower(), r.text[:300]
    codes = re.findall(r"<span>([a-z0-9]{5}-[a-z0-9]{5})</span>", r.text)
    return secret, codes


def login(client, email, secret, clock, password=PW, code=None):
    r = client.get("/login")
    r = client.post("/login/identify", data={"email": email, "csrf": csrf_of(r.text)})
    return client.post("/login", data={"email": email, "password": password,
                                       "code": code or clock.code(secret), "csrf": csrf_of(r.text)},
                       follow_redirects=False)


def page_csrf(client, path="/account"):
    return csrf_of(client.get(path).text)


def invite_link(html: str) -> str:
    return re.search(r'<pre id="lnk">([^<]+)</pre>', html).group(1).strip().split("/invite/")[-1]


class Person:
    def __init__(self, client, email, secret, codes):
        self.c, self.email, self.secret, self.codes = client, email, secret, codes

    def post(self, path, **data):
        data.setdefault("csrf", page_csrf(self.c))
        return self.c.post(path, data=data, follow_redirects=False)


def make_admin(app, clock):
    token = bootstrap_admin()
    c = new_client(app)
    secret, codes = enroll(c, token, clock=clock)
    r = login(c, "admin@acme.eu", secret, clock)
    assert r.status_code == 303, r.text[:200]
    return Person(c, "admin@acme.eu", secret, codes)


def make_user(app, admin: Person, clock, email, role, name=None):
    r = admin.post("/admin/users/invite", email=email, name=name or email.split("@")[0], role=role)
    assert r.status_code == 200, r.text[:300]
    token = invite_link(r.text)
    c = new_client(app)
    secret, codes = enroll(c, token, clock=clock)
    r = login(c, email, secret, clock)
    assert r.status_code == 303, r.text[:200]
    return Person(c, email, secret, codes)
