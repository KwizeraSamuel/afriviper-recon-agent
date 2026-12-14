"""End-to-end and storage tests. Set TEST_DATABASE_URL to also test PostgreSQL."""
import os
import socket
import time
from pathlib import Path

import dns.resolver
import pytest
import requests
from streamlit.testing.v1 import AppTest

import security_hardening as sh
from storage import Store

APP = str(Path(__file__).with_name("app.py"))
PASSPHRASE = "correct horse battery staple"
BACKENDS = [""] + ([os.environ["TEST_DATABASE_URL"]] if os.environ.get("TEST_DATABASE_URL") else [])


@pytest.fixture(params=BACKENDS, ids=lambda u: "postgres" if u else "memory")
def store(request):
    s = Store(request.param)
    if s.persistent:
        with s._db() as run:
            run("TRUNCATE service_requests, leads, rate_events, activity")
    return s


def test_requests_round_trip_and_hostile_text(store):
    nasty = "x'); DROP TABLE service_requests; --"
    rid = store.add_request(name=nasty, organisation="Org", email="a@b.co", phone="", service="S",
                            domain="", description="d")
    store.update_request(rid, "Approved", "scope agreed", "samuel")
    (row,) = store.requests()
    assert (row["name"], row["status"], row["reviewed_by"]) == (nasty, "Approved", "samuel")
    with pytest.raises(ValueError):
        store.update_request(rid, "Hacked", "", "samuel")
    store.delete_request(rid)
    assert store.requests() == []


def test_lead_is_updated_not_duplicated(store):
    lead = dict(time="t", name="n", email="a@b.co", phone="-", domain="b.co", score="50", risk="HIGH",
                ownership="not verified")
    store.save_lead(lead)
    store.save_lead({**lead, "ownership": "verified"})
    assert [x["ownership"] for x in store.leads()] == ["verified"]


def test_rate_limits(store):
    assert [store.take("k", "a", 60, 2, 3) for _ in range(3)] == [True, True, False]
    assert store.take("k", "b", 60, 2, 3)
    assert not store.take("k", "c", 60, 2, 3)  # overall limit


def test_accounts_sessions_and_output_filters(monkeypatch):
    accounts = {"sam": {"password_hash": sh.make_password_hash(PASSPHRASE), "role": "owner"}}
    assert sh.authenticate(" Sam ", PASSPHRASE, accounts) == "owner"
    assert sh.authenticate("sam", "wrong", accounts) is None
    assert sh.authenticate("nobody", PASSPHRASE, accounts) is None
    now = time.time()
    assert not sh.session_expired(now - 60, now - 60)
    assert sh.session_expired(now - 3600, now - 31 * 60)
    assert sh.session_expired(now - 9 * 3600, now)
    ok = "Publish DMARC first. Score 64/100."
    assert sh.ai_text_problem(ok, 64, ("example.com",), 500) is None
    for bad in ("See https://evil.test/x", "Your site was hacked.", "Score 90/100", "Mail x@evil.test", ""):
        assert sh.ai_text_problem(bad, 64, ("example.com",), 500)
    monkeypatch.setattr(sh.socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("10.0.0.1", 443))])
    assert not sh.webhook_allowed("https://internal.example.com/hook")
    assert not sh.webhook_allowed("http://example.com/hook")


def fake_network(monkeypatch, txt):
    class Record:
        def __init__(self, value):
            self.strings = [value.encode()]

    def resolve(name, kind, **kwargs):
        if kind == "A":
            return []
        if name in txt:
            return [Record(v) for v in txt[name]]
        raise dns.resolver.NoAnswer

    def offline(*args, **kwargs):
        raise OSError("offline")

    monkeypatch.setattr(dns.resolver, "resolve", resolve)
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("93.184.215.14", 443))])
    monkeypatch.setattr(socket, "create_connection", offline)
    monkeypatch.setattr(sh, "safe_get", offline)
    monkeypatch.setattr(requests, "get", lambda *a, **k: (_ for _ in ()).throw(requests.ConnectionError()))


def app(monkeypatch, secret="s" * 40, accounts=True):
    for name in ("DATABASE_URL", "LEAD_WEBHOOK_URL", "PORTAL_PIN_HASH", "NEBIUS_API_KEY", "TAVILY_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    import streamlit as st

    st.cache_resource.clear()
    at = AppTest.from_file(APP, default_timeout=60)
    at.secrets["DOMAIN_VERIFICATION_SECRET"] = secret
    if accounts:
        at.secrets["admins"] = {
            name: {"password_hash": sh.make_password_hash(PASSPHRASE), "role": role}
            for name, role in (("sam", "owner"), ("ann", "analyst"))}
    else:
        at.secrets["PORTAL_PIN"] = "4321"
    at.run()
    assert not at.exception, at.exception
    return at


def click(at, label):
    next(b for b in at.button if b.label == label).click().run()
    assert not at.exception, at.exception


def field(at, label):
    return next(x for x in list(at.text_input) + list(at.text_area) if x.label == label)


def sign_in(at, user, password=PASSPHRASE):
    field(at, "Username").input(user)
    field(at, "Passphrase").input(password)
    click(at, "Unlock Recon Workspace")


def test_visitor_request_reaches_admin(monkeypatch):
    at = app(monkeypatch)
    click(at, "Send request")
    assert at.error
    field(at, "Your name").input("Jane")
    field(at, "Organisation").input("![x](https://evil.test/p.png) Ltd")
    field(at, "Work email address").input("jane@example.com")
    field(at, "What do you need?").input("An audit")
    for box in at.checkbox:
        box.check()
    click(at, "Send request")
    assert "reference" in at.success[0].value
    sign_in(at, "ann")
    assert at.session_state["role"] == "analyst"
    assert not any(t.label == "Team and activity" for t in at.tabs)
    assert "![x](" not in next(e.label for e in at.expander if "Ltd" in e.label)
    at.selectbox(key=next(s.key for s in at.selectbox if s.label == "Set status")).select("Under Review")
    click(at, "Save")
    assert any("Under Review" in e.label for e in at.expander)


def test_wrong_password_lockout_and_expiry(monkeypatch):
    at = app(monkeypatch)
    for _ in range(5):
        sign_in(at, "sam", "nope")
    sign_in(at, "sam")
    assert "Too many" in at.error[0].value and "user" not in at.session_state
    at = app(monkeypatch)
    sign_in(at, "sam")
    assert any(t.label == "Team and activity" for t in at.tabs)
    at.session_state["last_seen"] = time.time() - 31 * 60
    at.run()
    assert "user" not in at.session_state
    assert any("expired" in i.value for i in at.info)


def test_legacy_pin_still_works(monkeypatch):
    at = app(monkeypatch, accounts=False)
    field(at, "Consultant Access PIN").input("4321")
    click(at, "Unlock Recon Workspace")
    assert at.session_state["role"] == "owner"


@pytest.mark.parametrize("secret", ["s" * 40, ""], ids=["verification-on", "verification-off"])
def test_free_check_releases_full_report_only_after_proof(monkeypatch, secret):
    txt = {"example.co.ug": ["v=spf1 -all"], "_dmarc.example.co.ug": ["v=DMARC1; p=none"]}
    fake_network(monkeypatch, txt)
    at = app(monkeypatch, secret=secret)
    field(at, "Your organisation's domain").input("example.co.ug")
    click(at, "Check my security score")
    field(at, "Full name").input("Jane")
    field(at, "Work email").input("jane@example.co.ug")
    next(c for c in at.checkbox if c.label.startswith("Afriviper may store these details and contact me about")).check()
    click(at, "Request my report")
    assert len(at.get("download_button")) == 1  # preliminary only
    if not secret:
        return
    value = at.code[0].value.split("Value: ")[1]
    txt["_afriviper.example.co.ug"] = [value]
    click(at, "Verify")
    assert any("Ownership confirmed" in s.value for s in at.success)
