import smtplib

import pytest

from nexguard import db, mail


# --- parse_emails -------------------------------------------------------------

def test_parse_emails_splits_on_separators_and_dedupes_case_insensitively():
    out, err = mail.parse_emails("a@example.com, B@example.org;a@EXAMPLE.com\n c@example.net")
    assert err is None
    assert out == ["a@example.com", "B@example.org", "c@example.net"]


@pytest.mark.parametrize("text", ["", None, "  ,; \n"])
def test_parse_emails_empty_inputs(text):
    assert mail.parse_emails(text) == ([], None)


@pytest.mark.parametrize("bad", [
    "plain", "a@b", "a@@example.com", "<a@example.com>", "a b@example.com",
    "a@example.c", "'a'@example.com", "a@exa_mple.com",
])
def test_parse_emails_rejects_invalid(bad):
    out, err = mail.parse_emails(bad)
    assert out == [] and err and "geçerli" in err


def test_parse_emails_error_message_truncates_long_input():
    out, err = mail.parse_emails("x" * 500)
    assert out == [] and len(err) < 120


def test_parse_emails_limit():
    many = ",".join(f"u{i}@example.com" for i in range(11))
    assert mail.parse_emails(many)[1] == "En fazla 10 adres."
    assert mail.parse_emails(many, limit=11)[1] is None
    assert mail.parse_emails("a@example.com,b@example.com", limit=1) == ([], "En fazla 1 adres.")


# --- validate -----------------------------------------------------------------

def test_validate_ok():
    assert mail.validate("smtp.example.com", "587", "me@example.com", "starttls") is None


@pytest.mark.parametrize(("args", "needle"), [
    (("", "587", "me@example.com", "ssl"), "sunucusu"),
    (("bad host", "587", "me@example.com", "ssl"), "sunucusu"),
    (("h.example.com", "0", "me@example.com", "ssl"), "port"),
    (("h.example.com", "65536", "me@example.com", "ssl"), "port"),
    (("h.example.com", "abc", "me@example.com", "ssl"), "port"),
    (("h.example.com", "-1", "me@example.com", "ssl"), "port"),
    (("h.example.com", "25", "not-mail", "ssl"), "Gönderen"),
    (("h.example.com", "25", "me@example.com", "tls1"), "Şifreleme"),
])
def test_validate_rejects(args, needle):
    err = mail.validate(*args)
    assert err and needle in err


# --- status -------------------------------------------------------------------

def test_status_defaults_and_secret_not_exposed(env):
    st = mail.status()
    assert st == {"configured": False, "host": "", "port": "587", "user": "", "sender": "",
                  "tls": "starttls", "has_pass": False}
    db.set_setting("smtp.host", "smtp.example.com")
    assert mail.status()["configured"] is False  # needs a sender too
    db.set_setting("smtp.from", "me@example.com")
    db.set_setting("smtp.pass", "hunter2")
    st = mail.status()
    assert st["configured"] is True and st["has_pass"] is True
    assert "hunter2" not in repr(st)


# --- send ---------------------------------------------------------------------

class FakeSMTP:
    instances = []

    def __init__(self, host, port, timeout=None, context=None):
        self.host, self.port, self.timeout, self.context = host, port, timeout, context
        self.calls, self.msg = [], None
        self.fail = None
        FakeSMTP.instances.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def starttls(self, context=None):
        self.calls.append("starttls")

    def login(self, user, pw):
        self.calls.append(("login", user, pw))
        if self.fail:
            raise self.fail

    def send_message(self, msg):
        self.calls.append("send")
        self.msg = msg


@pytest.fixture()
def smtp(env, monkeypatch):
    FakeSMTP.instances = []
    monkeypatch.setattr(mail.smtplib, "SMTP", FakeSMTP)
    monkeypatch.setattr(mail.smtplib, "SMTP_SSL", type("FakeSSL", (FakeSMTP,), {}))
    db.set_setting("smtp.host", "smtp.example.com")
    db.set_setting("smtp.from", "nex@example.com")
    db.set_setting("smtp.port", "2525")
    return FakeSMTP


def test_send_requires_config(env):
    with pytest.raises(RuntimeError, match="ayarlı değil"):
        mail.send(["a@example.com"], "s", "b")


def test_send_requires_recipients(smtp):
    with pytest.raises(RuntimeError, match="alıcı yok"):
        mail.send([], "s", "b")


def test_send_starttls_with_login_and_headers(smtp):
    db.set_setting("smtp.user", "u")
    db.set_setting("smtp.pass", "p")
    mail.send(["a@example.com", "b@example.com"], "Konu\r\nBcc: evil@example.com" + "x" * 300, "gövde", reply_to="r@example.com")
    s = FakeSMTP.instances[0]
    assert (s.host, s.port, s.timeout) == ("smtp.example.com", 2525, 20)
    assert s.calls == ["starttls", ("login", "u", "p"), "send"]
    assert s.msg["From"] == "nex@example.com"
    assert s.msg["To"] == "a@example.com, b@example.com"
    assert s.msg["Reply-To"] == "r@example.com"
    assert "\n" not in s.msg["Subject"] and "\r" not in s.msg["Subject"]
    assert len(s.msg["Subject"]) <= 200
    assert s.msg["Bcc"] is None
    assert s.msg["Message-ID"].endswith("@example.com>")
    assert s.msg.get_content().strip() == "gövde"


def test_send_ssl_mode_skips_starttls_and_anonymous_skips_login(smtp):
    db.set_setting("smtp.tls", "ssl")
    mail.send(["a@example.com"], "s", "b")
    s = FakeSMTP.instances[0]
    assert type(s).__name__ == "FakeSSL"
    assert s.calls == ["send"]


def test_send_plain_mode_no_tls(smtp):
    db.set_setting("smtp.tls", "none")
    mail.send(["a@example.com"], "s", "b")
    assert FakeSMTP.instances[0].calls == ["send"]


@pytest.mark.parametrize(("exc", "msg"), [
    (smtplib.SMTPAuthenticationError(535, b"bad creds secret-token"), "kimlik doğrulaması"),
    (smtplib.SMTPRecipientsRefused({"a@example.com": (550, b"no")}), "reddedildi"),
    (smtplib.SMTPServerDisconnected("secret-host"), "SMTPServerDisconnected"),
    (OSError("secret-path"), "OSError"),
])
def test_send_maps_errors_without_leaking_details(smtp, exc, msg):
    db.set_setting("smtp.user", "u")
    db.set_setting("smtp.pass", "p")
    orig = FakeSMTP.login

    def boom(self, user, pw):
        raise exc
    FakeSMTP.login = boom
    try:
        with pytest.raises(RuntimeError) as ei:
            mail.send(["a@example.com"], "s", "b")
    finally:
        FakeSMTP.login = orig
    assert msg in str(ei.value)
    assert "secret" not in str(ei.value)
    assert ei.value.__cause__ is None


def test_send_connection_error_is_wrapped(env, monkeypatch):
    db.set_setting("smtp.host", "smtp.example.com")
    db.set_setting("smtp.from", "nex@example.com")

    def refuse(*a, **k):
        raise ConnectionRefusedError("nope")
    monkeypatch.setattr(mail.smtplib, "SMTP", refuse)
    with pytest.raises(RuntimeError, match="ConnectionRefusedError"):
        mail.send(["a@example.com"], "s", "b")
