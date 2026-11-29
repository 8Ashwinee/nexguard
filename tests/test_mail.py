from nexguard import db, mail


def test_parse_emails_deduplicates_and_rejects_invalid():
    emails, err = mail.parse_emails("NOC@example.com, ops@example.com; noc@example.com")
    assert err is None
    assert emails == ["NOC@example.com", "ops@example.com"]

    bad, err = mail.parse_emails("not-an-email")
    assert bad == [] and err is not None

    too_many, err = mail.parse_emails("a@x.com b@x.com c@x.com", limit=2)
    assert too_many == [] and err is not None


def test_validate_and_status(env):
    assert mail.validate("smtp.example.com", "587", "alerts@example.com", "starttls") is None
    assert mail.validate("bad host!", "587", "alerts@example.com", "starttls") is not None
    assert mail.validate("smtp.example.com", "70000", "alerts@example.com", "starttls") is not None
    assert mail.validate("smtp.example.com", "587", "bad", "starttls") is not None
    assert mail.validate("smtp.example.com", "587", "alerts@example.com", "plain") is not None

    assert not mail.status()["configured"]
    db.set_setting("smtp.host", "smtp.example.com")
    db.set_setting("smtp.from", "alerts@example.com")
    st = mail.status()
    assert st["configured"] and st["host"] == "smtp.example.com"
