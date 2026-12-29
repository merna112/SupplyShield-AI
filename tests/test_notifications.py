"""Unit tests for dry-run, SMTP (Mailpit), and Telegram notification dispatchers."""

from integrations.notifications import NotificationDispatcher
from integrations.notifications import sanitize_subject


def test_dry_run_records_simulated_status() -> None:
    dispatcher = NotificationDispatcher()
    res = dispatcher.send(
        channel="dry_run",
        recipient="ops@supplyshield.example.com",
        subject="Rescue Plan",
        body="Test message",
    )
    assert res["status"] == "simulated"


def test_telegram_without_token_skips_cleanly() -> None:
    dispatcher = NotificationDispatcher(telegram_bot_token=None)
    res = dispatcher.send(
        channel="telegram",
        recipient="123456",
        subject="Alert",
        body="Test",
    )
    assert res["status"] == "skipped"


def test_smtp_unreachable_returns_failed_without_raising() -> None:
    dispatcher = NotificationDispatcher(smtp_host="127.0.0.1", smtp_port=59998)
    res = dispatcher.send(
        channel="smtp",
        recipient="ops@supplyshield.example.com",
        subject="Alert",
        body="Test",
    )
    assert res["status"] == "failed"


def test_unsupported_channel_reported() -> None:
    res = NotificationDispatcher().send(
        channel="carrier_pigeon",
        recipient="x",
        subject="s",
        body="b",
    )
    assert res["status"] == "unsupported"


def test_sanitize_subject_replaces_crlf_with_space() -> None:
    subject = "Spoilage alert\r\nBcc: attacker@example.com"
    assert sanitize_subject(subject) == "Spoilage alert Bcc: attacker@example.com"


def test_sanitize_subject_replaces_lone_cr_and_lf() -> None:
    assert sanitize_subject("Alert\rBcc: a@example.com") == "Alert Bcc: a@example.com"
    assert sanitize_subject("Alert\nBcc: a@example.com") == "Alert Bcc: a@example.com"


def test_sanitize_subject_replaces_other_control_characters() -> None:
    subject = "Alert\t\x00\x07\x1b\x7fRescue plan"
    assert sanitize_subject(subject) == "Alert Rescue plan"


def test_sanitize_subject_collapses_and_trims_whitespace() -> None:
    subject = "  Rescue   plan \r\n  ready   now  "
    assert sanitize_subject(subject) == "Rescue plan ready now"


def test_sanitize_subject_preserves_normal_subject_text() -> None:
    subject = "Rescue plan: 12 crates — ready at 09:30!"
    assert sanitize_subject(subject) == subject


def test_sanitize_subject_handles_empty_and_control_only_subjects() -> None:
    assert sanitize_subject("") == ""
    assert sanitize_subject("\r\n\t\x00") == ""


def test_sanitize_subject_blocks_repeated_header_injection() -> None:
    subject = (
        "Alert\r\nBcc: first@example.com"
        "\r\nCc: second@example.com"
        "\nReply-To: third@example.com"
    )
    sanitized = sanitize_subject(subject)
    assert "\r" not in sanitized
    assert "\n" not in sanitized
    assert sanitized == (
        "Alert Bcc: first@example.com "
        "Cc: second@example.com "
        "Reply-To: third@example.com"
    )


def test_smtp_subject_header_is_sanitized(monkeypatch) -> None:
    class FakeSMTP:
        def __init__(self, host, port, timeout) -> None:
            self.host = host
            self.port = port
            self.timeout = timeout

        def __enter__(self):
            return self

        def __exit__(self, *args) -> None:
            return None

        def send_message(self, message) -> None:
            sent_messages.append(message)

    sent_messages = []
    monkeypatch.setattr("integrations.notifications.smtplib.SMTP", FakeSMTP)
    dispatcher = NotificationDispatcher()
    result = dispatcher.send(
        channel="smtp",
        recipient="ops@supplyshield.example.com",
        subject="Alert\r\nBcc: attacker@example.com",
        body="Test message",
    )
    assert result["status"] == "sent"
    assert result["channel"] == "smtp"
    assert len(sent_messages) == 1
    assert sent_messages[0]["Subject"] == "Alert Bcc: attacker@example.com"
    assert sent_messages[0]["Bcc"] is None
