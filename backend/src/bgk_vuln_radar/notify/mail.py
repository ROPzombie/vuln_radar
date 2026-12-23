"""The messages, and sending them through the SMTP relay (as r7mailer does).

The relay is BGK's internal one (``RADAR_SMTP_HOST``): STARTTLS by default, a
login only if it wants one. smtplib blocks, so a batch of messages is sent in a
worker thread over one connection. Each recipient gets a message of their own:
nobody sees who else gets it.
"""

from __future__ import annotations

import smtplib
import ssl
from collections.abc import Sequence
from dataclasses import dataclass
from email.message import EmailMessage
from email.utils import formatdate, getaddresses, make_msgid
from typing import Any

import structlog

from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.notify.report import Rendered

log = structlog.get_logger(__name__)

TIMEOUT_SECONDS = 30


class MailNotConfigured(RuntimeError):
    """No relay or no sender address is configured."""


@dataclass(frozen=True, slots=True)
class Outcome:
    """What the relay did with one message."""

    recipient: str
    #: None: accepted; else why it was refused.
    error: str | None = None


def message(rendered: Rendered, *, sender: str, to: str) -> EmailMessage:
    """A mail with the text and the HTML body."""
    mail = EmailMessage()
    mail["Subject"] = rendered.subject
    mail["From"] = sender
    mail["To"] = to
    mail["Date"] = formatdate(localtime=True)
    mail["Message-ID"] = make_msgid(domain=_domain(sender))
    # Bulk mail, no replies from out-of-office assistants.
    mail["Auto-Submitted"] = "auto-generated"
    mail.set_content(rendered.text)
    mail.add_alternative(rendered.html, subtype="html")
    return mail


def ready(settings: Settings) -> str | None:
    """Why mail cannot be sent with ``settings``, or None if it can."""
    if not settings.smtp_host:
        return "no SMTP relay is configured (RADAR_SMTP_HOST)"
    if not settings.mail_from:
        return "no sender address is configured (RADAR_MAIL_FROM)"
    return None


def _tls_context(settings: Settings) -> ssl.SSLContext:
    if not settings.smtp_verify_tls:
        log.warning("mail.tls_unverified", host=settings.smtp_host)
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context
    bundle = settings.smtp_ca_file
    # The secret file exists in every installation, empty unless an internal CA is needed.
    own = bundle is not None and bundle.is_file() and bundle.stat().st_size > 0
    return ssl.create_default_context(cafile=str(bundle) if own else None)


def _client(base: type[smtplib.SMTP], tls_hostname: str | None) -> type[smtplib.SMTP]:
    """``base`` (``smtplib.SMTP`` or ``SMTP_SSL``), checking the relay's certificate against ``tls_hostname``
    instead of the host connected to. smtplib hands ``self._host`` to ``wrap_socket`` as the server name,
    in ``starttls`` and in ``SMTP_SSL._get_socket`` (``tests/unit/test_mail_tls.py`` watches that); a relay
    reached by its IP address with a certificate for its domain name is verified against that name."""
    if not tls_hostname:
        return base

    class Named(base):  # type: ignore[valid-type,misc]
        def _get_socket(self, host: str, port: int, timeout: float | None) -> Any:
            self._host = tls_hostname
            return super()._get_socket(host, port, timeout)

        def starttls(self, *, context: ssl.SSLContext | None = None) -> Any:
            self._host = tls_hostname
            return super().starttls(context=context)

    return Named


def _connect(settings: Settings) -> smtplib.SMTP:
    host = settings.smtp_host or ""
    port = settings.smtp_port or (465 if settings.smtp_security == "ssl" else 25)
    context = _tls_context(settings) if settings.smtp_security != "none" else None
    smtp: smtplib.SMTP
    if settings.smtp_security == "ssl":
        client = _client(smtplib.SMTP_SSL, settings.smtp_tls_hostname)
        smtp = client(host, port, timeout=TIMEOUT_SECONDS, context=context)  # type: ignore[call-arg]
    else:
        smtp = _client(smtplib.SMTP, settings.smtp_tls_hostname)(host, port, timeout=TIMEOUT_SECONDS)
    try:
        if settings.smtp_security == "starttls":
            smtp.starttls(context=context)
        if settings.smtp_username:
            password = settings.smtp_password.get_secret_value() if settings.smtp_password else ""
            smtp.login(settings.smtp_username, password)
    except BaseException:
        smtp.close()
        raise
    return smtp


def deliver(settings: Settings, messages: Sequence[EmailMessage]) -> list[Outcome]:
    """Send each message to its ``To`` over one connection (blocking: call it in a thread).

    Raises:
        MailNotConfigured: No relay or sender.
        smtplib.SMTPException, OSError: The relay could not be reached or refused the connection or login.
    """
    if (problem := ready(settings)) is not None:
        raise MailNotConfigured(problem)
    outcomes: list[Outcome] = []
    smtp = _connect(settings)
    try:
        for mail in messages:
            to = str(mail["To"])
            try:
                smtp.send_message(mail, to_addrs=[to])
                outcomes.append(Outcome(to))
            except (smtplib.SMTPRecipientsRefused, smtplib.SMTPDataError, smtplib.SMTPSenderRefused) as exc:
                outcomes.append(Outcome(to, f"{type(exc).__name__}: {exc}"[:500]))
    finally:
        try:
            smtp.quit()
        except smtplib.SMTPException, OSError:
            smtp.close()
    return outcomes


def _domain(sender: str) -> str:
    """The sender's domain, for the Message-ID (``make_msgid`` would look up the host's name)."""
    addresses = getaddresses([sender])
    address = addresses[0][1] if addresses else ""
    return address.rpartition("@")[2] or "localhost"
