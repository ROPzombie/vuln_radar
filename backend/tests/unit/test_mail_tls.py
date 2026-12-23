"""The relay's certificate is checked against a given name when the relay is reached by its IP address."""

from __future__ import annotations

import inspect
import smtplib
import ssl
from typing import Any

from bgk_vuln_radar.notify.mail import _client


class Base:
    """What matters of smtplib: ``_host`` is the name handed to ``wrap_socket``."""

    _host = "10.0.0.5"
    wrapped: list[str]

    def __init__(self) -> None:
        self.wrapped = []

    def _get_socket(self, host: str, port: int, timeout: float | None) -> Any:
        self.wrapped.append(f"ssl:{self._host}")
        return object()

    def starttls(self, *, context: ssl.SSLContext | None = None) -> Any:
        self.wrapped.append(f"starttls:{self._host}")


def test_the_certificate_is_checked_against_the_given_name() -> None:
    named = _client(Base, "smtp.bg-kliniken.cloud")()  # type: ignore[arg-type]
    named.starttls(context=None)
    named._get_socket("10.0.0.5", 25, None)
    assert named.wrapped == ["starttls:smtp.bg-kliniken.cloud", "ssl:smtp.bg-kliniken.cloud"]
    # Without a name, the client is smtplib's own: the host connected to is checked.
    assert _client(Base, None) is Base  # type: ignore[arg-type]
    assert _client(Base, "") is Base  # type: ignore[arg-type]


def test_smtplib_still_hands_its_host_to_the_tls_layer() -> None:
    """The override sets ``_host``; it holds as long as smtplib passes it on as the server name."""
    assert "server_hostname=self._host" in inspect.getsource(smtplib.SMTP.starttls)
    assert "server_hostname=self._host" in inspect.getsource(smtplib.SMTP_SSL._get_socket)
