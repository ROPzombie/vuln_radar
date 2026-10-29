"""A fake SMTP relay in place of smtplib's client: it records what it was sent, refuses chosen
recipients, and can be down."""

from __future__ import annotations

import smtplib
import ssl
from email.message import EmailMessage
from typing import Any


class FakeRelay:
    def __init__(self) -> None:
        self.messages: list[EmailMessage] = []
        self.steps: list[tuple[Any, ...]] = []
        self.refuse: set[str] = set()
        self.down = False

    def to(self) -> list[str]:
        return [str(message["To"]) for message in self.messages]

    def client(self) -> type:
        relay = self

        class FakeSMTP:
            def __init__(self, host: str, port: int, timeout: float | None = None, context: Any = None) -> None:
                if relay.down:
                    raise ConnectionRefusedError(111, "Connection refused")
                relay.steps.append(("connect", host, port))

            def starttls(self, context: ssl.SSLContext | None = None) -> None:
                relay.steps.append(("starttls", context is not None))

            def login(self, user: str, password: str) -> None:
                relay.steps.append(("login", user, bool(password)))

            def send_message(self, message: EmailMessage, to_addrs: list[str]) -> dict[str, Any]:
                (to,) = to_addrs
                if to in relay.refuse:
                    raise smtplib.SMTPRecipientsRefused({to: (550, b"5.1.1 no such user")})
                relay.messages.append(message)
                return {}

            def quit(self) -> None:
                relay.steps.append(("quit",))

            def close(self) -> None:
                relay.steps.append(("close",))

        return FakeSMTP
