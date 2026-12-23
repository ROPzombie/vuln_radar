"""Base classes for API bodies."""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StringConstraints, model_validator


def _without_nul(value: object) -> object:
    """``value`` if no string in it (however nested) contains a NUL character."""
    if isinstance(value, str):
        if "\x00" in value:
            raise ValueError("NUL characters are not allowed")
    elif isinstance(value, dict):
        for item in value.values():
            _without_nul(item)
    elif isinstance(value, list | tuple):
        for item in value:
            _without_nul(item)
    return value


class RequestModel(BaseModel):
    """Incoming body: unknown fields are an error, not silently ignored."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    @model_validator(mode="before")
    @classmethod
    def _no_nul(cls, data: object) -> object:
        """PostgreSQL refuses text with NUL in it: a validation error here, not a 500 at the database."""
        return _without_nul(data)


class ResponseModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


Slug = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9-]{1,39}$")]
Name = Annotated[str, StringConstraints(min_length=1, max_length=100)]
Description = Annotated[str, StringConstraints(max_length=2000)]
MailAddress = Annotated[str, StringConstraints(max_length=320, pattern=r"^[^@\s<>,;]+@[^@\s<>,;]+\.[^@\s<>,;]+$")]


def _distinct(addresses: list[str]) -> list[str]:
    return list({address.lower(): address for address in reversed(addresses)}.values())[::-1]


#: The language of mails: English or German.
MailLanguage = Literal["en", "de"]
#: Shared mailboxes of a site or team, for the digest and the P1 mails; each once, whatever its case.
Mailboxes = Annotated[list[MailAddress], Field(max_length=20), AfterValidator(_distinct)]
