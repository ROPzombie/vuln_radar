"""CPE names, in the 2.3 formatted-string form and the older 2.2 URI form."""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import unquote

#: Splits a 2.3 formatted string at colons that are not escaped with a backslash.
_UNESCAPED_COLON = re.compile(r"(?<!\\):")
_PARTS = frozenset({"a", "o", "h"})


@dataclass(frozen=True, slots=True)
class Cpe:
    """The parts the radar uses. ``*`` means any value, ``-`` not applicable.

    ``vendor`` and ``product`` keep CPE's escaping (``pipeline\\:_groovy``), as
    the CPE dictionary does; ``version``, ``update`` and ``target_sw`` are unescaped.
    """

    part: str
    vendor: str
    product: str
    version: str
    update: str
    #: The software it runs on (``macos`` for Microsoft's Office for Mac, ``android``), or ``*``.
    target_sw: str = "*"

    @property
    def key(self) -> str:
        """The lookup key of the product: ``vendor:product``."""
        return f"{self.vendor}:{self.product}"

    @property
    def vendor_name(self) -> str:
        """The vendor without CPE's escaping: ``pipeline:_groovy``, ``visual_c++``."""
        return _unescape(self.vendor)

    @property
    def product_name(self) -> str:
        return _unescape(self.product)


def _unescape(value: str) -> str:
    return re.sub(r"\\(.)", r"\1", value)


def parse_cpe(value: object) -> Cpe | None:
    """Parse ``cpe:2.3:a:vendor:product:version:...`` or ``cpe:/a:vendor:product:version``.

    Returns None for anything that is not a CPE naming a vendor and a product.
    """
    if not isinstance(value, str):
        return None
    text = value.strip()
    if text.startswith("cpe:2.3:"):
        fields = _UNESCAPED_COLON.split(text[len("cpe:2.3:") :])
        if len(fields) != 11:
            return None
        part, vendor, product, version, update = (field.lower() for field in fields[:5])
        version, update, target_sw = _unescape(version), _unescape(update), _unescape(fields[8].lower())
    elif text.startswith("cpe:/"):
        fields = [unquote(field).lower() for field in text[len("cpe:/") :].split(":")]
        fields += [""] * (5 - len(fields))
        part, vendor, product = fields[0], fields[1], fields[2]
        version, update = fields[3] or "*", fields[4] or "*"
        # 2.2 packs the newer attributes into the edition: "~edition~sw_edition~target_sw~target_hw~other".
        packed = fields[5].split("~") if len(fields) > 5 and fields[5].startswith("~") else []
        target_sw = packed[3] if len(packed) > 3 else "*"
    else:
        return None
    if part not in _PARTS or vendor in ("", "*", "-") or product in ("", "*", "-"):
        return None
    return Cpe(
        part=part,
        vendor=vendor,
        product=product,
        version=version or "*",
        update=update or "*",
        target_sw=target_sw or "*",
    )
