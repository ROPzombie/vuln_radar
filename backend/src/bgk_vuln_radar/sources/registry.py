"""All connectors known to the application, by name."""

from __future__ import annotations

from bgk_vuln_radar.sources.base import Connector
from bgk_vuln_radar.sources.kev import CisaKev

CONNECTORS: dict[str, type[Connector]] = {connector.name: connector for connector in (CisaKev,)}
