"""All connectors known to the application, by name."""

from __future__ import annotations

from bgk_vuln_radar.sources.base import Connector
from bgk_vuln_radar.sources.bsi_wid import BsiWid
from bgk_vuln_radar.sources.cvelist import CveListV5
from bgk_vuln_radar.sources.distro_oval import AlmaLinuxOval, OracleOval, UbuntuOval
from bgk_vuln_radar.sources.epss import Epss
from bgk_vuln_radar.sources.euvd import EuvdVulnerabilities
from bgk_vuln_radar.sources.exploitdb import ExploitDb
from bgk_vuln_radar.sources.kev import CisaKev
from bgk_vuln_radar.sources.metasploit import MetasploitModules
from bgk_vuln_radar.sources.msrc import MsrcUpdates
from bgk_vuln_radar.sources.news import SecurityNews
from bgk_vuln_radar.sources.nuclei import NucleiTemplates
from bgk_vuln_radar.sources.nvd import NvdCves
from bgk_vuln_radar.sources.rapid7_blog import Rapid7Blog
from bgk_vuln_radar.sources.rapid7_content import Rapid7Content

CONNECTORS: dict[str, type[Connector]] = {
    connector.name: connector
    for connector in (
        CveListV5,
        NvdCves,
        CisaKev,
        Epss,
        UbuntuOval,
        OracleOval,
        AlmaLinuxOval,
        Rapid7Content,
        MetasploitModules,
        Rapid7Blog,
        NucleiTemplates,
        ExploitDb,
        EuvdVulnerabilities,
        BsiWid,
        MsrcUpdates,
        SecurityNews,
    )
}
