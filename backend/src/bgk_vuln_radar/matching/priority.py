"""P1 to P4 for a finding (docs/PLAN.md, section 6), with the rule that set it.

- **P1 Critical Priority / Immediate Action:** a confirmed or probable match of a vulnerability that is
  exploited: in CISA KEV, exploited according to ENISA's EUVD, "active" exploitation in CISA's SSVC, or
  exploited according to Microsoft's Security Update Guide (its own CVEs; decided 2026-10-29).
- **P2 High Priority:** a public exploit (a Metasploit exploit or auxiliary module,
  from the framework's metadata or Rapid7's vulnerability content, an Exploit-DB
  entry other than one that only crashes the service, from Exploit-DB's own list
  or Rapid7's content, or a Nuclei template), a Rapid7 Emergent Threat Response post, EPSS of
  10 % or more, a public proof of concept that SSVC calls automatable, or CVSS 9.0
  or more.
- **P3 Medium Priority:** CVSS 7.0 or more.
- **P4 Low Priority / Deferred Action:** everything else.

Internet-facing and DMZ software moves up one level when the vulnerability
can be attacked over the network. Matches by a merely similar name
("possible", later) stay at P3 or below unless the CVE is in KEV.
"""

from __future__ import annotations

from dataclasses import dataclass

EXPOSED = frozenset({"internet-facing", "dmz"})
EPSS_P2 = 0.10
CVSS_P2 = 9.0
CVSS_P3 = 7.0
#: Sources of public exploits, as the reason names them.
EXPLOITS = {"metasploit": "Metasploit", "exploitdb": "Exploit-DB", "nuclei": "Nuclei"}
#: Metasploit module types that count as public exploits; a post module needs a session first.
EXPLOIT_MODULES = ("exploit", "auxiliary")


@dataclass(frozen=True, slots=True)
class Facts:
    """What the priority depends on, from the vulnerability data."""

    kev: bool = False
    #: ENISA's EUVD lists it as exploited (all of KEV, and a few more).
    euvd_exploited: bool = False
    epss: float | None = None
    cvss: float | None = None
    #: From the shown CVSS metric: NETWORK, ADJACENT, LOCAL or PHYSICAL.
    attack_vector: str | None = None
    ssvc_exploitation: str | None = None
    ssvc_automatable: str | None = None
    #: Microsoft has seen it exploited (``msrc_status``).
    msrc_exploited: bool = False
    #: Sources of public exploits for the CVE, e.g. ``("metasploit",)``.
    exploits: tuple[str, ...] = ()
    #: Rapid7 wrote an Emergent Threat Response post on it.
    etr: bool = False


@dataclass(frozen=True, slots=True)
class Assessment:
    priority: str
    #: The rule that set it, as the findings show it: "in CISA KEV".
    reason: str
    #: The fact behind the rule: ``kev``, ``euvd``, ``ssvc``, ``msrc``, ``exploit``, ``etr``, ``epss``, ``cvss``, or
    #: ``""`` (no score).
    cause: str


def _base(confidence: str, facts: Facts) -> tuple[int, str, str]:
    exploitation = (facts.ssvc_exploitation or "").lower()
    if facts.kev or facts.euvd_exploited or exploitation == "active" or facts.msrc_exploited:
        if facts.kev:
            exploited, cause = "in CISA KEV", "kev"
        elif facts.euvd_exploited:
            exploited, cause = "exploited (ENISA EUVD)", "euvd"
        elif exploitation == "active":
            exploited, cause = "exploited (CISA SSVC)", "ssvc"
        else:
            exploited, cause = "exploited (Microsoft)", "msrc"
        return (1 if confidence != "possible" else 2), exploited, cause
    if facts.exploits:
        return 2, f"public exploit ({', '.join(EXPLOITS.get(s, s) for s in facts.exploits)})", "exploit"
    if facts.etr:
        return 2, "Rapid7 emergent threat response", "etr"
    if facts.epss is not None and facts.epss >= EPSS_P2:
        return 2, f"EPSS {facts.epss:.0%}", "epss"
    if exploitation == "poc" and (facts.ssvc_automatable or "").lower() == "yes":
        return 2, "public proof of concept, automatable (CISA SSVC)", "ssvc"
    if facts.cvss is not None and facts.cvss >= CVSS_P2:
        return 2, f"CVSS {facts.cvss:g}", "cvss"
    if facts.cvss is not None and facts.cvss >= CVSS_P3:
        return 3, f"CVSS {facts.cvss:g}", "cvss"
    return (4, f"CVSS {facts.cvss:g}", "cvss") if facts.cvss is not None else (4, "no CVSS score yet", "")


def assess(confidence: str, facts: Facts, exposure: str) -> Assessment:
    """The priority of a finding, the reason, and the fact behind it."""
    level, reason, cause = _base(confidence, facts)
    if confidence == "possible" and level < 3 and not facts.kev:
        level, reason = 3, f"{reason}; only a similar name"
    if level > 1 and exposure in EXPOSED and (facts.attack_vector or "").upper() == "NETWORK":
        level, reason = level - 1, f"{reason}; {exposure}, attackable over the network"
    return Assessment(f"P{level}", reason, cause)


def priority(confidence: str, facts: Facts, exposure: str) -> tuple[str, str]:
    """The priority of a finding and the reason, e.g. ``("P1", "in CISA KEV")``."""
    assessment = assess(confidence, facts, exposure)
    return assessment.priority, assessment.reason
