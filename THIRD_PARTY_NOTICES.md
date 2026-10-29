# Third-party notices

Code or data copied into this repository from other projects, with their
licences. Dependencies installed by uv and pnpm are not listed here; their
licences ship with each package.

## Procrastinate

`backend/src/bgk_vuln_radar/migrations/sql/procrastinate-3.10.0-schema.sql` is
the database schema of Procrastinate 3.10.0, copied so the first migration
always creates the same job-queue schema.

- Source: https://github.com/procrastinate-org/procrastinate
- Licence: MIT

```
MIT License

Copyright (c) 2019-2021, PeopleDoc
Copyright (c) 2021-2023, Joachim Jablon, Eric Lemoine
Copyright (c) 2024-, Joachim Jablon, Kai Schlamp

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## VulnRadar (planned)

Phase 1 adapts feed download and CVE parsing code from VulnRadar
(https://github.com/RogoLabs/VulnRadar, MIT licence, see docs/PLAN.md,
"Reuse from VulnRadar"). Its licence text goes here together with that code.

## Vulnerability data

The radar stores and shows data from these sources; their terms apply to it.

- **CVE Records** (CVE List V5, <https://github.com/CVEProject/cvelistV5>): used per the CVE
  Program Terms of Use, <https://www.cve.org/Legal/TermsOfUse>. CVE® is a registered trademark
  of The MITRE Corporation. Records include CISA's ADP Vulnrichment container.
  `backend/tests/fixtures/cve5/` holds twelve records from it, as test data.
- **CISA Known Exploited Vulnerabilities catalog**: CC0 1.0 (public domain),
  <https://github.com/cisagov/kev-data>.
- **EPSS scores**: published freely and openly by FIRST's EPSS SIG (scores computed by
  Empirical Security), <https://www.first.org/epss/>.
- **Ubuntu OVAL** (CVE definitions per release), © Canonical Ltd.,
  <https://security-metadata.canonical.com/oval/>.
- **Oracle Linux ELSA OVAL**, © Oracle, <https://linux.oracle.com/security/oval/>.
- **AlmaLinux OVAL** (ALSA errata), © AlmaLinux OS Foundation,
  <https://security.almalinux.org/oval/>.
- **NVD** (API 2.0: scores, CPE configurations, status), <https://nvd.nist.gov/>: "This product
  uses data from the NVD API but is not endorsed or certified by the NVD." (shown on the Sources
  page, as NVD's terms ask).
- **ENISA EU Vulnerability Database (EUVD)**, © European Union Agency for Cybersecurity (ENISA),
  <https://euvd.enisa.europa.eu/>: the EUVD ID of each CVE and since when ENISA lists it as
  exploited; the source is named on the Sources page.
- **BSI CERT-Bund, Warn- und Informationsdienst (WID)**, © Bundesamt für Sicherheit in der
  Informationstechnik (BSI), <https://wid.cert-bund.de/>: of each public (TLP WHITE) CSAF advisory
  its ID, title, summary and rating, its CVEs, and the products with version ranges; the source is
  named on the Sources page.
- **Metasploit Framework module metadata** (`db/modules_metadata_base.json`), © Rapid7,
  BSD-3-Clause licence, <https://github.com/rapid7/metasploit-framework>.
- **Exploit-DB's list of exploits** (`files_exploits.csv`: each entry's number, title, date, type,
  platform, whether it is verified, and the CVEs it names), © OffSec, from the exploitdb repository
  (GPL-2.0), <https://gitlab.com/exploit-database/exploitdb>. The exploits themselves are never
  fetched; the website is linked by number.
- **Nuclei templates' list of CVEs** (`cves.json`: each template's CVE, name, severity and file),
  © ProjectDiscovery, MIT licence, <https://github.com/projectdiscovery/nuclei-templates>. The
  templates themselves are linked, never fetched.
- **Rapid7 blog** (titles and links of posts on emergent threats and Rapid7's disclosures), ©
  Rapid7, <https://www.rapid7.com/blog/>; the posts are linked, not copied.
- **Rapid7 InsightVM vulnerability content** (checks, the CVEs they name, exploit references),
  © Rapid7, read with BGK's InsightVM licence through the Cloud Integration API and shown only
  to the radar's users. The Rapid7 Vulnerability & Exploit Database website is linked, never
  fetched: its terms forbid copying its content.

`backend/tests/fixtures/oval/` holds three small files in these feeds' format, written for
the tests; their CVE IDs, package names and versions are taken from real advisories.
