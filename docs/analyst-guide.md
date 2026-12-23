# Der Verwundbarkeitsradar – Leitfaden für Analystinnen und Analysten

Stand 2026-12-09. Die Oberfläche ist englisch; ihre Bezeichnungen stehen hier so, wie sie auf dem
Bildschirm erscheinen.

## Was der Radar tut

Der Radar kennt die Software unserer Standorte (**Sites**) – aus dem täglichen InsightVM-Export und
aus Einträgen von Hand für Appliances – und vergleicht sie stündlich mit den Verwundbarkeitsquellen:
CVE-Liste, NVD, CISA KEV, EPSS, die Advisories von Ubuntu, Oracle Linux und AlmaLinux, BSI
CERT-Bund (WID), Microsofts Security Update Guide, Exploit-Quellen (Metasploit, Nuclei, Exploit-DB,
Rapid7). Ein **Befund** (finding) ist ein Softwareeintrag zusammen mit einer CVE, die ihn betrifft.
Der Radar ergänzt InsightVM: er meldet, sobald eine CVE veröffentlicht ist, erklärt, warum sie passt,
und ordnet sie nach Dringlichkeit.

Begriffe: eine **Verwundbarkeit** ist eine CVE; eine **Schwachstelle** ist die Art des Fehlers
dahinter (CWE, z. B. „CWE-787 Out-of-bounds Write“). Ein **Team** besitzt Softwareeinträge einer Site
(über InsightVM-Asset-Gruppen oder bei Einträgen von Hand) und sieht deren Befunde.

## Prioritäten

| Priorität | Name | Wann |
|---|---|---|
| **P1** | Kritische Priorität / Sofortige Maßnahme | Die CVE wird ausgenutzt: CISA KEV, ENISA EUVD, CISA SSVC „active“ oder Microsofts Status „Exploited“. |
| **P2** | Hohe Priorität | Ein öffentlicher Exploit (Metasploit, Nuclei, Exploit-DB, Rapid7 Emergent Threat Response), EPSS ≥ 10 % oder CVSS ≥ 9,0. |
| **P3** | Mittlere Priorität | CVSS ≥ 7,0. |
| **P4** | Niedrige Priorität / Zurückgestellte Maßnahme | Alles andere. |

Software, die aus dem Internet oder in der DMZ erreichbar ist (**Exposure** internet-facing, dmz) und
deren CVE über das Netz angreifbar ist, rückt eine Stufe höher. Ein Befund mit **Confidence**
*possible* bleibt höchstens P3, außer die CVE steht in KEV. Die Begründung steht an jedem Befund
(„in CISA KEV“, „public exploit (Metasploit)“, „CVSS 9.8“, …).

**Confidence**: *confirmed* – der Versionsbereich der CVE trifft die installierte Version, oder
InsightVM erkennt die CVE auf den Maschinen; *probable* – das Produkt passt, die Version lässt sich
nicht prüfen (etwa ohne Versionsangabe), oder die Distribution meldet das Paket als betroffen ohne
Fix; *possible* – nur ein ähnlicher Name.

## Die Seiten

- **News**: worüber die IT-Sicherheitspresse (heise, golem.de, BleepingComputer, The Hacker News,
  The Register, SANS ISC, CISA) und das BSI gerade schreiben, stündlich aktualisiert, für 24 Stunden,
  3 oder 7 Tage oder 4 Wochen. Ein Eintrag ist eine CVE, die die Seiten nennen, eine IT-Sicherheitsmitteilung des
  BSI (**BSI notice**) oder ein Thema ohne CVE – ein Datenabfluss, eine Angriffskampagne –, das
  mindestens zwei Seiten aufgreifen und das eigene Software betrifft: ein Softwareeintrag trägt den
  Namen, der die Überschriften verbindet. Themen ohne Bezug zu unserer Software zeigt die Seite
  nicht. Unter
  **Announcements** steht, was drei Seiten behandeln oder das BSI meldet, unter **Mentions** der
  Rest. Die Plaketten sagen, ob es uns betrifft: bei einer CVE die offenen Befunde je Site (oder
  **not in any inventory**), bei einem Thema die Softwareeinträge, die seinen Namen tragen. Ein
  Artikel mit **≈** nennt selbst keine CVE; er steht dort, weil seine Überschrift dieselbe
  Geschichte erzählt. **Site** oben beschränkt die Seite auf das, was eine Site betrifft: die CVEs,
  zu denen sie offene Befunde hat, und die Themen, deren Namen ihre Software trägt. Die Seite
  ändert keine Priorität: sie zeigt, worüber gesprochen wird, die Befunde sagen, was zu tun ist.
- **Radar**: die Neuigkeiten der letzten 24, 48 oder 72 Stunden einer Site (**Site**, **Team**
  oben). Die Kacheln filtern: P1–P4, CVEs in KEV, mit Exploit, exponierte Software, ein jetzt
  genannter Fix, eine neue Erkennung durch InsightVM, Pakete ohne Fix, CVEs ohne InsightVM-Check.
  Je Softwareeintrag stehen die fünf dringendsten CVEs; **Show n more** klappt die übrigen auf
  (höchstens 50, der Rest über **all n of its news in Findings**).
  Was gerade von Hand eingetragen wurde, erscheint hier nicht: es ist kein Ereignis, sondern
  bekannt. Die Kachel **resolved** zählt, was der Radar im Zeitraum selbst geschlossen hat (Update
  installiert, Software entfernt, Datenlage geändert). Sie filtert nicht, denn die Liste darunter
  enthält nur offene Befunde: ein Klick zeigt genau diese Befunde unter **Findings** (Status
  **Resolved**, **Resolved since**). Unter **Feeds** steht der Zustand jeder Quelle.
- **Findings**: alle Befunde mit Filtern (**Priority**, **Status**, **Confidence**, **Exposure**,
  **CISA KEV**, **Fix**, **Rapid7**, **Team**, **Search**). **By software** gruppiert sie nach
  Softwareeintrag, mit der Version, auf die ein Update alles behebt (**Update to**) – die Ansicht
  für die Planung. **Export CSV** exportiert die gefilterte Liste. Ein Klick öffnet den Befund:
  **Why it matched** (die Aussagen der Quellen zur installierten Version), **Rapid7** (ob InsightVM
  die CVE erkennt), **Triage**, Links zu BSI und ENISA.
- **Software**: die Einträge der Site, Herkunft (InsightVM, Liste, von Hand), Teams, **Exposure**.
  **Add software** für alles, was InsightVM nicht sieht (Appliances, SaaS); **Import a list** für
  CSV-Dateien. Einträge von Hand haben ein Datum **Confirm by**, an dem bestätigt werden soll, dass
  die Software noch in Betrieb ist.
- **Mapping review**: Namen aus InsightVM, die der Radar keinem Produkt der Verwundbarkeitsdaten
  zuordnen kann. Zuordnen (**Map**), ignorieren, oder einen Namen beobachten lassen, bis eine erste
  CVE ihn nennt.
- **Lookup**: eine CVE oder ein BSI-Advisory (WID-SEC-…) nachschlagen – mit der Antwort, ob und wo
  es uns betrifft (**Your software**). **Add to site** trägt ein genanntes Produkt direkt als
  Software ein.
- **Sites → Mail** und Kontomenü → **E-mail notifications**: E-Mails sind freiwillig. Jede Person
  schaltet den werktäglichen **Digest** (07:00) und die sofortigen **P1 mails** für ihre Sites oder
  Teams selbst ein und wählt die Sprache; die Owner einer Site hinterlegen gemeinsame Postfächer.
  Beide Mails nennen ein Produkt nur einmal, wenn dasselbe Update mehrere seiner Softwareeinträge
  behebt („Google Chrome · 91 Softwareeinträge, 62 Versionen“), mit jeder CVE einmal; der Link
  darunter öffnet **Findings** mit der Suche nach dem Produktnamen. Die Startseite **Radar** führt
  weiterhin jeden Softwareeintrag einzeln auf.
  **Security news** ist die Mail zur Seite News: werktags tagsüber, stündlich, sobald dort etwas
  erstmals unter **Announcements** steht – die CVEs und BSI-Mitteilungen mit den eigenen offenen
  Befunden, ein Thema ohne CVE nur, wenn eigene Software seinen Namen trägt. Was nachts oder am
  Wochenende hinzukommt, steht in der ersten Mail des nächsten Werktags. **Preview** zeigt die Mail
  für die heutigen Meldungen.

## Triage

Status eines Befunds: **new** → **acknowledged** (gesehen) → **in progress** (Update oder
Maßnahme läuft) → **mitigated** (anders entschärft), **not affected** (trifft uns nicht, mit
Begründung) oder **risk accepted** (bewusst getragen, mit Begründung und **Accepted until**,
höchstens sechs Monate; danach ist der Befund wieder offen). **resolved** setzt der Radar selbst:
das Update ist installiert, die Software ist weg, oder die Datenlage hat sich geändert.

Wer: Analystinnen und Analysten der Teams, denen die Software gehört, und die der ganzen Site;
ein Risiko akzeptieren nur die Owner der Site. Mehrere Befunde auf einmal: **Choose the findings
on this page**, dann **Triage**. Jede Entscheidung bleibt beim Befund – auch wenn InsightVM die
Software in einer neuen Version meldet: der Eintrag und seine Befunde bleiben dieselben, und nur
die CVEs, die die neue Version noch betreffen, bleiben offen.

Eine Triage wird aufgehoben, wenn Neuigkeiten den Befund auf P1 oder P2 heben: ein akzeptiertes
Risiko endet dann, und der Befund steht wieder als **new** da, mit dem Grund.

## Rapid7 und der Radar

Die Spalte **Rapid7** am Befund: *detected* – InsightVM findet die CVE auf Maschinen der Site (oder
des Teams); *check* – InsightVM hat einen Check dafür, hat sie aber nicht gefunden; *no check* –
InsightVM kennt die CVE nicht, hier zählt allein der Radar; *unknown* – die Rapid7-Daten sind noch
nicht geladen. Windows-CVEs, die älter als 60 Tage sind, überlässt der Radar InsightVM: Microsoft
nennt keine Build-Nummern, und die installierten Updates sieht nur der Scanner.

Dasselbe gilt seit dem 2026-12-09 für die Browser Chrome, Edge und Firefox (auch Firefox ESR): Eine
CVE ergibt dort 60 Tage lang Befunde, gerechnet ab ihrer Veröffentlichung oder ab ihrer Aufnahme in
KEV. Ein veralteter Browser ist von jeder CVE seit seinem Build betroffen, und jede seiner Versionen
auf der Site bekäme sie alle – drei Browser stellten so neun Zehntel der Befunde der größten Site.
Der Radar ist die Frühwarnung: Er zeigt, was neu ist. Welche Maschine noch eine alte Version hat,
zeigt InsightVM. Ein Befund, dessen CVE aus dem Fenster fällt, wird mit dem Grund „Browser CVEs
count for 60 days; Rapid7 checks the installed version“ geschlossen (**resolved**), ohne Mail. Ein
veralteter Browser behält Befunde, solange der Hersteller neue CVEs veröffentlicht, die ihn
betreffen; **By software** nennt weiterhin die Version, auf die zu aktualisieren ist.

Admins sehen unter **No Rapid7 check** alle CVEs, zu denen irgendeine Site offene Befunde hat und
für die InsightVM keinen Check kennt: eine Zeile je CVE mit der höchsten Priorität, der Software
und den betroffenen Sites, die dringendsten zuerst, mit **Export CSV** – die Liste für eine
Nachfrage bei Rapid7. Ein Klick auf eine Site zeigt deren Befunde zu dieser CVE unter **Findings**.

## Arbeitsweise, die sich bewährt

1. Morgens **Radar**, 24 Stunden, erst P1: Befund öffnen, **Why it matched** lesen, **Update to**
   prüfen, Status setzen.
2. Wöchentlich **Findings → By software**, Filter P2: die Einträge mit den meisten Befunden sind die
   Updates, die am meisten bringen.
3. **Mapping review**, wenn neue Software im Haus ist: ein unzugeordneter Name ist ein blinder
   Fleck.
4. Appliances und SaaS, die kein Agent sieht, unter **Software → Add software** oder über
   **Lookup → Add to site** eintragen; **Confirm by** ernst nehmen.
5. Das Digest-Mail für die eigenen Teams einschalten; P1-Mails für alles, wofür man zuständig ist.
