"""Write the UI's table of CWE names from MITRE's CWE catalogue.

    python -I scripts/cwe-names.py <cwec_latest.xml.zip> frontend/src/data/cwe-names.json

The catalogue: https://cwe.mitre.org/data/xml/cwec_latest.xml.zip (about 2 MB, a few releases a
year). The table maps the number to the name ("787": "Out-of-bounds Write") for the weaknesses and
categories the records cite; the Lookup page and the finding's panel show the name next to the ID.
Run it with ``-I`` and keep the download in a directory of its own: it is untrusted data.
"""

from __future__ import annotations

import json
import sys
import zipfile

from defusedxml import ElementTree


def main(zip_path: str, out_path: str) -> None:
    with zipfile.ZipFile(zip_path) as archive:
        name = next(n for n in archive.namelist() if n.endswith(".xml"))
        with archive.open(name) as xml:
            root = ElementTree.parse(xml).getroot()
    names: dict[str, str] = {}
    for element in root.iter():
        if element.tag.rsplit("}", 1)[-1] in ("Weakness", "Category") and element.get("ID") and element.get("Name"):
            names[element.get("ID", "")] = element.get("Name", "")
    with open(out_path, "w", encoding="utf-8") as out:
        json.dump(dict(sorted(names.items(), key=lambda item: int(item[0]))), out, ensure_ascii=False, indent=0)
        out.write("\n")
    print(f"{len(names)} CWE names written to {out_path}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
