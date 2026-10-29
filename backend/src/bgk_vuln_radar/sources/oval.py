"""OVAL files of the Linux distributions: which package versions fix which CVEs.

OVAL describes tests to run on a host ("is openssh-client older than
1:8.9p1-3ubuntu0.10?"). The radar has no hosts, only the packages Rapid7 found,
so it reads just the facts: per CVE (Ubuntu) or per advisory (Oracle Linux,
AlmaLinux) the packages, their fixed versions, or that no fix exists yet.

- **Ubuntu** (Canonical's CVE OVAL, one file per release): a definition per
  CVE, a test per source package. The test's object lists the source's binary
  packages (what Rapid7 reports), its state the fixed version; a test without
  a state means "might be affected, no fix yet". Kernels are tested by the
  running kernel's release (``5\\.15\\.0\\-\\d+(\\-generic|...)``) and its ABI.
- **Oracle Linux, AlmaLinux** (one file per major release): a definition per
  advisory (ELSA, ALSA) with its CVEs; tests name the binary RPMs and the
  version that fixes them. Oracle's files also carry advisories of other
  releases, and UEK kernels limit a fix to their version stream ("5.15.0").

An OVAL file lists every definition first and the tests, objects, states and
variables they refer to at the end, so definitions are kept in compact form
until the references can be resolved. The XML comes from the internet: it is
parsed with defusedxml (no DTD, no entities), streamed, and capped in size.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import IO, Any

from defusedxml import DefusedXmlException
from defusedxml.ElementTree import ParseError, iterparse

from bgk_vuln_radar.matching.distros import for_release
from bgk_vuln_radar.normalize.cve5 import CVE_ID

#: ``("AND" | "OR", children)``; a child is a nested node or ``(test_ref, comment)``.
Node = tuple[str, list[Any]]

_QUOTED = re.compile(r"'([^']+)'")
_KERNEL_NAME = re.compile(r"kernel '([^']+)' running")
#: ``5\.15\.0\-\d+(\-generic|\-generic\-64k)``: version, then the flavours.
_KERNEL_PATTERN = re.compile(
    r"^(?P<version>\d+(?:\\\.\d+)+)\\-\\d\+\((?P<flavors>\\-[a-z0-9\\\-]+(?:\|\\-[a-z0-9\\\-]+)*)\)$"
)
_FLAVOR = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
#: A version stream as Oracle writes it in a version test: "5.15.0", "^5\.15\.0", "^1\.26\." (cri-o).
_STREAM = re.compile(r"^\^?(\d+(?:\\?\.\d+)*(?:\\?\.)?)$")
_MAX_PROBLEMS = 50


class OvalError(ValueError):
    """The file is not OVAL of the expected shape."""


class _Capped:
    """A binary stream that fails once more than ``limit`` bytes were read (decompression bombs)."""

    def __init__(self, stream: IO[bytes], limit: int) -> None:
        self._stream, self._limit, self._read = stream, limit, 0

    def read(self, size: int = -1) -> bytes:
        data = self._stream.read(size)
        self._read += len(data)
        if self._read > self._limit:
            raise OvalError(f"more than {self._limit} bytes of XML")
        return data


@dataclass
class OvalResult:
    """What one OVAL file says: records to store, and what could not be read."""

    records: list[tuple[str, dict[str, Any]]] = field(default_factory=list)
    problems: list[tuple[str, str]] = field(default_factory=list)

    def problem(self, source_id: str, error: str) -> None:
        if len(self.problems) < _MAX_PROBLEMS:
            self.problems.append((source_id, error))


def _local(tag: object) -> str:
    return str(tag).rpartition("}")[2]


def _criteria(element: Any) -> Node:
    children: list[Any] = []
    for child in element:
        tag = _local(child.tag)
        if tag == "criteria":
            children.append(_criteria(child))
        elif tag == "criterion":
            children.append((child.get("test_ref") or "", child.get("comment") or ""))
    return (element.get("operator") or "AND").upper(), children


@dataclass
class _Parsed:
    """Everything of an OVAL file the radar uses, before the references are resolved."""

    definitions: list[tuple[dict[str, Any], Node]] = field(default_factory=list)
    #: test id → (kind, object id, state id)
    tests: dict[str, tuple[str, str | None, str | None]] = field(default_factory=dict)
    #: object id → (name or None, variable id or None, comment)
    objects: dict[str, tuple[str | None, str | None, str]] = field(default_factory=dict)
    #: state id → {field: (operation, value)}
    states: dict[str, dict[str, tuple[str, str]]] = field(default_factory=dict)
    variables: dict[str, list[str]] = field(default_factory=dict)


def _metadata(definition: Any) -> dict[str, Any]:
    meta: dict[str, Any] = {"id": definition.get("id") or "", "references": []}
    metadata = next((c for c in definition if _local(c.tag) == "metadata"), None)
    if metadata is None:
        return meta
    for child in metadata:
        tag = _local(child.tag)
        if tag == "title":
            meta["title"] = (child.text or "").strip()
        elif tag == "reference":
            meta["references"].append((child.get("source") or "", (child.get("ref_id") or "").strip()))
        elif tag == "advisory":
            for item in child:
                item_tag = _local(item.tag)
                if item_tag == "severity":
                    meta["severity"] = (item.text or "").strip()
                elif item_tag in ("issued", "public_date"):
                    meta.setdefault("issued", (item.get("date") or item.text or "").strip()[:10])
                elif item_tag == "cve":
                    meta.setdefault("cves", []).append(
                        ((item.text or "").strip(), item.get("priority"), item.get("usns"))
                    )
    return meta


def _parse(stream: IO[bytes], max_bytes: int, wanted_class: str) -> _Parsed:
    parsed = _Parsed()
    try:
        for _, element in iterparse(_Capped(stream, max_bytes), events=("end",), forbid_dtd=True):
            tag = _local(element.tag)
            if tag == "definition":
                if element.get("class") == wanted_class:
                    criteria = next((c for c in element if _local(c.tag) == "criteria"), None)
                    if criteria is not None:
                        parsed.definitions.append((_metadata(element), _criteria(criteria)))
                element.clear()
            elif tag.endswith("_test"):
                obj = next((c for c in element if _local(c.tag) == "object"), None)
                state = next((c for c in element if _local(c.tag) == "state"), None)
                parsed.tests[element.get("id") or ""] = (
                    tag,
                    obj.get("object_ref") if obj is not None else None,
                    state.get("state_ref") if state is not None else None,
                )
                element.clear()
            elif tag.endswith("_object"):
                name = next((c for c in element if _local(c.tag) == "name"), None)
                parsed.objects[element.get("id") or ""] = (
                    (name.text or "").strip() or None if name is not None and not name.get("var_ref") else None,
                    name.get("var_ref") if name is not None else None,
                    element.get("comment") or "",
                )
                element.clear()
            elif tag.endswith("_state"):
                parsed.states[element.get("id") or ""] = {
                    _local(c.tag): ((c.get("operation") or "equals"), (c.text or "").strip()) for c in element
                }
                element.clear()
            elif tag == "constant_variable":
                parsed.variables[element.get("id") or ""] = [
                    (v.text or "").strip() for v in element if _local(v.tag) == "value" and (v.text or "").strip()
                ]
                element.clear()
    except (ParseError, DefusedXmlException, OSError, EOFError) as exc:  # broken, hostile or truncated
        raise OvalError(f"not readable as OVAL XML: {type(exc).__name__}: {exc}") from exc
    if not parsed.definitions and not parsed.tests:
        raise OvalError("no OVAL definitions in the file")
    return parsed


def _leaves(node: Node) -> Iterator[tuple[str, str]]:
    for child in node[1]:
        if isinstance(child[1], list):
            yield from _leaves(child)
        else:
            yield child


# --- Ubuntu ---


def kernel_pattern(pattern: str) -> tuple[str, list[str]] | None:
    """``5\\.15\\.0\\-\\d+(\\-generic|\\-lowlatency)`` → ("5.15.0", ["generic", "lowlatency"])."""
    match = _KERNEL_PATTERN.match(pattern.strip())
    if match is None:
        return None
    flavors = [part.replace("\\-", "-").removeprefix("-") for part in match.group("flavors").split("|")]
    if not all(_FLAVOR.match(flavor) for flavor in flavors):
        return None
    return match.group("version").replace("\\.", "."), flavors


class _Ubuntu:
    def __init__(self, parsed: _Parsed, result: OvalResult, release: str) -> None:
        self.parsed, self.result, self.release = parsed, result, release
        self.binaries: dict[str, set[str]] = defaultdict(set)
        self.kernels: dict[str, dict[str, Any]] = {}

    def _package(self, test_ref: str, cve: str) -> list[Any] | None:
        _, object_ref, state_ref = self.parsed.tests.get(test_ref, ("", None, None))
        name, variable, comment = self.parsed.objects.get(object_ref or "", (None, None, ""))
        source = _QUOTED.search(comment)
        binaries = self.parsed.variables.get(variable or "", []) if variable else [name] if name else []
        if source is None or not binaries:
            self.result.problem(f"{self.release}:{cve}", f"test {test_ref} names no package")
            return None
        self.binaries[source.group(1)].update(binaries)
        if state_ref is None:
            return [source.group(1), None]
        operation, fixed = self.parsed.states.get(state_ref, {}).get("evr", ("", ""))
        if operation != "less than" or not fixed:
            self.result.problem(f"{self.release}:{cve}", f"package test {test_ref}: {operation} {fixed!r}")
            return None
        return [source.group(1), fixed]

    def _kernel(self, uname_ref: str, comment: str, cve: str) -> str | None:
        name = _KERNEL_NAME.search(comment)
        _, _, state_ref = self.parsed.tests.get(uname_ref, ("", None, None))
        pattern = self.parsed.states.get(state_ref or "", {}).get("os_release", ("", ""))[1]
        if name is None or not pattern:
            self.result.problem(f"{self.release}:{cve}", f"kernel test {uname_ref} is not understood")
            return None
        if name.group(1) not in self.kernels:
            parsed = kernel_pattern(pattern)
            if parsed is None:
                self.result.problem(f"{self.release}:kernels", f"kernel {name.group(1)!r}: pattern {pattern!r}")
                return None
            self.kernels[name.group(1)] = {"version": parsed[0], "flavors": parsed[1]}
        return name.group(1)

    def walk(self, node: Node, cve: str, packages: list[Any], kernels: list[Any]) -> None:
        children = node[1]
        if node[0] == "AND":
            unames = [c for c in children if not isinstance(c[1], list) and self._kind(c[0]) == "uname_test"]
            versions = [c for c in children if not isinstance(c[1], list) and self._kind(c[0]) == "variable_test"]
            if unames and versions:
                name = self._kernel(unames[0][0], unames[0][1], cve)
                _, _, state_ref = self.parsed.tests.get(versions[0][0], ("", None, None))
                operation, fixed = self.parsed.states.get(state_ref or "", {}).get("value", ("", ""))
                if name and operation == "less than" and fixed:
                    kernels.append([name, fixed])
                elif name:
                    self.result.problem(f"{self.release}:{cve}", f"kernel {name}: {operation} {fixed!r}")
                return
        for child in children:
            if isinstance(child[1], list):
                self.walk(child, cve, packages, kernels)
                continue
            kind = self._kind(child[0])
            if kind == "dpkginfo_test":
                if (package := self._package(child[0], cve)) is not None:
                    packages.append(package)
            elif kind == "uname_test" and (name := self._kernel(child[0], child[1], cve)):
                kernels.append([name, None])  # the kernel is affected and has no fix

    def _kind(self, test_ref: str) -> str:
        return self.parsed.tests.get(test_ref, ("", None, None))[0]


def parse_ubuntu(stream: IO[bytes], release: str, *, max_bytes: int) -> OvalResult:
    """Records of a Canonical CVE OVAL file: one per CVE, and the release's package and kernel catalogue.

    ``release`` ("22.04") prefixes the record IDs.
    """
    parsed = _parse(stream, max_bytes, "vulnerability")
    result = OvalResult()
    ubuntu = _Ubuntu(parsed, result, release)
    for meta, criteria in parsed.definitions:
        cves = [c for c in meta.get("cves", []) if CVE_ID.match(c[0])]
        if not cves:
            result.problem(f"{release}:{meta['id']}", "a definition without a CVE")
            continue
        cve, priority, usns = cves[0]
        packages: list[Any] = []
        kernels: list[Any] = []
        ubuntu.walk(criteria, cve, packages, kernels)
        if not packages and not kernels:
            continue
        result.records.append(
            (
                f"{release}:{cve}",
                {
                    "cve": cve,
                    "priority": (priority or meta.get("severity") or "").lower() or None,
                    "usns": [f"USN-{usn.strip()}" for usn in (usns or "").split(",") if usn.strip()][:50],
                    "published": meta.get("issued") or None,
                    "packages": packages,
                    "kernels": kernels,
                },
            )
        )
    result.records.append(
        (
            f"{release}:packages",
            {"packages": {source: sorted(names) for source, names in sorted(ubuntu.binaries.items())}},
        )
    )
    result.records.append((f"{release}:kernels", {"kernels": dict(sorted(ubuntu.kernels.items()))}))
    return result


# --- Oracle Linux, AlmaLinux ---


def _stream(pattern: str) -> str | None:
    match = _STREAM.match(pattern.strip())
    return match.group(1).replace("\\.", ".") if match else None


def parse_rpm(stream: IO[bytes], major: str, *, advisory_sources: frozenset[str], max_bytes: int) -> OvalResult:
    """Records of an Oracle Linux or AlmaLinux OVAL file: one per security advisory of release ``major``.

    ``advisory_sources`` are the reference sources that name the advisory
    (``elsa``, ``ALSA``). Fixed versions built for another release are left
    out; advisories left without a package are skipped.
    """
    parsed = _parse(stream, max_bytes, "patch")
    result = OvalResult()
    for meta, criteria in parsed.definitions:
        advisory = next((ref for source, ref in meta["references"] if source in advisory_sources and ref), None)
        advisory = advisory or (meta.get("title") or "").partition(":")[0].strip() or meta["id"]
        cves = sorted({ref for source, ref in meta["references"] if source == "CVE" and CVE_ID.match(ref)})
        if not cves:
            continue  # bug fix or enhancement advisory
        packages: dict[tuple[str, str | None], set[str]] = defaultdict(set)
        for test_ref, _ in _leaves(criteria):
            kind, object_ref, state_ref = parsed.tests.get(test_ref, ("", None, None))
            if kind != "rpminfo_test" or state_ref is None:
                continue
            state = parsed.states.get(state_ref, {})
            operation, fixed = state.get("evr", ("", ""))
            name = parsed.objects.get(object_ref or "", (None, None, ""))[0]
            if operation != "less than" or not fixed or not name:
                continue  # release, architecture and signature checks
            stream_pattern = None
            if "version" in state:
                stream_pattern = _stream(state["version"][1])
                if stream_pattern is None:
                    result.problem(f"{major}:{advisory}", f"{name}: version pattern {state['version'][1]!r}")
                    continue
            if for_release(fixed, major):
                packages[(name, stream_pattern)].add(fixed)
        if not packages:
            continue
        result.records.append(
            (
                f"{major}:{advisory}",
                {
                    "advisory": advisory,
                    "cves": cves,
                    "severity": (meta.get("severity") or "").lower() or None,
                    "title": (meta.get("title") or "")[:300] or None,
                    "issued": meta.get("issued") or None,
                    "packages": [
                        {"name": name, "fixed": sorted(fixed), "stream": stream_pattern}
                        for (name, stream_pattern), fixed in sorted(
                            packages.items(), key=lambda item: (item[0][0], item[0][1] or "")
                        )
                    ],
                },
            )
        )
    return result
