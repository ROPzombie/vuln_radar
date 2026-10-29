"""Whether the database has the tables and columns the code expects.

A migration changed after it ran somewhere leaves that database without what was
added to it later: on 2026-10-25 ``site_match.feeds`` went into migration 0008
after 0008 had run on dcvmcp01, and every matching failed for a day without a
sound. ``migrate`` therefore compares the database with the models after
upgrading. A missing table or column fails it; other differences (types,
indexes) are reported.
"""

from __future__ import annotations

from typing import Any

from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import Connection, create_engine, pool

from bgk_vuln_radar.models import Base

#: Differences that break queries: the models have it, the database does not.
_MISSING = frozenset({"add_table", "add_column"})


def include_object(obj: Any, name: str | None, type_: str, reflected: bool, compare_to: Any) -> bool:
    """Procrastinate's tables come from its own schema file, not from the models."""
    return not (type_ == "table" and name is not None and name.startswith("procrastinate_"))


def _describe(item: Any) -> str:
    op = item[0]
    if op == "add_table":
        return f"table {item[1].name}"
    if op in ("add_column", "remove_column"):
        return f"column {item[2]}.{item[3].name}"
    if op == "remove_table":
        return f"table {item[1].name}"
    return " ".join(str(part) for part in item[:4])


def differences(connection: Connection) -> tuple[list[str], list[str]]:
    """(missing, other): what the models have and the database lacks, and every other difference."""
    context = MigrationContext.configure(connection, opts={"compare_type": True, "include_object": include_object})
    missing: list[str] = []
    other: list[str] = []
    for entry in compare_metadata(context, Base.metadata):
        # Changes to one column come as a list of tuples, everything else as one tuple.
        for item in entry if isinstance(entry, list) else [entry]:
            (missing if item[0] in _MISSING else other).append(f"{item[0]}: {_describe(item)}")
    return missing, other


def check(url: str) -> tuple[list[str], list[str]]:
    """:func:`differences` of the database at ``url`` (a SQLAlchemy URL with psycopg)."""
    engine = create_engine(url, poolclass=pool.NullPool)
    try:
        with engine.connect() as connection:
            return differences(connection)
    finally:
        engine.dispose()
