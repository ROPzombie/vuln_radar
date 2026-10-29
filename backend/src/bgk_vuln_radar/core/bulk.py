"""Bulk writes: COPY, insert-or-update through a staging table, and updates of some columns.

Bulk data goes this way: psycopg writes the rows in C, inside the session's
transaction. executemany sends one statement per row, and SQLAlchemy's
multi-row INSERTs compile every single value: both made the first load of the
CVE list take twelve minutes.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any, cast

import psycopg
from psycopg import sql
from psycopg.types.json import Jsonb
from sqlalchemy import Table, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.asyncio import AsyncSession


def table_of(model: type[Any]) -> Table:
    return cast("Table", model.__table__)


async def copy_rows(db: AsyncSession, table: Table, rows: Sequence[dict[str, Any]], *, into: str | None = None) -> None:
    """``COPY`` ``rows`` (all with the same keys) into ``table``, or into the table ``into`` shaped like it."""
    if not rows:
        return
    columns = list(rows[0])
    jsonb = {column.name for column in table.columns if isinstance(column.type, JSONB)}
    statement = sql.SQL("COPY {} ({}) FROM STDIN").format(
        sql.Identifier(into or table.name), sql.SQL(", ").join(map(sql.Identifier, columns))
    )
    connection = await (await db.connection()).get_raw_connection()
    driver = cast("psycopg.AsyncConnection[Any]", connection.driver_connection)
    async with driver.cursor() as cursor, cursor.copy(statement) as copy:
        for row in rows:
            await copy.write_row([Jsonb(row[c]) if c in jsonb and row[c] is not None else row[c] for c in columns])


async def upsert_rows(
    db: AsyncSession, table: Table, rows: Sequence[dict[str, Any]], key: str, *, update: Sequence[str] | None = None
) -> None:
    """Insert or update ``rows`` by primary key ``key``: COPY into a temporary table, then one INSERT. A row
    that exists gets the columns ``update`` (default: all of ``rows``); its other columns stay as they are."""
    if not rows:
        return
    stage = f"{table.name}_stage"
    columns = list(rows[0])
    # Kept for the session; ON COMMIT DELETE ROWS empties it after each batch.
    await db.execute(text(f"CREATE TEMP TABLE IF NOT EXISTS {stage} (LIKE {table.name}) ON COMMIT DELETE ROWS"))
    await copy_rows(db, table, rows, into=stage)
    names = ", ".join(f'"{c}"' for c in columns)
    updates = ", ".join(f'"{c}" = EXCLUDED."{c}"' for c in (columns if update is None else update) if c != key)
    await db.execute(
        text(
            f"INSERT INTO {table.name} ({names}) SELECT {names} FROM {stage} "  # noqa: S608 - names from our models
            f'ON CONFLICT ("{key}") ' + (f"DO UPDATE SET {updates}" if updates else "DO NOTHING")
        )
    )
    await db.execute(text(f"DELETE FROM {stage}"))  # noqa: S608 - our own table name


async def update_rows(db: AsyncSession, table: Table, rows: Sequence[dict[str, Any]], key: str) -> None:
    """Set the columns of ``rows`` (all with the same keys, no JSON) in the rows with their ``key``, in one
    statement: each column's values go as one array. Rows that do not exist are left alone."""
    if not rows:
        return
    columns = list(rows[0])
    dialect = (await db.connection()).dialect
    types = {column.name: column.type.compile(dialect=dialect) for column in table.columns}
    arrays = ", ".join(f"CAST(:{c} AS {types[c]}[])" for c in columns)
    names = ", ".join(f'"{c}"' for c in columns)
    updates = ", ".join(f'"{c}" = u."{c}"' for c in columns if c != key)
    await db.execute(
        text(
            f"UPDATE {table.name} AS t SET {updates} "  # noqa: S608 - names from our models
            f'FROM unnest({arrays}) AS u({names}) WHERE t."{key}" = u."{key}"'
        ),
        {c: [row[c] for row in rows] for c in columns},
    )
