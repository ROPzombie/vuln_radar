"""Database engine and session factory (SQLAlchemy 2, async, psycopg 3)."""

from __future__ import annotations

from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine

from bgk_vuln_radar.core.settings import Settings


def create_engine(settings: Settings, *, application_name: str = "bgk-vuln-radar") -> AsyncEngine:
    """Engine with a bounded pool; dead connections are replaced transparently."""
    return create_async_engine(
        settings.sqlalchemy_url,
        pool_size=settings.db_pool_size,
        max_overflow=settings.db_pool_size,
        pool_pre_ping=True,
        pool_recycle=1800,
        connect_args={"application_name": application_name},
    )


def create_sessionmaker(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    """Sessions keep loaded objects usable after commit (no implicit reloads)."""
    return async_sessionmaker(engine, expire_on_commit=False)
