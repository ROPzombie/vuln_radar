"""Articles of the news board as the normaliser stores them, for the tests of the board and its mail."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bgk_vuln_radar.models import NewsArticle, NewsArticleCve
from bgk_vuln_radar.sources.news import FEEDS_BY_NAME


async def tell(sessionmaker: async_sessionmaker[AsyncSession], told: list[tuple[str, str, float, list[str]]]) -> None:
    """Articles as the normaliser stores them: ``(feed, title, hours ago, the CVEs it names)``."""
    now = datetime.now(UTC)
    async with sessionmaker() as db:
        for feed, title, hours, cves in told:
            article = NewsArticle(
                id=uuid.uuid4(),
                feed=feed,
                guid=uuid.uuid4().hex,
                title=title,
                link=f"https://{sorted(FEEDS_BY_NAME[feed].hosts)[0]}/{uuid.uuid4().hex}",
                published=now - timedelta(hours=hours),
                language=FEEDS_BY_NAME[feed].language,
                kind=FEEDS_BY_NAME[feed].kind,
            )
            db.add(article)
            await db.flush()
            db.add_all(NewsArticleCve(article_id=article.id, cve_id=cve_id) for cve_id in cves)
        await db.commit()


#: Twelve days of ordinary headlines, before the days the tests look at: what makes a term common.
ORDINARY = [
    ("thn", f"Microsoft closes hole number{n} in Windows and Google Chrome", 24.0 * day + n, [])
    for day in range(4, 16)
    for n in range(10)
]
