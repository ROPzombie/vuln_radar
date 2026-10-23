"""Every route of a site goes through the membership check.

A new route under ``/api/sites/{slug}`` that forgets :func:`site_access` would
show a site's data to everyone signed in; this test fails before it ships.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from typing import Any

from fastapi.dependencies.models import Dependant
from fastapi.routing import APIRoute, iter_route_contexts

from bgk_vuln_radar.api.app import create_app

from conftest import make_settings


def _calls(dependant: Dependant) -> Iterator[Callable[..., Any]]:
    for dependency in dependant.dependencies:
        if dependency.call is not None:
            yield dependency.call
        yield from _calls(dependency)


def test_every_site_route_checks_membership() -> None:
    app = create_app(make_settings())
    # Routes of included routers, with their full path and effective dependencies.
    routes = [
        context
        for context in iter_route_contexts(app.routes)
        if isinstance(context.original_route, APIRoute) and (context.path or "").startswith("/api/sites/{slug}")
    ]
    assert routes
    for route in routes:
        dependant = route.dependant or route.original_route.dependant
        names = {getattr(call, "__qualname__", "") for call in _calls(dependant)}
        assert any(name.startswith("site_access.") for name in names), f"{route.path} skips site_access"
