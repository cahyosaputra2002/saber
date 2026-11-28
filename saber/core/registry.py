"""Plugin registry: discovers and runs Saber modules.

Modules register themselves here; the CLI asks the registry what is available.
"""

from __future__ import annotations

from typing import Any

from .plugin import ModuleContext, SaberPlugin


def _guard_redirects(plugin: SaberPlugin, ctx: ModuleContext) -> None:
    """Make the hard scope gate cover redirect hops, not just the target the
    caller named. A live run on the Meta engagement followed a 302 to a host
    absent from the allowlist — the gate is only as hard as the wire it polices.

    Only the production provider is touched: an injected provider (tests, an
    alternate transport) carries its own contract and is left alone. The
    callback reads the current context's gate on every hop, so a re-used
    registry singleton never answers with a stale engagement's scope."""
    from .http import RealHttp

    provider = getattr(plugin, "http", None)
    if isinstance(provider, RealHttp):
        provider.scope_allows = lambda url: bool(ctx.scope.check(url))


class PluginRegistry:
    def __init__(self) -> None:
        self._plugins: dict[str, SaberPlugin] = {}

    def register(self, plugin: SaberPlugin) -> None:
        """Register a plugin; idempotent for the same class, loud for a clash.

        A module imported through two different paths (``saber.plugins.hydra``
        and a bare ``hydra``) executes its module body twice and therefore
        registers twice. That used to raise and take the whole process down for
        a name that was in fact the same plugin. Same name + same class is now
        a no-op; a *different* class claiming the same name is still an error.
        """
        existing = self._plugins.get(plugin.name)
        if existing is not None:
            if type(existing) is type(plugin):
                return
            raise ValueError(
                f"plugin name conflict: {plugin.name!r} is claimed by both "
                f"{type(existing).__name__} and {type(plugin).__name__}"
            )
        self._plugins[plugin.name] = plugin

    def names(self) -> list[str]:
        return sorted(self._plugins.keys())

    def get(self, name: str) -> SaberPlugin | None:
        return self._plugins.get(name)

    def run(self, name: str, targets: list[str], ctx: ModuleContext) -> dict[str, Any]:
        plugin = self.get(name)
        if plugin is None:
            raise KeyError(f"unknown plugin: {name}")
        _guard_redirects(plugin, ctx)
        return plugin.run(targets, ctx)


# Global registry. Plugins import and decorate into it.
registry = PluginRegistry()
