"""Plugin registry: discovers and runs Saber modules.

Modules register themselves here; the CLI asks the registry what is available.
"""

from __future__ import annotations

from typing import Any

from .plugin import ModuleContext, SaberPlugin


class PluginRegistry:
    def __init__(self) -> None:
        self._plugins: dict[str, SaberPlugin] = {}

    def register(self, plugin: SaberPlugin) -> None:
        if plugin.name in self._plugins:
            raise ValueError(f"plugin already registered: {plugin.name}")
        self._plugins[plugin.name] = plugin

    def names(self) -> list[str]:
        return sorted(self._plugins.keys())

    def get(self, name: str) -> SaberPlugin | None:
        return self._plugins.get(name)

    def run(self, name: str, targets: list[str], ctx: ModuleContext) -> dict[str, Any]:
        plugin = self.get(name)
        if plugin is None:
            raise KeyError(f"unknown plugin: {name}")
        return plugin.run(targets, ctx)


# Global registry. Plugins import and decorate into it.
registry = PluginRegistry()
