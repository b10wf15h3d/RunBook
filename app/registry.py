"""Finds tool modules in the modules/ folder."""
from __future__ import annotations

import importlib
import pkgutil
import traceback

import modules as modules_pkg
from modules.base import Module

_modules: dict[str, Module] = {}
load_errors: list[str] = []


def load_modules() -> dict[str, Module]:
    _modules.clear()
    load_errors.clear()
    for info in pkgutil.iter_modules(modules_pkg.__path__):
        if info.name in ("base",) or info.name.startswith("_"):
            continue
        try:
            mod = importlib.import_module(f"modules.{info.name}")
        except Exception:  # a broken module shouldn't stop the portal
            load_errors.append(f"modules/{info.name}.py failed to load:\n{traceback.format_exc(limit=3)}")
            continue
        instance = getattr(mod, "module", None)
        if isinstance(instance, Module) and instance.id:
            _modules[instance.id] = instance
    return _modules


def all_modules() -> list[Module]:
    if not _modules:
        load_modules()
    return sorted(_modules.values(), key=lambda m: (m.order, m.name))


def get_module(module_id: str) -> Module | None:
    if not _modules:
        load_modules()
    return _modules.get(module_id)


def register(module: Module) -> None:
    """Add a module at runtime (used by tests)."""
    _modules[module.id] = module
