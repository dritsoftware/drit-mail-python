"""The public API follows PEP 8: snake_case members, CapWords classes, UPPER_CASE enum members."""

from __future__ import annotations

import enum
import importlib
import inspect
import pkgutil
import re

import drit_mail

_SNAKE = re.compile(r"[a-z][a-z0-9_]*|[A-Z][A-Z0-9_]*")


def _public_modules():
    yield drit_mail
    for info in pkgutil.walk_packages(drit_mail.__path__, "drit_mail."):
        if not any(part.startswith("_") for part in info.name.split(".")):
            yield importlib.import_module(info.name)


def test_every_exported_name_exists() -> None:
    missing = [
        f"{module.__name__}.{name}"
        for module in _public_modules()
        for name in getattr(module, "__all__", ())
        if not hasattr(module, name)
    ]
    assert missing == []


def test_public_members_are_pep8_names() -> None:
    wrong: set[str] = set()
    for module in _public_modules():
        for name, value in vars(module).items():
            if name.startswith("_") or getattr(value, "__module__", "") != module.__name__:
                continue
            if inspect.isfunction(value) and not _SNAKE.fullmatch(name):
                wrong.add(f"{module.__name__}.{name}")
            if not inspect.isclass(value):
                continue
            for member in dir(value):
                if member.startswith("_"):
                    continue
                owner = next((base for base in value.__mro__ if member in vars(base)), value)
                if not owner.__module__.startswith("drit_mail"):
                    continue
                pattern = (
                    r"[A-Z][A-Z0-9_]*"
                    if issubclass(value, enum.Enum) and member in value.__members__
                    else _SNAKE.pattern
                )
                if not re.fullmatch(pattern, member):
                    wrong.add(f"{owner.__module__}.{owner.__name__}.{member}")
    assert sorted(wrong) == [], "\n".join(sorted(wrong))
