"""Optional UI-only localization with an English source-string fallback.

Translation data is kept in ``assets/locales``. This module is not imported by
the intelligence pipeline and never changes analysis inputs or outputs.
"""
from __future__ import annotations

from functools import lru_cache
from string import Formatter
import re
import json
from pathlib import Path


_HINDI_RESOURCE = Path(__file__).resolve().parents[2] / "assets" / "locales" / "hi.json"


@lru_cache(maxsize=1)
def _hindi_catalog() -> dict[str, str]:
    try:
        payload = json.loads(_HINDI_RESOURCE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    translations = payload.get("translations", {}) if isinstance(payload, dict) else {}
    return translations if isinstance(translations, dict) else {}


@lru_cache(maxsize=1)
def _hindi_templates() -> tuple[tuple[re.Pattern[str], str], ...]:
    """Compile catalog templates for dynamic values such as error names and IDs."""
    templates = []
    for source, translated in _hindi_catalog().items():
        if "{" not in source or not isinstance(translated, str):
            continue
        expression = []
        field_index = 0
        try:
            for literal, field, _format_spec, _conversion in Formatter().parse(source):
                expression.append(re.escape(literal))
                if field is not None:
                    group = f"value_{field_index}"
                    field_index += 1
                    expression.append(f"(?P<{group}>.+?)")
        except ValueError:
            continue
        templates.append((re.compile("^" + "".join(expression) + "$", re.DOTALL), translated))
    return tuple(templates)


def translate(english: str, language: str = "en") -> str:
    """Return a Hindi UI string when present; otherwise keep English verbatim."""
    if language not in {"hi", "hindi", "हिन्दी"}:
        return english
    value = _hindi_catalog().get(english)
    if isinstance(value, str) and value:
        return value
    for pattern, translated in _hindi_templates():
        match = pattern.fullmatch(english)
        if match:
            try:
                output = []
                value_index = 0
                for literal, field, _format_spec, _conversion in Formatter().parse(translated):
                    output.append(literal)
                    if field is not None:
                        output.append(match.group(f"value_{value_index}"))
                        value_index += 1
                if value_index == len(match.groupdict()):
                    return "".join(output)
            except (IndexError, KeyError, ValueError):
                break
    return english
