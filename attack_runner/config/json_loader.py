"""Shared JSON configuration loading helpers."""

from typing import TypeVar
from pydantic import ValidationError
from .schemas import StrictInputModel
from pathlib import Path
import json

T = TypeVar("T", bound=StrictInputModel)

class ConfigLoadError(RuntimeError):
    """Raised when a configuration document cannot be loaded."""


def _reject_duplicate_keys(
    pairs: list[tuple[str, object]],
) -> dict[str, object]:
    result: dict[str, object] = {}

    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON field.")

        result[key] = value

    return result


def _reject_nonstandard_constant(value: str) -> object:
    raise ValueError("Non-standard JSON constant.")


def load_json(path: Path) -> object:
    try:
        content = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise ConfigLoadError(
            "Unable to read the configuration file."
        ) from exc

    try:
        return json.loads(
            content,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_nonstandard_constant,
        )
    except (ValueError, RecursionError) as exc:
        raise ConfigLoadError(
            "Invalid JSON document."
        ) from exc


def load_json_config(
    path: Path,
    schema: type[T],
) -> T:
    raw_document = load_json(path)

    try:
        return schema.model_validate(raw_document)
    except ValidationError as exc:
        raise ConfigLoadError(
            f"Invalid configuration structure for {schema.__name__}."
        ) from exc
