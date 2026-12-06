"""Configuration-file loading for the maintenance command-line interface."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from .baseline import InputError, load_json

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG_PATH = PROJECT_ROOT / "config" / "maintenance.json"
CONFIG_ENVIRONMENT_VARIABLE = "TARA_MAINTENANCE_CONFIG"
PATH_FIELDS = ("tara_path", "architecture_path", "changes_path", "output_path")
ENRICHMENT_PATH_FIELDS = (
    "kev_previous_path",
    "kev_path",
    "epss_path",
    "attack_bundle_path",
    "cwe_capec_path",
    "capec_attack_path",
    "enrichment_manifest_path",
)
CONFIG_KEYS = frozenset(
    (
        "schema_version",
        *PATH_FIELDS,
        *ENRICHMENT_PATH_FIELDS,
        "inventory_mode",
        "enrichment_retrieved_at",
        "kev_previous_retrieved_at",
    )
)


def find_config_path(explicit_path: str | None) -> Path | None:
    """Resolve an explicit/environment path, or discover the local config."""

    configured = explicit_path or os.environ.get(CONFIG_ENVIRONMENT_VARIABLE)
    if configured:
        return resolve_path(configured, Path.cwd())
    if DEFAULT_CONFIG_PATH.is_file():
        return DEFAULT_CONFIG_PATH
    return None


def load_config(path: Path) -> dict[str, Any]:
    """Load and validate non-secret local path configuration."""

    config = load_json(path)
    if config.get("schema_version") != "1.0":
        raise InputError(f"Config {path} must declare schema_version '1.0'")
    unknown_keys = sorted(set(config) - CONFIG_KEYS)
    if unknown_keys:
        raise InputError(f"Config {path}: unknown keys: {', '.join(unknown_keys)}")
    for field in (*PATH_FIELDS, *ENRICHMENT_PATH_FIELDS):
        value = config.get(field)
        if value is not None and (not isinstance(value, str) or not value.strip()):
            raise InputError(f"Config {path}: {field} must be a non-empty string or null")
    for field in ("enrichment_retrieved_at", "kev_previous_retrieved_at"):
        value = config.get(field)
        if value is not None and (not isinstance(value, str) or not value.strip()):
            raise InputError(f"Config {path}: {field} must be a non-empty string or null")
    inventory_mode = config.get("inventory_mode")
    if "inventory_mode" in config and inventory_mode not in ("open", "closed"):
        raise InputError(
            f"Config {path}: inventory_mode must be 'open' or 'closed'"
        )
    return config


def resolve_path(value: str, base_directory: Path) -> Path:
    """Resolve a configured path without requiring it to exist."""

    path = Path(value).expanduser()
    if not path.is_absolute():
        path = base_directory / path
    return path.resolve()
