"""Where the app keeps its files, and the addresses it answers to.

BRAIN credentials are never seeded from environment variables. They are entered through the
app and sealed in the private data directory. Hosted installs override that directory with
the persistent disk mount supplied by the platform.
"""

import os
from dataclasses import dataclass, field
from pathlib import Path

from .cloud_access import allowed_origins


def default_data_dir() -> Path:
    """Resolve the active data directory from the environment or home default."""
    raw = os.environ.get("ALPHA_HARNESS_DATA_DIR")
    target = Path(raw) if raw else Path.home() / ".alpha-harness"
    return target.expanduser().resolve()


DATA_DIR = default_data_dir()
ALLOWED_ORIGINS = allowed_origins()
PRIVATE_DIR_MODE = 0o777 if os.name == "nt" else 0o700


@dataclass(frozen=True, slots=True)
class Settings:
    """Where local state lives."""

    data_dir: Path = field(default_factory=default_data_dir)

    @property
    def sqlite_path(self) -> Path:
        """Operational state: credentials, sessions, simulation records, templates."""
        return self.data_dir / "harness.db"

    @property
    def duckdb_path(self) -> Path:
        """Analytical store: the data-field catalog."""
        return self.data_dir / "catalog.duckdb"

    @property
    def key_path(self) -> Path:
        """AES-GCM master key. Created 0600 on first run."""
        return self.data_dir / "key"

    def ensure_data_dir(self) -> None:
        self.data_dir.mkdir(mode=PRIVATE_DIR_MODE, parents=True, exist_ok=True)
