"""Persistence backends for Skannr.

SQLite is the default event store; filesystem JSONL remains available as a
compatibility backend.
"""

from .filesystem import FilesystemPersistence
from .none import NonePersistence
from .sqlite import SQLitePersistence


def load_persistence(config):
    """Create the configured persistence backend."""
    persistence_config = config.get("persistence", {})
    backend = persistence_config.get("backend", "sqlite")
    if backend == "filesystem":
        return FilesystemPersistence(persistence_config.get("filesystem", {}))
    if backend == "sqlite":
        return SQLitePersistence(persistence_config.get("sqlite", {}))
    # Unknown/disabled backends fall back to no-op persistence so collectors can
    # still run in a test or temporary session.
    return NonePersistence({})
