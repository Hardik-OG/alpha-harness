"""Manual, verifiable backup and restore for Alpha Harness persistent state.

Backs up ``harness.db`` (using SQLite ``VACUUM INTO`` so WAL transactions are safely
included), the AES-GCM sealing ``key`` (required to decrypt stored BRAIN credentials,
cookies, and LLM API keys), and optionally ``catalog.duckdb``.

Never runs automatically against local databases during deploy or startup.
"""

import argparse
import hashlib
import json
import os
import shutil
import sqlite3
import sys
import tarfile
import tempfile
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .config import PRIVATE_DIR_MODE, default_data_dir
from .sealing import KEY_BYTES

MANIFEST_NAME = "manifest.json"
ARCHIVE_PREFIX = "alpha-harness-backup"


class BackupError(RuntimeError):
    """Raised when a backup cannot be created, verified, or restored safely."""


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _verify_sqlite(path: Path) -> None:
    with closing(sqlite3.connect(path)) as conn:
        row = conn.execute("PRAGMA integrity_check").fetchone()
    if row is None or row[0] != "ok":
        raise BackupError(f"SQLite integrity check failed for {path.name}: {row}")


def create_backup(
    data_dir: Path,
    output_dir: Path,
    *,
    include_catalog: bool = True,
) -> Path:
    """Create a verified ``.tar.gz`` backup of ``data_dir`` inside ``output_dir``."""
    data_dir = data_dir.expanduser().resolve()
    output_dir = output_dir.expanduser().resolve()
    sqlite_src = data_dir / "harness.db"
    key_src = data_dir / "key"
    duck_src = data_dir / "catalog.duckdb"

    if not sqlite_src.is_file():
        raise BackupError(f"Missing operational database: {sqlite_src}")
    if not key_src.is_file():
        raise BackupError(f"Missing sealing key: {key_src}")
    key_bytes = key_src.read_bytes()
    if len(key_bytes) != KEY_BYTES:
        raise BackupError(f"Invalid sealing key size at {key_src}: {len(key_bytes)} bytes")

    output_dir.mkdir(mode=PRIVATE_DIR_MODE, parents=True, exist_ok=True)
    stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    target = output_dir / f"{ARCHIVE_PREFIX}-{stamp}.tar.gz"
    partial = target.with_suffix(".partial")

    with tempfile.TemporaryDirectory() as tmp_name:
        stage = Path(tmp_name)
        db_stage = stage / "harness.db"
        with closing(sqlite3.connect(sqlite_src)) as conn:
            conn.execute("VACUUM INTO ?", [str(db_stage)])
        _verify_sqlite(db_stage)

        key_stage = stage / "key"
        key_stage.write_bytes(key_bytes)

        files: dict[str, dict[str, Any]] = {
            "harness.db": {"size": db_stage.stat().st_size, "sha256": _sha256(db_stage)},
            "key": {"size": len(key_bytes), "sha256": _sha256(key_stage)},
        }

        if include_catalog and duck_src.is_file():
            duck_stage = stage / "catalog.duckdb"
            shutil.copy2(duck_src, duck_stage)
            files["catalog.duckdb"] = {
                "size": duck_stage.stat().st_size,
                "sha256": _sha256(duck_stage),
            }

        manifest = {
            "format": 1,
            "createdAt": datetime.now(UTC).isoformat(timespec="seconds"),
            "files": files,
        }
        manifest_stage = stage / MANIFEST_NAME
        manifest_stage.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")

        partial.unlink(missing_ok=True)
        with tarfile.open(partial, "w:gz") as archive:
            archive.add(manifest_stage, arcname=MANIFEST_NAME)
            for name in sorted(files):
                archive.add(stage / name, arcname=name)
        if os.name != "nt":
            partial.chmod(0o600)
        partial.replace(target)

    return target


def verify_backup(archive_path: Path) -> dict[str, Any]:
    """Verify manifest checksums, key length, and SQLite integrity inside ``archive_path``."""
    archive_path = archive_path.expanduser().resolve()
    if not archive_path.is_file():
        raise BackupError(f"Backup archive not found: {archive_path}")

    with tempfile.TemporaryDirectory() as tmp_name:
        stage = Path(tmp_name)
        with tarfile.open(archive_path, "r:gz") as archive:
            members = archive.getmembers()
            for member in members:
                if member.name.startswith("/") or ".." in Path(member.name).parts:
                    raise BackupError(f"Unsafe archive entry: {member.name}")
                if not member.isfile():
                    raise BackupError(f"Unsupported archive member type: {member.name}")
            archive.extractall(stage, filter="data")

        manifest_path = stage / MANIFEST_NAME
        if not manifest_path.is_file():
            raise BackupError(f"Backup archive is missing {MANIFEST_NAME}")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        files = manifest.get("files")
        if not isinstance(files, dict) or "harness.db" not in files or "key" not in files:
            raise BackupError("Backup manifest is missing required harness.db or key entries")

        for name, meta in files.items():
            item = stage / name
            if not item.is_file():
                raise BackupError(f"Backup archive is missing {name}")
            actual = _sha256(item)
            if actual != meta.get("sha256"):
                raise BackupError(f"Checksum mismatch for {name}")

        if len((stage / "key").read_bytes()) != KEY_BYTES:
            raise BackupError("Backup sealing key has invalid length")
        _verify_sqlite(stage / "harness.db")
        return manifest


def restore_backup(
    archive_path: Path,
    target_dir: Path,
    *,
    force: bool = False,
) -> dict[str, Any]:
    """Restore a verified backup into ``target_dir``. Never overwrites unless ``force=True``."""
    manifest = verify_backup(archive_path)
    target_dir = target_dir.expanduser().resolve()
    target_dir.mkdir(mode=PRIVATE_DIR_MODE, parents=True, exist_ok=True)

    existing = [
        name for name in ("harness.db", "key", "catalog.duckdb") if (target_dir / name).exists()
    ]
    if existing and not force:
        raise BackupError(
            f"Refusing to overwrite existing files in {target_dir}: {', '.join(existing)}. "
            "Pass --force only after stopping the service and verifying an off-site copy."
        )

    with tempfile.TemporaryDirectory() as tmp_name:
        stage = Path(tmp_name)
        with tarfile.open(archive_path.expanduser().resolve(), "r:gz") as archive:
            archive.extractall(stage, filter="data")

        # Remove stale WAL/SHM sidecars when replacing SQLite files.
        for sidecar in ("harness.db-wal", "harness.db-shm", "catalog.duckdb.wal"):
            (target_dir / sidecar).unlink(missing_ok=True)

        for name in manifest["files"]:
            dest = target_dir / name
            staged_dest = target_dir / f".{name}.restore"
            shutil.copy2(stage / name, staged_dest)
            if name == "key" and os.name != "nt":
                staged_dest.chmod(0o600)
            staged_dest.replace(dest)

    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Alpha Harness backup and restore utility")
    sub = parser.add_subparsers(dest="command", required=True)

    create_p = sub.add_parser("create", help="Create a verified backup archive")
    create_p.add_argument("--data-dir", type=Path, default=default_data_dir())
    create_p.add_argument("--output-dir", type=Path, required=True)
    create_p.add_argument("--no-catalog", action="store_true")

    verify_p = sub.add_parser("verify", help="Verify backup checksums, key, and SQLite integrity")
    verify_p.add_argument("archive", type=Path)

    restore_p = sub.add_parser("restore", help="Restore a backup archive into a data directory")
    restore_p.add_argument("archive", type=Path)
    restore_p.add_argument("--data-dir", type=Path, default=default_data_dir())
    restore_p.add_argument("--force", action="store_true")

    args = parser.parse_args(argv)
    if args.command == "create":
        out = create_backup(args.data_dir, args.output_dir, include_catalog=not args.no_catalog)
        sys.stdout.write(f"Backup created: {out}\n")
    elif args.command == "verify":
        manifest = verify_backup(args.archive)
        sys.stdout.write(f"Backup verified ({len(manifest['files'])} files)\n")
    elif args.command == "restore":
        manifest = restore_backup(args.archive, args.data_dir, force=args.force)
        sys.stdout.write(f"Backup restored ({len(manifest['files'])} files) to {args.data_dir}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
