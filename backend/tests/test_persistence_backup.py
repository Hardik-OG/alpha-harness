"""Database persistence, encryption key survival, reconciliation, and backup tests."""

import os
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from sqlalchemy import select

from alpha_harness.backup import BackupError, create_backup, restore_backup, verify_backup
from alpha_harness.config import Settings
from alpha_harness.db.models import Credential, SimStatus, SimulationRecord, utcnow
from alpha_harness.db.sqlite import Database
from alpha_harness.engine.tracker import PENDING_GRACE_SECONDS, SimulationTracker
from alpha_harness.sealing import Sealer


class _DummyEndpoints:
    pass


class PersistenceAndBackupTests(unittest.IsolatedAsyncioTestCase):
    async def test_key_and_sealed_credentials_persist_across_restarts(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            data_dir = Path(folder)
            settings = Settings(data_dir=data_dir)
            settings.ensure_data_dir()

            sealer1 = Sealer(settings.key_path)
            first_key = settings.key_path.read_bytes()
            db1 = Database(settings.sqlite_path)
            await db1.create_all()
            async with db1.session() as session:
                session.add(
                    Credential(
                        email="researcher@example.com",
                        password_sealed=sealer1.seal("brain-secret", context="brain-password"),
                    )
                )
            await db1.dispose()

            # Simulate restart against the same persistent directory.
            sealer2 = Sealer(settings.key_path)
            self.assertEqual(settings.key_path.read_bytes(), first_key)
            db2 = Database(settings.sqlite_path)
            await db2.create_all()
            async with db2.session() as session:
                row = await session.scalar(select(Credential))
                self.assertIsNotNone(row)
                if row is None:
                    self.fail("Expected stored credential")
                opened = sealer2.open(row.password_sealed, context="brain-password")
                self.assertEqual(opened, "brain-secret")
            await db2.dispose()

    async def test_stale_pending_simulation_reconciles_to_orphaned_on_startup(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            settings = Settings(data_dir=Path(folder))
            settings.ensure_data_dir()
            db = Database(settings.sqlite_path)
            await db.create_all()
            stale_at = utcnow() - timedelta(seconds=PENDING_GRACE_SECONDS + 30)
            async with db.session() as session:
                session.add(
                    SimulationRecord(
                        request_hash="hash-1",
                        payload={"type": "REGULAR", "regular": "rank(close)", "settings": {}},
                        expression="rank(close)",
                        region="USA",
                        delay=1,
                        status=SimStatus.PENDING,
                        created_at=stale_at,
                    )
                )

            async def noop_change(_payload: object) -> None:
                return None

            async def noop_unauth() -> bool:
                return False

            async def noop_alpha(_alpha_id: str) -> None:
                return None

            tracker = SimulationTracker(
                db,
                _DummyEndpoints(),  # type: ignore[arg-type]
                on_change=noop_change,
                on_unauthorized=noop_unauth,
                on_alpha=noop_alpha,
            )
            result = await tracker.reconcile()
            self.assertEqual(result["orphaned"], 1)

            async with db.session() as session:
                row = await session.scalar(select(SimulationRecord))
                self.assertIsNotNone(row)
                if row is None:
                    self.fail("Expected simulation record")
                self.assertEqual(row.status, SimStatus.ORPHANED)
            await db.dispose()

    async def test_backup_create_verify_and_restore_preserves_key_and_refuses_overwrite(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source_dir = root / "source"
            backup_dir = root / "archives"
            restore_dir = root / "restored"

            with patch.dict(os.environ, {"ALPHA_HARNESS_DATA_DIR": str(source_dir)}):
                settings = Settings()
                settings.ensure_data_dir()
                sealer = Sealer(settings.key_path)
                db = Database(settings.sqlite_path)
                await db.create_all()
                async with db.session() as session:
                    session.add(
                        Credential(
                            email="backup@example.com",
                            password_sealed=sealer.seal("secret-value", context="brain-password"),
                        )
                    )
                await db.dispose()

                archive = create_backup(source_dir, backup_dir, include_catalog=False)
                manifest = verify_backup(archive)
                self.assertIn("harness.db", manifest["files"])
                self.assertIn("key", manifest["files"])

                restore_backup(archive, restore_dir)
                # Refuses overwriting existing database/key without --force.
                with self.assertRaisesRegex(BackupError, "Refusing to overwrite"):
                    restore_backup(archive, restore_dir)

                restored_sealer = Sealer(restore_dir / "key")
                restored_db = Database(restore_dir / "harness.db")
                async with restored_db.session() as session:
                    row = await session.scalar(select(Credential))
                    self.assertIsNotNone(row)
                    if row is None:
                        self.fail("Expected restored credential")
                    self.assertEqual(
                        restored_sealer.open(row.password_sealed, context="brain-password"),
                        "secret-value",
                    )
                await restored_db.dispose()


if __name__ == "__main__":
    unittest.main()
