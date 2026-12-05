import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

BACKEND_DIR = Path(__file__).resolve().parent.parent / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import database  # noqa: E402


class TestDatabase(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.tmp_dir.name) / "test_bot.db")
        self.patcher = patch.object(database, "DB_PATH", self.db_path)
        self.patcher.start()
        await database.init_db()

    async def asyncTearDown(self):
        self.patcher.stop()
        self.tmp_dir.cleanup()

    async def test_user_registration_and_profile_updates(self):
        await database.register_or_update_user(
            user_id=101,
            username="alice",
            first_name="Alice",
            last_name="Test",
        )
        profile = await database.get_user_profile(101)
        self.assertEqual(profile["profile"], "teen")
        self.assertEqual(profile["onboarding_completed"], 0)

        await database.complete_user_onboarding(101, "senior")
        await database.set_user_supervisor(101, 202)
        updated = await database.get_user_profile(101)
        self.assertEqual(updated["profile"], "senior")
        self.assertEqual(updated["onboarding_completed"], 1)
        self.assertEqual(updated["supervisor_id"], 202)

    async def test_messages_and_scam_cases_lifecycle(self):
        await database.register_or_update_user(102, "bob", "Bob", None)
        await database.save_message(102, "user", "Прислали странную ссылку")
        await database.save_message(102, "bot", "Это фишинг")

        history = await database.get_chat_history(102)
        self.assertEqual(len(history), 2)
        self.assertEqual(history[0]["sender"], "user")
        self.assertEqual(history[1]["sender"], "bot")

        case_id = await database.record_scam_case(
            user_id=102,
            scam_type="Фишинг",
            risk_level="Критический",
            summary="Поддельный домен",
            source="link",
        )
        self.assertGreater(case_id, 0)

        confirmed = await database.confirm_scam_prevented(case_id, 102)
        self.assertTrue(confirmed)

        stats = await database.get_scam_stats(user_id=102)
        self.assertEqual(stats["total_exposed"], 1)
        self.assertEqual(stats["total_rescued"], 1)
        self.assertEqual(stats["user_exposed"], 1)


if __name__ == "__main__":
    unittest.main()
