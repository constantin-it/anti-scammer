import base64
import sys
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch
from aiohttp.test_utils import AioHTTPTestCase

BACKEND_DIR = Path(__file__).resolve().parent.parent / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import admin_web  # noqa: E402
from config import config  # noqa: E402


class TestAdminWebAuth(AioHTTPTestCase):
    async def get_application(self):
        return admin_web.create_admin_app()

    async def test_requires_basic_auth_when_password_set(self):
        with patch.object(config, "ADMIN_WEB_USER", "admin"), patch.object(
            config, "ADMIN_WEB_PASSWORD", "secret123"
        ):
            resp = await self.client.get("/api/stats")
            self.assertEqual(resp.status, 401)
            self.assertIn("Basic", resp.headers.get("WWW-Authenticate", ""))

            bad_token = base64.b64encode(b"admin:wrong").decode("ascii")
            resp_bad = await self.client.get(
                "/api/stats",
                headers={"Authorization": f"Basic {bad_token}"},
            )
            self.assertEqual(resp_bad.status, 401)

            good_token = base64.b64encode(b"admin:secret123").decode("ascii")
            with patch.object(
                admin_web,
                "get_admin_dashboard_stats",
                new=AsyncMock(return_value={"total_users": 5}),
            ):
                resp_ok = await self.client.get(
                    "/api/stats",
                    headers={"Authorization": f"Basic {good_token}"},
                )
                self.assertEqual(resp_ok.status, 200)
                data = await resp_ok.json()
                self.assertEqual(data, {"total_users": 5})

    async def test_allows_request_when_password_empty(self):
        with patch.object(config, "ADMIN_WEB_PASSWORD", ""), patch.object(
            admin_web,
            "get_admin_dashboard_stats",
            new=AsyncMock(return_value={"total_users": 1}),
        ):
            resp = await self.client.get("/api/stats")
            self.assertEqual(resp.status, 200)
            self.assertEqual(await resp.json(), {"total_users": 1})

    async def test_health_endpoint_without_auth_even_when_password_set(self):
        with patch.object(config, "ADMIN_WEB_PASSWORD", "secret123"):
            resp = await self.client.get("/api/health")
            self.assertEqual(resp.status, 200)
            self.assertEqual(await resp.json(), {"status": "ok"})


if __name__ == "__main__":
    unittest.main()
