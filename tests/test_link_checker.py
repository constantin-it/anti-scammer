import sys
import unittest
from pathlib import Path
from unittest.mock import patch

BACKEND_DIR = Path(__file__).resolve().parent.parent / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import link_checker  # noqa: E402


class TestLinkChecker(unittest.IsolatedAsyncioTestCase):
    def test_extract_urls_finds_http_and_www(self):
        text = "Перейдите на https://sberbank.ru/login или www.example.xyz/gift"
        urls = link_checker.extract_urls(text)
        self.assertEqual(
            urls,
            ["https://sberbank.ru/login", "https://www.example.xyz/gift"],
        )

    def test_extract_urls_empty(self):
        self.assertEqual(link_checker.extract_urls(""), [])
        self.assertEqual(link_checker.extract_urls("просто текст без ссылок"), [])

    @patch("link_checker.socket.gethostbyname", return_value="93.184.216.34")
    def test_run_heuristics_detects_brand_impersonation_and_tld(self, _mock_dns):
        res = link_checker.run_heuristics("https://sberbank-secure-login.xyz/auth")
        self.assertEqual(res["domain"], "sberbank-secure-login.xyz")
        self.assertEqual(res["impersonated"], "sberbank")
        self.assertEqual(res["ip"], "93.184.216.34")
        self.assertTrue(any(".xyz" in flag for flag in res["flags"]))
        self.assertTrue(any("sberbank" in flag for flag in res["flags"]))

    @patch("link_checker.socket.gethostbyname", return_value="192.0.2.1")
    def test_run_heuristics_detects_ip_url_and_many_subdomains(self, _mock_dns):
        ip_res = link_checker.run_heuristics("http://192.0.2.1/pay")
        self.assertTrue(any("IP-адрес" in flag for flag in ip_res["flags"]))

        sub_res = link_checker.run_heuristics("https://a.b.c.d.example.com/")
        self.assertTrue(any("поддоменов" in flag for flag in sub_res["flags"]))

    @patch("link_checker.socket.gethostbyname", return_value="185.157.96.1")
    def test_run_heuristics_allows_legit_domain(self, _mock_dns):
        res = link_checker.run_heuristics("https://sberbank.ru/")
        self.assertIsNone(res["impersonated"])
        self.assertEqual(res["flags"], [])

    @patch("link_checker.socket.gethostbyname", return_value="93.184.216.34")
    async def test_analyze_link_fallback_without_ai_client(self, _mock_dns):
        result = await link_checker.analyze_link(
            "https://gosuslugi-verify.tk/login",
            ai_client=None,
            gemini_model="gemini-3.8-flash",
        )
        self.assertTrue(result.is_phishing)
        self.assertEqual(result.risk_level, "Высокий")
        self.assertEqual(result.impersonated_brand, "gosuslugi")


if __name__ == "__main__":
    unittest.main()
