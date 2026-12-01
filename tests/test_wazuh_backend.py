import os
import unittest
from unittest.mock import patch
import httpx
from wazuh_backend import search
from mcp_server import search_recent_alerts, search_ssh_failed_logins


class BackendTests(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ, {
            "WAZUH_MODE": "real", "WAZUH_INDEXER_URL": "https://example.test:9200",
            "WAZUH_INDEX": "wazuh-alerts-*", "WAZUH_USERNAME": "reader",
            "WAZUH_PASSWORD": "secret", "WAZUH_VERIFY_TLS": "1", "WAZUH_CA_CERT": "",
        })
        env.start()
        self.addCleanup(env.stop)

    def test_real_search(self):
        def handler(request):
            self.assertEqual(request.method, "POST")
            self.assertEqual(request.url.path, "/wazuh-alerts-*/_search")
            self.assertTrue(request.headers["authorization"].startswith("Basic "))
            return httpx.Response(200, json={"hits": {"total": 1, "hits": [{"_source": {"rule": {"id": "52002"}}}]}})
        client = httpx.Client(transport=httpx.MockTransport(handler))
        with patch("wazuh_backend.httpx.Client", return_value=client):
            result = search_recent_alerts(24, 1)
        self.assertFalse(result["demo"])
        self.assertEqual(result["returned_count"], 1)

    def test_auth_failure(self):
        client = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(401)))
        with patch("wazuh_backend.httpx.Client", return_value=client):
            with self.assertRaisesRegex(RuntimeError, "HTTP 401"):
                search({})

    def test_partial_results_rejected(self):
        client = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"timed_out": True})))
        with patch("wazuh_backend.httpx.Client", return_value=client):
            with self.assertRaisesRegex(RuntimeError, "incomplete"):
                search({})

    def test_missing_password(self):
        with patch.dict(os.environ, {"WAZUH_PASSWORD": ""}):
            with self.assertRaises(ValueError):
                search({})

    def test_ssh_query(self):
        with patch("mcp_server.search", return_value={"demo": False}) as backend:
            search_ssh_failed_logins("192.168.65.1", 24)
        filters = backend.call_args.args[0]["query"]["bool"]["filter"]
        self.assertIn({"term": {"data.srcip": "192.168.65.1"}}, filters)
        self.assertIn({"term": {"rule.groups": "authentication_failed"}}, filters)
        self.assertIn("timestamp", filters[-1]["range"])

    def test_bounds_and_mock(self):
        with self.assertRaises(ValueError):
            search_recent_alerts(24, 51)
        with self.assertRaises(ValueError):
            search_ssh_failed_logins("invalid", 24)
        with patch.dict(os.environ, {"WAZUH_MODE": "mock"}), patch("mcp_server.search") as backend:
            self.assertTrue(search_ssh_failed_logins("192.168.65.1")["demo"])
            backend.assert_not_called()


if __name__ == "__main__":
    unittest.main()
