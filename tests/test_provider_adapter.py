import unittest
from unittest.mock import patch

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.provider_adapter import BYO, DIGITALOCEAN, AWS, adapter_for, resolve_provider


class ProviderAdapterTests(unittest.TestCase):
    @patch("app.provider_adapter.urlopen")
    @patch("app.provider_adapter.socket.gethostbyaddr", return_value=("ec2-1-2-3-4.compute.amazonaws.com", [], []))
    @patch("app.provider_adapter.socket.gethostbyname", return_value="1.2.3.4")
    def test_matching_provider_is_verified(self, *_):
        self.assertEqual(resolve_provider("server.example", AWS).status, "VERIFIED")

    @patch("app.provider_adapter.urlopen", side_effect=OSError)
    @patch("app.provider_adapter.socket.gethostbyaddr", return_value=("146.190.1.2.digitalocean.com", [], []))
    @patch("app.provider_adapter.socket.gethostbyname", return_value="1.2.3.4")
    def test_wrong_provider_conflicts(self, *_):
        result = resolve_provider("server.example", AWS)
        self.assertEqual((result.resolved_provider, result.status), (DIGITALOCEAN, "CONFLICT"))

    @patch("app.provider_adapter.urlopen", side_effect=OSError)
    @patch("app.provider_adapter.socket.gethostbyaddr", side_effect=OSError)
    @patch("app.provider_adapter.socket.gethostbyname", return_value="1.2.3.4")
    def test_unavailable_detection_is_safe_for_byo(self, *_):
        self.assertEqual(resolve_provider("server.example", BYO).status, "USER_CONFIRMED")

    @patch("app.provider_adapter.urlopen", side_effect=OSError)
    @patch("app.provider_adapter.socket.gethostbyaddr", side_effect=OSError)
    @patch("app.provider_adapter.socket.gethostbyname", return_value="1.2.3.4")
    def test_unavailable_detection_is_unknown_for_cloud_selection(self, *_):
        self.assertEqual(resolve_provider("server.example", AWS).status, "UNKNOWN")

    def test_each_provider_uses_the_existing_generic_adapter_handoff(self):
        for provider in (AWS, DIGITALOCEAN, "oracle_cloud", "hostinger", BYO):
            self.assertEqual(adapter_for(provider).steps()[0]["id"], "RESOLVE_TARGET")


if __name__ == "__main__":
    unittest.main()
