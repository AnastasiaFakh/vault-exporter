import os
import sys
import types
import unittest
from contextlib import ExitStack
from unittest.mock import MagicMock, patch


class _Gauge:
    def __init__(self, *args, **kwargs):
        pass


class _Info:
    def __init__(self, *args, **kwargs):
        pass


class _Session:
    pass


sys.modules.setdefault(
    "requests",
    types.SimpleNamespace(Session=_Session, HTTPError=Exception),
)
sys.modules.setdefault(
    "prometheus_client",
    types.SimpleNamespace(Gauge=_Gauge, Info=_Info, start_http_server=lambda *args, **kwargs: None),
)
sys.modules.setdefault("cryptography", types.ModuleType("cryptography"))
x509_module = types.ModuleType("cryptography.x509")
x509_module.Certificate = object
x509_module.CertificateRevocationList = object
x509_module.Name = object
sys.modules.setdefault("cryptography.x509", x509_module)
sys.modules.setdefault("cryptography.hazmat", types.ModuleType("cryptography.hazmat"))
sys.modules.setdefault("cryptography.hazmat.backends", types.SimpleNamespace(default_backend=lambda: None))

os.environ.setdefault("VAULT_ADDR", "http://vault.example")

import app


class PathDiscoveryTest(unittest.TestCase):
    def settings(self, scan_all_paths=True):
        return app.Settings(
            vault_addr="http://vault.example",
            mounts=["app"],
            listen_addr="0.0.0.0",
            listen_port=9108,
            scrape_interval=300,
            request_timeout=15,
            verify_tls=True,
            max_depth=10,
            path_prefixes=[],
            scan_all_paths=scan_all_paths,
        )

    def test_plain_appenv_path_is_scanned_by_default(self):
        settings = app.Settings.from_env()

        self.assertTrue(app.should_scan_path("app", "cs.partner/appenv", settings))

    def test_plain_appenv_path_is_not_scanned_when_full_scan_disabled(self):
        settings = self.settings(scan_all_paths=False)

        self.assertFalse(app.should_scan_path("app", "some-service/appenv", settings))

    def test_cert_like_path_still_matches_regex_when_full_scan_disabled(self):
        settings = self.settings(scan_all_paths=False)

        self.assertTrue(app.should_scan_path("app", "some-service/certs", settings))

    def test_mtls_key_path_is_private_key_inventory(self):
        self.assertEqual(app.classify_field("RBT_MTLS_KEY_PATH"), "private_key")

    def test_mtls_cert_path_is_certificate(self):
        self.assertEqual(app.classify_field("RBT_MTLS_CERT_PATH"), "certificate")

    def test_discover_paths_passes_settings_into_recursive_walk(self):
        class Client:
            def list_metadata(self, mount, path=""):
                if path == "":
                    return ["cs.partner/"]
                if path == "cs.partner":
                    return ["appenv"]
                return []

        settings = self.settings(scan_all_paths=True)

        self.assertEqual(list(app.discover_paths(Client(), "app", settings)), ["cs.partner/appenv"])

    def test_metadata_list_excludes_deleted_versions(self):
        client = app.VaultClient.__new__(app.VaultClient)
        client.settings = self.settings()
        client.session = MagicMock()
        response = client.session.get.return_value
        response.status_code = 200
        response.json.return_value = {"data": {"keys": ["active-cert"]}}

        self.assertEqual(client.list_metadata("common", "platform"), ["active-cert"])
        self.assertEqual(client.session.get.call_args.kwargs["params"],
                         {"list": "true", "exclude_deleted": "true"})

    def test_walk_does_not_hide_metadata_access_errors(self):
        client = MagicMock()
        client.list_metadata.side_effect = app.requests.HTTPError("forbidden")
        with self.assertRaises(app.requests.HTTPError):
            list(app.discover_paths(client, "common", self.settings()))

    def test_collection_reports_list_and_read_errors(self):
        metric_names = ["CERT_NOT_AFTER", "CERT_DAYS_LEFT", "CERT_VALID", "CRL_NEXT_UPDATE",
                        "CRL_DAYS_LEFT", "CRL_LAST_UPDATE", "CRL_REVOKED_CERTS", "CRL_VALID",
                        "INVENTORY_PRESENT", "SCRAPE_SUCCESS", "SCRAPE_ERRORS", "SCRAPE_DURATION",
                        "DISCOVERED_CERTS", "DISCOVERED_CRLS"]
        for error_stage in ("list", "read"):
            with self.subTest(error_stage=error_stage), ExitStack() as stack:
                metrics = {name: stack.enter_context(patch.object(app, name)) for name in metric_names}
                client = stack.enter_context(patch.object(app, "VaultClient")).return_value
                if error_stage == "list":
                    client.list_metadata.side_effect = app.requests.HTTPError("forbidden")
                else:
                    client.list_metadata.return_value = ["active-cert"]
                    client.read_secret.side_effect = app.requests.HTTPError("read failed")
                app.collect_once(self.settings())
                metrics["SCRAPE_ERRORS"].set.assert_called_once_with(1)
                metrics["SCRAPE_SUCCESS"].set.assert_called_once_with(0)


if __name__ == "__main__":
    unittest.main()
