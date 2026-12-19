import json
import unittest
from http.client import HTTPConnection
from http.server import HTTPServer
from threading import Thread

from honeypot import Decoy


class DecoyTest(unittest.TestCase):
    def setUp(self):
        self.server = HTTPServer(("127.0.0.1", 0), Decoy)
        thread = Thread(target=self.server.serve_forever, args=(0.01,))
        thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(self.server.shutdown)

    def request(self, method, target, body=None):
        conn = HTTPConnection(*self.server.server_address, timeout=2)
        self.addCleanup(conn.close)
        with self.assertLogs(level="INFO") as logs:
            conn.request(method, target, body, {"Authorization": "Bearer secret-header"})
            response = conn.getresponse()
            content = response.read()
        self.assertEqual(len(logs.records), 1)
        record = logs.records[0].getMessage()
        self.assertNotIn("secret", record)
        event = json.loads(record)
        self.assertEqual(set(event), {"time", "method", "category", "source", "status"})
        self.assertEqual(event["source"], "127.0.0.1")
        self.assertEqual(event["method"], method)
        self.assertEqual(event["status"], response.status)
        return response.status, event["category"], content

    def test_routes(self):
        for path, status, category in [
            ("/", 200, "root"),
            ("/ADMIN/?token=secret", 403, "admin"),
            ("/%2eenv", 404, "config"),
            ("/.git/config", 404, "config"),
            ("/secret-file", 404, "other"),
        ]:
            with self.subTest(path=path):
                self.assertEqual(self.request("GET", path)[:2], (status, category))

    def test_head_has_no_body(self):
        self.assertEqual(self.request("HEAD", "/"), (200, "root", b""))

    def test_login_discards_credentials(self):
        result = self.request("POST", "/login?secret", "password=secret")
        self.assertEqual(result, (401, "login", b"Unauthorized\n"))
