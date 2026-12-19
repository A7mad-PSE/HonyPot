import json
import socket
import unittest
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from threading import Thread

from honeypot import Decoy, DetailedDecoy
from report import summarize


class DecoyTest(unittest.TestCase):
    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Decoy)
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
            self.assertEqual(response.getheader("Server"), "nginx/1.24.0")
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
            ("/.aws/credentials", 404, "config"),
            ("/actuator/env", 404, "config"),
            ("/server-status", 404, "status"),
            ("/cgi-bin/", 404, "cgi"),
            ("/xmlrpc.php", 404, "xmlrpc"),
            ("/vendor/phpunit/example.php", 404, "phpunit"),
            ("/vendor/phpunit-other", 404, "other"),
            ("/secret-file", 404, "other"),
        ]:
            with self.subTest(path=path):
                self.assertEqual(self.request("GET", path)[:2], (status, category))

    def test_head_has_no_body(self):
        self.assertEqual(self.request("HEAD", "/"), (200, "root", b""))

    def test_unusual_methods(self):
        for method in ("PROPFIND", "CONNECT", "TRACE", "CUSTOM"):
            with self.subTest(method=method):
                self.assertEqual(self.request(method, "/admin")[:2], (501, "method"))

    def test_incomplete_request_does_not_block(self):
        with socket.create_connection(self.server.server_address, timeout=2) as slow:
            slow.sendall(b"GET / HTTP/1.1\r\n")
            self.assertEqual(self.request("GET", "/")[0], 200)
            with self.assertLogs(level="INFO"):
                slow.sendall(b"\r\n")
                with slow.makefile("rb") as response:
                    self.assertIn(b"200 OK", response.read())

    def test_details_are_bounded_and_query_is_removed(self):
        self.server.RequestHandlerClass = DetailedDecoy
        for path in ("/admin", "/" + "x" * 300):
            conn = HTTPConnection(*self.server.server_address, timeout=2)
            self.addCleanup(conn.close)
            with self.assertLogs(level="INFO") as logs:
                conn.request("GET", path + "?secret", headers={"User-Agent": "a" * 300})
                conn.getresponse().read()
            event = json.loads(logs.records[0].getMessage())
            self.assertEqual(event["path"], path[:256])
            self.assertEqual(event["user_agent"], "a" * 256)

    def test_login_discards_credentials(self):
        result = self.request("POST", "/login?secret", "password=secret")
        self.assertEqual(result, (401, "login", b"Unauthorized\n"))


class ReportTest(unittest.TestCase):
    def test_groups_events_in_utc_and_skips_bad_lines(self):
        lines = [
            json.dumps({"source": "127.0.0.1", "category": "config", "time": stamp})
            for stamp in ("2026-01-01T10:10+00:00", "2026-01-01T12:20+02:00")
        ]
        output = summarize([*lines, "invalid", "{}"])
        self.assertIn("Requests: 2 | Unique sources: 1 | Skipped: 2", output)
        self.assertIn("2  127.0.0.1", output)
        self.assertIn("2  config", output)
        self.assertIn("2  2026-01-01 10:00", output)
