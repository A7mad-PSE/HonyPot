"""A low-interaction HTTP decoy for a local security lab."""

import argparse
import json
import logging
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from logging.handlers import RotatingFileHandler
from pathlib import Path
from urllib.parse import unquote


DEFAULT_LOG = Path(__file__).resolve().parent / "logs" / "events.jsonl"


def classify(target: str) -> str:
    path = unquote(target.partition("?")[0].partition("#")[0]).lower().rstrip("/")
    if path == "":
        return "root"
    if path in {"/.env", "/.git/config", "/config.php", "/actuator/env", "/.aws/credentials"}:
        return "config"
    if path == "/server-status":
        return "status"
    if path == "/xmlrpc.php":
        return "xmlrpc"
    if path == "/cgi-bin" or path.startswith("/cgi-bin/"):
        return "cgi"
    if path == "/vendor/phpunit" or path.startswith("/vendor/phpunit/"):
        return "phpunit"
    if path in {"/admin", "/wp-admin", "/phpmyadmin"}:
        return "admin"
    if path in {"/login", "/wp-login.php"}:
        return "login"
    return "other"


class Decoy(BaseHTTPRequestHandler):
    log_path = False
    timeout = 3

    def version_string(self) -> str:
        return "nginx/1.24.0"

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        if code == HTTPStatus.NOT_IMPLEMENTED:
            self.record("method", HTTPStatus.NOT_IMPLEMENTED)
            message = HTTPStatus.NOT_IMPLEMENTED.phrase
        super().send_error(code, message, explain)

    def log_message(self, format, *args):
        # The default access log includes the raw URL.
        pass

    def record(self, category: str, status: HTTPStatus) -> None:
        event = {
            "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "source": self.client_address[0],
            "method": self.command[:32],
            "category": category,
            "status": status.value,
        }
        if self.log_path:
            path = self.path.partition("?")[0].partition("#")[0]
            event["path"] = path[:256] if path.startswith("/") else ""
            event["user_agent"] = self.headers.get("User-Agent", "")[:256]
        logging.info(json.dumps(event))

    def respond(self) -> None:
        category = classify(self.path)
        status = {
            "root": HTTPStatus.OK,
            "admin": HTTPStatus.FORBIDDEN,
            "login": HTTPStatus.UNAUTHORIZED,
        }.get(category, HTTPStatus.NOT_FOUND)
        self.record(category, status)
        body = b"Service online\n" if status == 200 else (status.phrase + "\n").encode()
        self.send_response(status)
        if status == 401:
            self.send_header("WWW-Authenticate", 'Bearer realm="private"')
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_OPTIONS = respond


class DetailedDecoy(Decoy):
    log_path = True


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind", default="127.0.0.1", help="Local IPv4 address")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--log", type=Path, default=DEFAULT_LOG, help="JSON Lines output file")
    parser.add_argument("--log-path", action="store_true", help="Include path and User-Agent")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")

    log = args.log
    try:
        handler = DetailedDecoy if args.log_path else Decoy
        with ThreadingHTTPServer((args.bind, args.port), handler) as server:
            log.parent.mkdir(mode=0o700, exist_ok=True)
            logging.basicConfig(
                level=logging.INFO,
                format="%(message)s",
                handlers=[
                    logging.StreamHandler(),
                    RotatingFileHandler(log, maxBytes=1_000_000, backupCount=3),
                ],
            )
            print(f"Honeypot listening on http://{args.bind}:{args.port} | {log}", flush=True)
            server.serve_forever()
    except KeyboardInterrupt:
        print("\nHoneypot stopped.")
    except OSError as exc:
        parser.exit(1, f"Honeypot: {exc}\n")


if __name__ == "__main__":
    main()
