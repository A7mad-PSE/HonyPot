"""A low-interaction HTTP decoy for a local security lab."""

import argparse
import json
import logging
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, HTTPServer
from logging.handlers import RotatingFileHandler
from pathlib import Path
from urllib.parse import unquote


def classify(target):
    path = unquote(target.partition("?")[0]).lower().rstrip("/")
    if path == "":
        return "root"
    if path in {"/.env", "/.git/config", "/config.php"}:
        return "config"
    if path in {"/admin", "/wp-admin", "/phpmyadmin"}:
        return "admin"
    if path in {"/login", "/wp-login.php"}:
        return "login"
    return "other"


class Decoy(BaseHTTPRequestHandler):
    server_version = "nginx"
    sys_version = ""
    timeout = 3

    def log_message(self, format, *args):
        # The default access log includes the raw URL.
        pass

    def respond(self):
        category = classify(self.path)
        status = {
            "root": HTTPStatus.OK,
            "admin": HTTPStatus.FORBIDDEN,
            "login": HTTPStatus.UNAUTHORIZED,
        }.get(category, HTTPStatus.NOT_FOUND)
        event = {
            "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "source": self.client_address[0],
            "method": self.command,
            "category": category,
            "status": status.value,
        }
        logging.info(json.dumps(event))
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind", default="127.0.0.1", help="Local IPv4 address")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")

    log = Path("logs/events.jsonl")
    try:
        with HTTPServer((args.bind, args.port), Decoy) as server:
            log.parent.mkdir(mode=0o700, exist_ok=True)
            logging.basicConfig(
                level=logging.INFO,
                format="%(message)s",
                handlers=[
                    logging.StreamHandler(),
                    RotatingFileHandler(log, maxBytes=1_000_000, backupCount=3),
                ],
            )
            print(f"HonyPot listening on http://{args.bind}:{args.port} | {log}", flush=True)
            server.serve_forever()
    except KeyboardInterrupt:
        print("\nHonyPot stopped.")
    except OSError as exc:
        parser.exit(1, f"HonyPot: {exc}\n")


if __name__ == "__main__":
    main()
