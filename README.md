# HonyPot

**A small HTTP honeypot for learning how web probes look in a log.** Run it with Python, send a few requests, and watch the events appear in your terminal. No packages, database, or administrator privileges required on the default port.

A request for `/.env` and a request for `/missing` both get a **404**. HonyPot labels the first one `config` and the second one `other`. That distinction lets you spot requests for sensitive files without keeping the full URL or serving any files.

## Try it in two terminals

Use Python 3.10 or newer. In the first terminal, clone and start the decoy.

```bash
git clone https://github.com/A7mad-PSE/HonyPot.git
cd HonyPot
python3 honeypot.py
```

On Windows, use `py` in place of `python3`. Leave the server running while you send these requests from a second terminal.

```bash
curl -i http://127.0.0.1:8080/
curl -i http://127.0.0.1:8080/admin
curl -i http://127.0.0.1:8080/.env
```

Expect **200**, **403**, then **404**. In the first terminal, the last event will look like this.

```json
{"time": "2026-12-19T19:40:15+00:00", "source": "127.0.0.1", "method": "GET", "category": "config", "status": 404}
```

Press **Ctrl+C** in the first terminal to stop. Your events stay in [JSON Lines](https://jsonlines.org/) format in `logs/events.jsonl`, one JSON object per line.

## What the visitor sees

| Request path | Log category | HTTP response |
| --- | --- | --- |
| `/` | `root` | 200 Service online |
| `/admin`, `/wp-admin`, `/phpmyadmin` | `admin` | 403 Forbidden |
| `/login`, `/wp-login.php` | `login` | 401 Unauthorized |
| `/.env`, `/.git/config`, `/config.php` | `config` | 404 Not Found |
| Everything else | `other` | 404 Not Found |

The decoy handles GET, HEAD, POST, PUT, DELETE, and OPTIONS. HEAD returns headers alone. Other methods receive Python's default 501 response without an event. Matching ignores query strings, case, and trailing slashes. To add a decoy path, edit `classify()` in [honeypot.py](honeypot.py).

## Read the activity

From the project directory, count events by category in the current log.

```bash
python3 -c 'import json, collections; print(collections.Counter(json.loads(line)["category"] for line in open("logs/events.jsonl")))'
```

Each event records UTC time, the connecting IP address, HTTP method, category, and response code. A category describes the requested path. A single hit does not establish intent.

The server omits raw URLs, headers, cookies, and request bodies from the event log. It never authenticates visitors, executes submitted commands, or serves local files. Logs rotate at roughly 1 MB with three backups. Git ignores the log directory. Treat IP addresses as sensitive when sharing results.

## Lab setup

By default only your computer can reach the decoy. If port 8080 is busy, run `python3 honeypot.py --port 9090` and adjust the curl commands. Use `--bind` with a local IPv4 address only on an isolated network you control.

HonyPot uses Python's single-threaded HTTP server with a three-second socket timeout. A slow client can delay other requests. Keep it off the public internet and use it for small lab exercises.

## Run the tests

```bash
python3 -m unittest -v
```

The [tests](test_honeypot.py) start a temporary loopback server on a free port. They check routing, HEAD responses, and whether sample secrets stay out of the logs.
