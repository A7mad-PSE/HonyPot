# Honeypot

[![Tests](https://github.com/A7mad-PSE/HonyPot/actions/workflows/tests.yml/badge.svg)](https://github.com/A7mad-PSE/HonyPot/actions/workflows/tests.yml) · Python 3.10+ · [MIT](LICENSE)

**A small HTTP honeypot for learning how web probes look in a log.** Run it with Python, send a few requests, and watch the events appear in your terminal. No packages, database, or administrator privileges required on the default port.

A request for `/.env` and a request for `/missing` both get a **404**. Honeypot labels the first one `config` and the second one `other`. That distinction lets you spot requests for sensitive files without keeping the full URL or serving any files.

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
| `/.aws/credentials`, `/actuator/env` | `config` | 404 Not Found |
| `/server-status` | `status` | 404 Not Found |
| `/cgi-bin/` and descendants | `cgi` | 404 Not Found |
| `/xmlrpc.php` | `xmlrpc` | 404 Not Found |
| `/vendor/phpunit/` and descendants | `phpunit` | 404 Not Found |
| Everything else | `other` | 404 Not Found |

The decoy handles GET, HEAD, POST, PUT, DELETE, and OPTIONS. HEAD returns headers alone. Unsupported methods such as PROPFIND, TRACE, and CONNECT take precedence over path matching. They return 501 and generate a `method` event. The Server header advertises `nginx/1.24.0`. The responses are simulated. Matching ignores query strings, case, and trailing slashes. To add a decoy path, edit `classify()` in [honeypot.py](honeypot.py).

## Read the activity

Run the [report](report.py) while the server is running or after you stop it.

```bash
python3 report.py
```

After the three requests above, a fresh log gives a summary like this.

```text
Requests: 3 | Unique sources: 1 | Skipped: 0

Top sources
     3  127.0.0.1

Categories
     1  root
     1  admin
     1  config

Requests per hour (UTC)
     3  2026-12-19 19:00
```

The report ranks up to ten source IPs, counts every category, and lists active hours in UTC. It skips malformed records. A source is the connecting peer, which may be a proxy. A request alone does not establish intent.

## Choose what to log

By default each event contains only the UTC time, source IP, method (up to 32 characters), category, and status. Logs live beside `honeypot.py` in `logs/` regardless of your working directory. Rotation keeps three backups of about 1 MB each. The report reads one file per run.

```bash
python3 honeypot.py --port 9090 --log logs/lab.jsonl --log-path
# In another terminal
curl -A lab -X PROPFIND 'http://127.0.0.1:9090/admin?demo=1'
python3 report.py logs/lab.jsonl
```

With `--log-path`, the example adds `"path": "/admin"` and `"user_agent": "lab"`. Each field is capped at 256 characters. Only slash-prefixed paths are recorded. Query strings, fragments, authorization headers, cookies, and bodies are excluded. Paths and User-Agent values can still contain secrets. Keep logs private and use the Git-ignored `logs/` directory.

## Docker lab

The image runs as an unprivileged user. Publish only on host loopback. A named volume retains logs after the container exits.

```bash
docker build -t honeypot:lab .
docker run --rm --name honeypot -p 127.0.0.1:8080:8080 -v honeypot-logs:/app/logs honeypot:lab
```

Use the same curl commands from the quick start, then run `docker exec honeypot python report.py` while the container is running. To read the volume later, run the following command.

```bash
docker run --rm --network none -v honeypot-logs:/app/logs:ro --entrypoint python honeypot:lab report.py
```

## Limits and tests

Direct Python runs bind to `127.0.0.1`. Use `--bind` only on an isolated network you control. The server handles connections in separate threads with a three-second socket timeout. It has no thread cap or rate limiting. Keep it off the public internet. It never authenticates visitors, runs submitted commands, or serves local files.

```bash
python3 -m unittest -v
```

The [tests](test_honeypot.py) exercise loopback requests, concurrent clients, privacy defaults, detailed logging, and UTC reporting. GitHub Actions runs them on Python 3.10 and 3.14.
