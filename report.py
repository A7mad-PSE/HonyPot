import argparse
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from honeypot import DEFAULT_LOG


def summarize(lines: Iterable[str]) -> str:
    sources: Counter[str] = Counter()
    categories: Counter[str] = Counter()
    hours: Counter[str] = Counter()
    skipped = 0
    for line in lines:
        try:
            event = json.loads(line)
            source = event["source"]
            category = event["category"]
            stamp = datetime.fromisoformat(event["time"])
            if not all(isinstance(s, str) and s.isprintable() for s in (source, category)):
                skipped += 1
                continue
            if stamp.tzinfo is None:
                skipped += 1
                continue
            hour = stamp.astimezone(timezone.utc).strftime("%Y-%m-%d %H:00")
        except (KeyError, TypeError, ValueError, OverflowError):
            skipped += 1
            continue
        sources[source] += 1
        categories[category] += 1
        hours[hour] += 1

    output = [f"Requests: {hours.total()} | Unique sources: {len(sources)} | Skipped: {skipped}"]
    for title, rows in (
        ("Top sources", sources.most_common(10)),
        ("Categories", categories.most_common()),
        ("Requests per hour (UTC)", sorted(hours.items())),
    ):
        output.extend(["", title])
        output.extend(f"{count:6}  {label}" for label, count in rows)
    return "\n".join(output)


def main() -> None:
    parser = argparse.ArgumentParser(description="Summarize a Honeypot JSON Lines log.")
    parser.add_argument("log", nargs="?", type=Path, default=DEFAULT_LOG)
    args = parser.parse_args()
    try:
        with args.log.open(encoding="utf-8") as stream:
            print(summarize(stream))
    except (OSError, UnicodeError) as exc:
        parser.exit(1, f"Cannot read log: {exc}\n")


if __name__ == "__main__":
    main()
