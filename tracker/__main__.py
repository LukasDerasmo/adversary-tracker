import argparse
import logging
import sqlite3
import sys
from contextlib import closing
from datetime import date

import yaml
from pydantic import ValidationError

from .config import read_config
from .pipeline import run
from .report import render, write_report
from .store import connect


def main() -> int:
    parser = argparse.ArgumentParser(description="Weekly threat intelligence drafts")
    commands = parser.add_subparsers(dest="command", required=True)
    run_parser = commands.add_parser("run")
    run_parser.add_argument("--dry-run", action="store_true")
    # One-off backfill, e.g. when a group starts being tracked; scheduled runs use config.yaml.
    run_parser.add_argument("--lookback-days", type=int, choices=range(1, 91), metavar="1-90")
    commands.add_parser("report").add_argument("--date", type=date.fromisoformat, required=True)
    commands.add_parser("stats")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    for library in ("httpx", "httpx2", "httpcore", "httpcore2", "google_genai", "google.genai", "urllib3"):
        logging.getLogger(library).setLevel(logging.CRITICAL)
    try:
        cfg = read_config()
        if args.command == "run":
            if args.lookback_days:
                cfg.lookback_days = args.lookback_days
            run(cfg, dry=args.dry_run)
            return 0
        if not cfg.database.is_file():
            logging.info("No runs stored yet.")
            return 0 if args.command == "stats" else 1
        with closing(connect(cfg.database, readonly=True)) as db:
            if args.command == "report":
                day = args.date.isoformat()
                path = write_report(cfg, day, render(db, cfg.group_name, day))
                logging.info("Draft rebuilt: %s", path)
            else:
                query = """SELECT day, COUNT(*) AS runs, SUM(collected) AS collected, SUM(kept) AS kept,
                    SUM(attempts) AS calls, SUM(flagged_calls) AS flagged,
                    SUM((SELECT COUNT(*) FROM model_errors m WHERE m.run=r.id)) AS errors
                    FROM runs r WHERE grp=? GROUP BY day ORDER BY day"""
                for row in db.execute(query, (cfg.group_name,)):
                    rate = 100 * row["flagged"] / row["calls"] if row["calls"] else 0
                    logging.info("%s | runs=%d collected=%d kept=%d model errors=%d flagged calls=%d/%d (%.1f%%)",
                                 row["day"], row["runs"], row["collected"], row["kept"], row["errors"],
                                 row["flagged"], row["calls"], rate)
        return 0
    except ValidationError:
        logging.error("Invalid config.yaml. Check field names, values, and limits against the README.")
    except (RuntimeError, OSError, ValueError, sqlite3.Error, yaml.YAMLError) as exc:
        logging.error("%s", exc)
    return 1


if __name__ == "__main__":
    sys.exit(main())
