import argparse
import logging
import sqlite3
import sys
from contextlib import closing
from datetime import date
from pathlib import Path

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
    # Evaluation runs: a scratch database and the group's terms from a gold file, so config.yaml
    # (which the dashboard owns) is untouched.
    run_parser.add_argument("--database", type=Path)
    run_parser.add_argument("--drafts", type=Path)
    run_parser.add_argument("--terms-from", type=Path, metavar="GOLD.yaml",
                            help="use group and aliases from an eval gold file")
    eval_parser = commands.add_parser("eval", help="score a run against a gold file")
    eval_parser.add_argument("--gold", type=Path, required=True)
    eval_parser.add_argument("--db", type=Path, required=True)
    eval_parser.add_argument("--negatives", type=Path, default=Path("eval/gold/negatives.yaml"))
    eval_parser.add_argument("--draft", type=Path)
    eval_parser.add_argument("--funnel", type=Path)
    eval_parser.add_argument("--out", type=Path, default=Path("eval/results"))
    versus = commands.add_parser("versus-search", help="score a plain grounded LLM search against the same gold file")
    versus.add_argument("--gold", type=Path, required=True)
    versus.add_argument("--db", type=Path, required=True, help="the tool's database for the same window")
    versus.add_argument("--draft", type=Path)
    versus.add_argument("--negatives", type=Path, default=Path("eval/gold/negatives.yaml"))
    versus.add_argument("--days", type=int, default=30)
    versus.add_argument("--samples", type=int, default=3)
    versus.add_argument("--out", type=Path, default=Path("eval/results"))
    commands.add_parser("report").add_argument("--date", type=date.fromisoformat, required=True)
    commands.add_parser("stats")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s", datefmt="%H:%M:%S")
    for library in ("httpx", "httpx2", "httpcore", "httpcore2", "google_genai", "google.genai", "urllib3"):
        logging.getLogger(library).setLevel(logging.CRITICAL)
    try:
        if args.command == "eval":
            from .evaluate import evaluate, load_gold, load_negatives, write_scorecard
            gold = load_gold(args.gold)
            text, result = evaluate(gold, args.db, load_negatives(args.negatives), args.draft, funnel=args.funnel)
            print(text)
            path = write_scorecard(text, args.out, gold.group, date.today().isoformat())
            logging.info("Scorecard written: %s", path)
            return 0
        if args.command == "versus-search":
            from . import searchbase
            from .evaluate import evaluate, load_gold, load_negatives
            gold, negatives = load_gold(args.gold), load_negatives(args.negatives)
            _, tool = evaluate(gold, args.db, negatives, args.draft)
            cfg = read_config()
            print(searchbase.run(gold, tool, cfg.model, date.today(), args.days, negatives, cfg.user_agent,
                                 args.out, args.samples))
            return 0
        cfg = read_config()
        if args.command == "run":
            if args.lookback_days:
                cfg.lookback_days = args.lookback_days
            if args.database:
                cfg.database = args.database
            if args.drafts:
                cfg.draft_directory = args.drafts
            if args.terms_from:
                terms = yaml.safe_load(args.terms_from.read_text(encoding="utf-8"))
                cfg.group_name, cfg.aliases = terms["group"], list(terms.get("aliases") or [])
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
