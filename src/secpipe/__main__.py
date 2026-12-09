"""Command line: python -m secpipe {init-db,ingest,detect,enrich,run}."""

from __future__ import annotations

import argparse
import json
import logging

from . import pipeline
from .config import Settings


def main() -> None:
    parser = argparse.ArgumentParser(prog="secpipe", description=__doc__)
    parser.add_argument("command", choices=["init-db", "ingest", "detect", "enrich", "run"])
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    settings = Settings.from_env()

    if args.command == "init-db":
        pipeline.init_db(settings)
        result = {"schema": "applied"}
    elif args.command == "ingest":
        result = pipeline.ingest(settings)
    elif args.command == "detect":
        result = pipeline.detect(settings)
    elif args.command == "enrich":
        result = pipeline.enrich(settings)
    else:
        result = {**pipeline.ingest(settings), **pipeline.detect(settings), **pipeline.enrich(settings)}
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
