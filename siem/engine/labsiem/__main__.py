"""Command line entry point: python -m labsiem <command>

  python -m labsiem replay ../samples/auth.log     run a log file through the rules
  python -m labsiem serve --token "$LABSIEM_TOKEN" start the HTTP API for agents
  python -m labsiem alerts                         print stored alerts
"""

import argparse
import os
import sys
from pathlib import Path

from .pipeline import Pipeline
from .rules import Detector, load_rules
from .server import serve
from .store import Store

DEFAULT_RULES = Path(__file__).resolve().parent.parent / "rules"


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="labsiem", description="A small SIEM for the home lab")
    p.add_argument("--db", default="labsiem.db", help="SQLite file (default: labsiem.db)")
    p.add_argument("--rules", default=str(DEFAULT_RULES), help="folder of *.yml rules")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("replay", help="feed a log file through the parser and rules")
    r.add_argument("file")
    r.add_argument("--source", default="auth.log", help="parser to use (default: auth.log)")

    s = sub.add_parser("serve", help="run the HTTP ingest API")
    # Default is localhost only. Set --host to the SIEM VM's lab LAN address,
    # never 0.0.0.0 on a machine that also sits on the home network.
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8514)
    s.add_argument("--token", default=os.environ.get("LABSIEM_TOKEN"))

    sub.add_parser("alerts", help="list stored alerts")

    args = p.parse_args(argv)
    pipeline = Pipeline(Store(args.db), Detector(load_rules(args.rules)))

    if args.cmd == "replay":
        with open(args.file, encoding="utf-8", errors="replace") as f:
            parsed, alerts = pipeline.ingest(f.readlines(), args.source)
        print(f"Parsed {parsed} events, raised {len(alerts)} alerts")
        for a in alerts:
            print(f"  [{a.severity.upper()}] {a.rule_id} ({a.mitre}) {a.host}: {a.summary}")
    elif args.cmd == "serve":
        if not args.token:
            print("Set a shared token with --token or LABSIEM_TOKEN", file=sys.stderr)
            return 2
        serve(pipeline, args.host, args.port, args.token)
    elif args.cmd == "alerts":
        for a in pipeline.store.recent_alerts():
            print(f"{a['timestamp']}  [{a['severity'].upper()}] {a['rule_id']} {a['host']}: {a['summary']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
