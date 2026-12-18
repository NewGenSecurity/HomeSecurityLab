"""Run from siem/engine with:  python -m unittest -v"""

import json
import threading
import unittest
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from labsiem.parsers import parse_line
from labsiem.pipeline import Pipeline
from labsiem.rules import Detector, load_rules
from labsiem.server import make_handler
from labsiem.store import Store

HERE = Path(__file__).resolve().parent
RULES = HERE.parent / "rules"
SAMPLE = HERE.parent.parent / "samples" / "auth.log"


def new_pipeline() -> Pipeline:
    return Pipeline(Store(":memory:"), Detector(load_rules(RULES)))


class ParserTests(unittest.TestCase):
    def test_failed_password_classic(self):
        e = parse_line("Dec 18 14:02:04 lab sshd[1]: Failed password for root from 10.0.0.5 port 1 ssh2", "auth.log")
        self.assertEqual(e.event_type, "ssh_login_failed")
        self.assertEqual((e.user, e.src_ip, e.host), ("root", "10.0.0.5", "lab"))

    def test_failed_password_invalid_user(self):
        e = parse_line("Dec 18 14:02:04 lab sshd[1]: Failed password for invalid user bob from 10.0.0.5 port 1 ssh2", "auth.log")
        self.assertEqual(e.user, "bob")

    def test_rfc3339_timestamp(self):
        e = parse_line("2026-12-18T14:02:04.123456+00:00 lab sshd[9]: Accepted password for alice from 10.0.0.9 port 2 ssh2", "auth.log")
        self.assertEqual(e.event_type, "ssh_login_success")
        self.assertEqual(e.timestamp.isoformat(), "2026-12-18T14:02:04.123456+00:00")

    def test_useradd(self):
        e = parse_line("Dec 18 14:03:02 lab useradd[2]: new user: name=backdoor, UID=1002, GID=1002", "auth.log")
        self.assertEqual((e.event_type, e.user), ("user_created", "backdoor"))

    def test_unknown_lines_are_skipped(self):
        self.assertIsNone(parse_line("Dec 18 14:03:02 lab cron[3]: something", "auth.log"))
        self.assertIsNone(parse_line("not a log line", "auth.log"))
        self.assertIsNone(parse_line("Dec 18 14:03:02 lab sshd[1]: x", "no-such-source"))


class DetectionTests(unittest.TestCase):
    def test_sample_log_raises_expected_alerts(self):
        parsed, alerts = new_pipeline().ingest(SAMPLE.read_text().splitlines(), "auth.log")
        self.assertEqual(parsed, 10)
        self.assertEqual(sorted(a.rule_id for a in alerts),
                         ["local-user-created", "root-ssh-login", "ssh-bruteforce"])

    def test_bruteforce_alerts_once_per_burst(self):
        lines = [f"Dec 18 14:00:{s:02d} lab sshd[1]: Failed password for root from 10.0.0.5 port 1 ssh2"
                 for s in range(0, 40, 2)]  # 20 failures in 40 seconds
        _, alerts = new_pipeline().ingest(lines, "auth.log")
        self.assertEqual(len(alerts), 1)

    def test_slow_failures_do_not_alert(self):
        lines = [f"Dec 18 14:{m:02d}:00 lab sshd[1]: Failed password for root from 10.0.0.5 port 1 ssh2"
                 for m in range(10)]  # one a minute
        _, alerts = new_pipeline().ingest(lines, "auth.log")
        self.assertEqual(alerts, [])


class ServerTests(unittest.TestCase):
    def setUp(self):
        self.pipeline = new_pipeline()
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.pipeline, "s3cret"))
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.httpd.server_port}"

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    def post(self, token, body):
        req = urllib.request.Request(self.url + "/ingest", data=json.dumps(body).encode(),
                                     headers={"Authorization": f"Bearer {token}"}, method="POST")
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as err:
            return err.code, None

    def test_rejects_bad_token(self):
        status, _ = self.post("wrong", {"source": "auth.log", "lines": []})
        self.assertEqual(status, 401)

    def test_ingest_raises_alerts(self):
        status, body = self.post("s3cret", {"source": "auth.log", "lines": SAMPLE.read_text().splitlines()})
        self.assertEqual(status, 200)
        self.assertEqual(body["alerts"], 3)
        self.assertEqual(len(self.pipeline.store.recent_alerts()), 3)


if __name__ == "__main__":
    unittest.main()
