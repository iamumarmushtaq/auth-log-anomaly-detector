import datetime as dt
import gzip
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

import auth_log_anomaly_detector as ala

EX = os.path.join(os.path.dirname(__file__), "..", "examples")
UTC = dt.timezone.utc
T0 = dt.datetime(2026, 3, 2, 12, 0, 0)


def syslog(t, prog, msg, pid=1000):
    return t.strftime("%b ") + f"{t.day:>2}" + t.strftime(" %H:%M:%S") + f" host {prog}[{pid}]: {msg}"


def fail(t, user, ip, pid=1000):
    return syslog(t, "sshd", f"Failed password for {user} from {ip} port 4242 ssh2", pid)


def ok(t, user, ip, method="publickey"):
    return syslog(t, "sshd", f"Accepted {method} for {user} from {ip} port 4242 ssh2")


def run(lines, *args, cfg=None):
    with tempfile.TemporaryDirectory() as d:
        log = os.path.join(d, "auth.log")
        with open(log, "w") as fh:
            fh.write("\n".join(lines) + "\n")
        argv = [log, "--year", "2026", "--json", *args]
        if cfg is not None:
            cp = os.path.join(d, "cfg.json")
            with open(cp, "w") as fh:
                json.dump(cfg, fh)
            argv += ["-c", cp]
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = ala.main(argv)
    return code, (json.loads(out.getvalue()) if out.getvalue().strip().startswith("{") else out.getvalue())


def rules(rep):
    return [a["rule"] for a in rep["anomalies"]]


class ParserTests(unittest.TestCase):
    def setUp(self):
        self.p = ala.Parser(2026, UTC, ["/wp-login.php", "/login"])

    def test_sshd_lines(self):
        e = self.p.parse_line("Mar  2 12:00:00 h sshd[7]: Failed password for invalid user admin from 192.0.2.1 port 1 ssh2", "f:1")
        self.assertEqual((e.kind, e.user, e.ip, e.pid), ("fail", "admin", "192.0.2.1", "7"))
        e = self.p.parse_line("Mar  2 12:00:01 h sshd[8]: Accepted publickey for alice from 198.51.100.1 port 2 ssh2: ED25519 SHA256:x", "f:2")
        self.assertEqual((e.kind, e.user, e.ts), ("success", "alice", dt.datetime(2026, 3, 2, 12, 0, 1, tzinfo=UTC)))
        self.assertIsNone(self.p.parse_line("Mar  2 12:00:02 h sshd[9]: Received disconnect from 192.0.2.1 port 1:11: bye", "f:3"))

    def test_iso_timestamps_and_sudo(self):
        e = self.p.parse_line("2026-03-02T12:00:00.123456+05:00 h sudo: alice : TTY=pts/0 ; PWD=/root ; USER=root ; "
                              "COMMAND=/usr/bin/id", "f:1")
        self.assertEqual((e.kind, e.user, e.ts.utcoffset()), ("sudo", "alice", dt.timedelta(hours=5)))
        e = self.p.parse_line("2026-03-02T12:00:00+0000 h sshd[5]: Accepted password for bob from 192.0.2.3 port 9 ssh2", "f:4")
        self.assertEqual((e.kind, e.ts), ("success", dt.datetime(2026, 3, 2, 12, 0, tzinfo=UTC)))
        e = self.p.parse_line("Mar  2 12:00:00 h sudo:  carol : user NOT in sudoers ; TTY=pts/1 ; PWD=/ ; USER=root ; "
                              "COMMAND=/bin/ls", "f:2")
        self.assertEqual(e.kind, "sudo_denied")
        e = self.p.parse_line("Mar  2 12:00:00 h sudo:  dave : 3 incorrect password attempts ; TTY=pts/1 ; PWD=/ ; "
                              "USER=root ; COMMAND=/bin/ls", "f:3")
        self.assertEqual(e.kind, "sudo_fail")

    def test_web_lines(self):
        line = '203.0.113.5 - - [02/Mar/2026:12:00:00 +0000] "POST /wp-login.php HTTP/1.1" 200 100 "-" "x"'
        self.assertEqual(self.p.parse_line(line, "a:1").kind, "fail")
        line = '203.0.113.5 - - [02/Mar/2026:12:00:00 +0000] "POST /wp-login.php HTTP/1.1" 302 0 "-" "x"'
        self.assertEqual(self.p.parse_line(line, "a:2").kind, "success")
        line = '203.0.113.5 - ops [02/Mar/2026:12:00:00 +0000] "GET /api/x HTTP/1.1" 401 10 "-" "x"'
        e = self.p.parse_line(line, "a:3")
        self.assertEqual((e.kind, e.user), ("fail", "ops"))
        line = '203.0.113.5 - - [02/Mar/2026:12:00:00 +0000] "GET / HTTP/1.1" 200 10 "-" "x"'
        self.assertIsNone(self.p.parse_line(line, "a:4"))

    def test_year_rollover(self):
        p = ala.Parser(2025, UTC, [])
        a = p.parse_line("Dec 31 23:59:59 h sshd[1]: Failed password for x from 192.0.2.1 port 1 ssh2", "f:1")
        b = p.parse_line("Jan  1 00:00:05 h sshd[2]: Failed password for x from 192.0.2.1 port 1 ssh2", "f:2")
        self.assertEqual((a.ts.year, b.ts.year), (2025, 2026))

    def test_invalid_user_not_double_counted(self):
        lines = [syslog(T0, "sshd", "Invalid user admin from 192.0.2.9 port 1", 11),
                 syslog(T0, "sshd", "Failed password for invalid user admin from 192.0.2.9 port 1 ssh2", 11),
                 syslog(T0, "sshd", "Invalid user guest from 192.0.2.9 port 1", 12)]
        code, rep = run(lines)
        self.assertEqual(rep["event_counts"], {"fail": 2})


class DetectorTests(unittest.TestCase):
    def test_brute_force_burst(self):
        lines = [fail(T0 + dt.timedelta(seconds=5 * i), "root", "203.0.113.7") for i in range(12)]
        lines += [fail(T0 + dt.timedelta(hours=2, minutes=10 * i), "root", "203.0.113.8") for i in range(12)]  # slow
        code, rep = run(lines)
        bf = [a for a in rep["anomalies"] if a["rule"] == "brute_force"]
        self.assertEqual(code, 1)
        self.assertEqual([(a["ip"], a["failures"]) for a in bf], [("203.0.113.7", 12)])

    def test_two_separate_bursts_are_two_anomalies(self):
        lines = [fail(T0 + dt.timedelta(seconds=i), "root", "203.0.113.7") for i in range(10)]
        lines += [fail(T0 + dt.timedelta(hours=1, seconds=i), "root", "203.0.113.7") for i in range(10)]
        self.assertEqual(rules(run(lines)[1]).count("brute_force"), 2)

    def test_password_spray(self):
        users = ["admin", "test", "oracle", "git", "ubuntu", "deploy"]
        lines = [fail(T0 + dt.timedelta(minutes=7 * i), u, "192.0.2.44") for i, u in enumerate(users)]
        code, rep = run(lines)
        self.assertEqual(rules(rep), ["password_spray"])
        self.assertEqual(rep["anomalies"][0]["users"], sorted(users))
        self.assertEqual(rules(run(lines[:4])[1]), [])

    def test_success_after_failures(self):
        lines = [fail(T0 + dt.timedelta(seconds=10 * i), "deploy", "203.0.113.99") for i in range(6)]
        lines.append(ok(T0 + dt.timedelta(minutes=2), "deploy", "203.0.113.99", "password"))
        code, rep = run(lines)
        (a,) = [x for x in rep["anomalies"] if x["rule"] == "success_after_failures"]
        self.assertEqual((a["severity"], a["user"], a["failures"]), ("critical", "deploy", 6))
        lines[-1] = ok(T0 + dt.timedelta(hours=3), "deploy", "203.0.113.99", "password")  # outside the window
        self.assertNotIn("success_after_failures", rules(run(lines)[1]))

    def test_unusual_hour_and_new_ip(self):
        lines = [ok(T0 + dt.timedelta(days=d, minutes=d), "bob", "198.51.100.11") for d in range(6)]
        lines.append(ok(dt.datetime(2026, 3, 9, 3, 30), "bob", "203.0.113.50"))
        lines.append(ok(dt.datetime(2026, 3, 10, 13, 10), "bob", "198.51.100.12"))  # same /24: not new
        code, rep = run(lines)
        self.assertEqual(sorted(rules(rep)), ["new_source_ip", "unusual_hour"])
        self.assertTrue(all(a["ip"] == "203.0.113.50" for a in rep["anomalies"]))

    def test_session_collapse_for_repeated_successes(self):
        lines = [ok(T0 + dt.timedelta(minutes=i), "svc", "198.51.100.5") for i in range(30)]
        lines.append(ok(T0 + dt.timedelta(days=1, hours=-9), "svc", "198.51.100.5"))
        code, rep = run(lines)
        self.assertEqual(rep["per_user"]["svc"]["logins"], 31)
        self.assertEqual(rules(rep), [])  # 2 sessions is below min_history for the hour check

    def test_sudo_rules(self):
        lines = [syslog(T0, "sudo", "alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id"),
                 syslog(T0, "sudo", "mallory : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id"),
                 syslog(T0, "sudo", "alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/bash"),
                 syslog(T0, "sudo", "carol : user NOT in sudoers ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls")]
        code, rep = run(lines, cfg={"sudo": {"allowed_users": ["alice"]}})
        self.assertEqual(sorted(rules(rep)), ["sudo_not_in_sudoers", "sudo_root_shell", "sudo_unexpected_user"])
        code, rep = run(lines)  # no allow-list: only the hard signals
        self.assertEqual(sorted(rules(rep)), ["sudo_not_in_sudoers", "sudo_root_shell"])

    def test_ignore_ips_and_min_severity(self):
        lines = [fail(T0 + dt.timedelta(seconds=i), "root", "203.0.113.7") for i in range(12)]
        self.assertEqual(rules(run(lines, cfg={"general": {"ignore_ips": "203.0.113.0/24"}})[1]), [])
        lines.append(syslog(T0, "sudo", "alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/sh"))
        code, rep = run(lines, "--min-severity", "high")
        self.assertEqual(rules(rep), ["brute_force"])


class ConfigTests(unittest.TestCase):
    def test_ini_and_json_config(self):
        with tempfile.TemporaryDirectory() as d:
            ini = os.path.join(d, "c.ini")
            with open(ini, "w") as fh:
                fh.write("[brute_force]\nthreshold = 3\n[new_source_ip]\nsame_subnet_ok = no\n")
            cfg = ala.load_config(ini)
            self.assertEqual((cfg["brute_force"]["threshold"], cfg["new_source_ip"]["same_subnet_ok"]), (3, False))
            self.assertEqual(cfg["password_spray"]["min_users"], 5)
            bad = os.path.join(d, "bad.ini")
            with open(bad, "w") as fh:
                fh.write("[brute_force]\nthreshhold = 3\n")
            with self.assertRaises(ala.UsageError):
                ala.load_config(bad)
            with open(bad, "w") as fh:
                fh.write('{"brute_force": {"threshold": "lots"}}')
            with self.assertRaises(ala.UsageError):
                ala.load_config(bad)

    def test_print_config_round_trips(self):
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(ala.main(["--print-config"]), 0)
        with tempfile.NamedTemporaryFile("w", suffix=".ini", delete=False) as fh:
            fh.write(out.getvalue())
        try:
            self.assertEqual(ala.load_config(fh.name), ala.load_config(None))
        finally:
            os.unlink(fh.name)

    def test_usage_errors(self):
        err = io.StringIO()
        with redirect_stderr(err), redirect_stdout(io.StringIO()):
            self.assertEqual(ala.main(["/no/such/log"]), 2)
            self.assertEqual(ala.main([]), 2)
            self.assertEqual(ala.main([os.path.join(EX, "auth.log"), "--timezone", "Mars/Olympus"]), 2)


class ExampleTests(unittest.TestCase):
    def test_shipped_logs(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = ala.main([os.path.join(EX, "auth.log"), os.path.join(EX, "access.log"), "--year", "2026",
                             "-c", os.path.join(EX, "detector.ini"), "--json", "--timeline"])
        rep = json.loads(out.getvalue())
        self.assertEqual(code, 1)
        got = sorted((a["rule"], a.get("ip") or a.get("user")) for a in rep["anomalies"])
        self.assertEqual(got, [
            ("brute_force", "203.0.113.21"), ("brute_force", "203.0.113.7"),
            ("new_source_ip", "203.0.113.50"), ("password_spray", "192.0.2.44"),
            ("success_after_failures", "203.0.113.99"), ("sudo_failed_password", "dave"),
            ("sudo_not_in_sudoers", "carol"), ("sudo_root_shell", "bob"), ("unusual_hour", "203.0.113.50"),
        ])
        self.assertIn("203.0.113.7", rep["per_ip"])
        self.assertTrue(rep["timeline"])
        self.assertEqual(rep["timeline"], sorted(rep["timeline"], key=lambda e: e["time"]))

    def test_gzip_input(self):
        with tempfile.TemporaryDirectory() as d:
            gz = os.path.join(d, "auth.log.1.gz")
            with open(os.path.join(EX, "auth.log"), "rb") as src, gzip.open(gz, "wb") as dst:
                dst.write(src.read())
            out = io.StringIO()
            with redirect_stdout(out):
                code = ala.main([gz, "--year", "2026", "--json"])
            self.assertEqual(code, 1)
            self.assertGreater(json.loads(out.getvalue())["events"], 50)


if __name__ == "__main__":
    unittest.main()
