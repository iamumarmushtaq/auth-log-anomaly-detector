"""auth-log-anomaly-detector: find brute force, password spraying, suspicious logins and sudo misuse in sshd, sudo and web access logs."""
from __future__ import annotations

import argparse
import configparser
import datetime as dt
import gzip
import ipaddress
import json
import os
import re
import sys
from collections import Counter, defaultdict, deque
from dataclasses import dataclass

__version__ = "0.1.0"

DEFAULTS: dict[str, dict] = {
    "general": {"ignore_ips": "", "session_gap_seconds": 1800, "timezone": "+00:00"},
    "brute_force": {"threshold": 10, "window_seconds": 300},
    "password_spray": {"min_users": 5, "window_seconds": 3600},
    "success_after_failures": {"min_failures": 5, "window_seconds": 900},
    "unusual_hour": {"min_history": 5, "tolerance_hours": 1},
    "new_source_ip": {"min_history": 3, "same_subnet_ok": True},
    "sudo": {"allowed_users": "", "flag_root_shells": True},
    "web": {"login_paths": "/login,/signin,/wp-login.php,/xmlrpc.php,/user/login,/admin/login,/api/auth,/api/login"},
}
SEVERITY = ["low", "medium", "high", "critical"]
MONTHS = {m: i for i, m in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov",
                                      "Dec"), 1)}
ROOT_SHELLS = re.compile(r"(?:^|/)(?:bash|sh|zsh|dash|fish|su)(?:\s+-l?)?\s*$|^/usr/bin/su\b|sudo -i|sudo -s")


class UsageError(Exception):
    pass


@dataclass
class Event:
    ts: dt.datetime          # timezone-aware
    source: str              # ssh, sudo, web
    kind: str                # fail, success, invalid, sudo, sudo_fail, sudo_denied
    user: str | None
    ip: str | None
    where: str               # file:line
    detail: str = ""
    pid: str | None = None

    def as_dict(self) -> dict:
        return {"time": self.ts.isoformat(), "source": self.source, "kind": self.kind, "user": self.user,
                "ip": self.ip, "where": self.where, "detail": self.detail}


# ---------------------------------------------------------------- configuration
def _coerce(section: str, key: str, value):
    default = DEFAULTS[section][key]
    if isinstance(default, bool):
        if isinstance(value, bool):
            return value
        if str(value).strip().lower() in ("1", "true", "yes", "on"):
            return True
        if str(value).strip().lower() in ("0", "false", "no", "off"):
            return False
        raise UsageError(f"[{section}] {key} must be true or false")
    if isinstance(default, int):
        try:
            n = int(value)
        except (TypeError, ValueError) as exc:
            raise UsageError(f"[{section}] {key} must be a whole number") from exc
        if n < 0:
            raise UsageError(f"[{section}] {key} must not be negative")
        return n
    if isinstance(value, list):
        return ",".join(str(v) for v in value)
    return str(value)


def load_config(path: str | None) -> dict[str, dict]:
    cfg = {s: dict(v) for s, v in DEFAULTS.items()}
    if not path:
        return cfg
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        raise UsageError(f"cannot read config {path}: {exc.strerror}") from exc
    if path.endswith(".json") or text.lstrip().startswith("{"):
        try:
            data = json.loads(text)
        except ValueError as exc:
            raise UsageError(f"{path}: invalid JSON ({exc})") from exc
    else:
        cp = configparser.ConfigParser()
        try:
            cp.read_string(text, source=path)
        except configparser.Error as exc:
            raise UsageError(f"{path}: {exc}") from exc
        data = {s: dict(cp.items(s)) for s in cp.sections()}
    for section, values in data.items():
        if section not in DEFAULTS or not isinstance(values, dict):
            raise UsageError(f"{path}: unknown section [{section}]")
        for key, value in values.items():
            if key not in DEFAULTS[section]:
                raise UsageError(f"{path}: unknown setting {key} in [{section}]")
            cfg[section][key] = _coerce(section, key, value)
    return cfg


def config_ini(cfg: dict[str, dict]) -> str:
    out = []
    for section, values in cfg.items():
        out.append(f"[{section}]")
        out += [f"{k} = {str(v).lower() if isinstance(v, bool) else v}" for k, v in values.items()]
        out.append("")
    return "\n".join(out)


def parse_tz(text: str) -> dt.timezone:
    m = re.fullmatch(r"(?:UTC)?([+-])(\d\d):?(\d\d)|UTC|Z", text.strip())
    if not m:
        raise UsageError(f"timezone must look like +05:00 or UTC, not {text!r}")
    if not m.group(1):
        return dt.timezone.utc
    delta = dt.timedelta(hours=int(m.group(2)), minutes=int(m.group(3)))
    return dt.timezone(delta if m.group(1) == "+" else -delta)


# ---------------------------------------------------------------- parsing
SYSLOG = re.compile(r"^(?P<mon>[A-Z][a-z]{2}) +(?P<day>\d{1,2}) (?P<time>\d\d:\d\d:\d\d) (?P<host>\S+) "
                    r"(?P<prog>[\w.@/-]+?)(?:\[(?P<pid>\d+)\])?: (?P<msg>.*)$")
ISO = re.compile(r"^(?P<iso>\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?) (?P<host>\S+) "
                 r"(?P<prog>[\w.@/-]+?)(?:\[(?P<pid>\d+)\])?: (?P<msg>.*)$")
WEB = re.compile(r'^(?P<ip>[0-9a-fA-F.:]+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)'
                 r'[^"]*" (?P<status>\d{3}) (?P<size>\S+)')
SSH_FAIL = re.compile(r"^Failed (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>.*?) from (?P<ip>\S+) port \d+")
SSH_OK = re.compile(r"^Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port \d+")
SSH_INVALID = re.compile(r"^Invalid user (?P<user>.*?) from (?P<ip>\S+)(?: port \d+)?$")
SUDO = re.compile(r"^\s*(?P<user>\S+) : (?:(?P<n>\d+) incorrect password attempts? ; )?(?P<denied>user NOT in sudoers ; )?"
                  r"(?:TTY=\S+ ; )?PWD=.*? ; USER=(?P<target>\S+) ; (?:COMMAND=(?P<cmd>.*))?")


class Parser:
    def __init__(self, year: int, tz: dt.timezone, login_paths: list[str]):
        self.year = year
        self.tz = tz
        self.login_paths = [p for p in login_paths if p]
        self.last_month: int | None = None
        self.unparsed = 0

    def _syslog_time(self, mon: str, day: str, clock: str) -> dt.datetime:
        month = MONTHS[mon]
        if self.last_month is not None and month < self.last_month and self.last_month - month > 6:
            self.year += 1  # the log rolled over from December into January
        self.last_month = month
        h, m, s = (int(x) for x in clock.split(":"))
        return dt.datetime(self.year, month, int(day), h, m, s, tzinfo=self.tz)

    def parse_line(self, line: str, where: str) -> Event | None:
        m = SYSLOG.match(line)
        if m:
            ts = self._syslog_time(m.group("mon"), m.group("day"), m.group("time"))
            return self._program(ts, m.group("prog"), m.group("pid"), m.group("msg"), where)
        m = ISO.match(line)
        if m:
            iso = m.group("iso").replace(" ", "T").replace("Z", "+00:00")
            iso = re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", iso)  # journalctl short-iso writes +0000
            iso = re.sub(r"(\.\d{6})\d+", r"\1", iso)  # Python 3.10 takes at most 6 fraction digits
            ts = dt.datetime.fromisoformat(iso)
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=self.tz)
            return self._program(ts, m.group("prog"), m.group("pid"), m.group("msg"), where)
        m = WEB.match(line)
        if m:
            return self._web(m, where)
        self.unparsed += 1
        return None

    def _program(self, ts, prog, pid, msg, where) -> Event | None:
        prog = prog.rsplit("/", 1)[-1]
        if prog in ("sshd", "sshd-session"):
            m = SSH_FAIL.match(msg)
            if m:
                return Event(ts, "ssh", "fail", m.group("user"), m.group("ip"), where,
                             f"failed {m.group('method')}" + (" (invalid user)" if m.group("invalid") else ""), pid)
            m = SSH_OK.match(msg)
            if m:
                return Event(ts, "ssh", "success", m.group("user"), m.group("ip"), where, f"accepted {m.group('method')}", pid)
            m = SSH_INVALID.match(msg)
            if m:
                return Event(ts, "ssh", "invalid", m.group("user") or None, m.group("ip"), where, "invalid user", pid)
            return None
        if prog == "sudo":
            m = SUDO.match(msg)
            if not m:
                return None
            cmd = (m.group("cmd") or "").strip()
            if m.group("denied"):
                return Event(ts, "sudo", "sudo_denied", m.group("user"), None, where, f"not in sudoers: {cmd}")
            if m.group("n"):
                return Event(ts, "sudo", "sudo_fail", m.group("user"), None, where,
                             f"{m.group('n')} incorrect password attempt(s): {cmd}")
            return Event(ts, "sudo", "sudo", m.group("user"), None, where, f"as {m.group('target')}: {cmd}")
        return None

    def _web(self, m, where) -> Event | None:
        try:
            ts = dt.datetime.strptime(m.group("ts"), "%d/%b/%Y:%H:%M:%S %z")
        except ValueError:
            self.unparsed += 1
            return None
        status, method = int(m.group("status")), m.group("method")
        path = m.group("path").split("?", 1)[0]
        user = None if m.group("user") == "-" else m.group("user")
        is_login = any(path == p or path.startswith(p.rstrip("/") + "/") for p in self.login_paths)
        detail = f"{method} {path} {status}"
        if status == 401 or (is_login and status == 403):
            return Event(ts, "web", "fail", user, m.group("ip"), where, detail)
        if is_login and method == "POST":
            # most login forms answer a failed attempt with 200 (the form again) and a success with a redirect
            kind = "success" if status in (301, 302, 303, 307, 308) else "fail" if status in (200, 400, 422, 429) else None
            return Event(ts, "web", kind, user, m.group("ip"), where, detail) if kind else None
        if user and 200 <= status < 400:
            return Event(ts, "web", "success", user, m.group("ip"), where, detail + " (HTTP auth)")
        return None


def open_log(path: str):
    if path == "-":
        return sys.stdin
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, encoding="utf-8", errors="replace")


def read_events(paths: list[str], parser: Parser) -> list[Event]:
    events: list[Event] = []
    for path in paths:
        if path != "-" and not os.path.isfile(path):
            raise UsageError(f"{path}: no such file")
        parser.last_month = None
        name = "stdin" if path == "-" else os.path.basename(path)
        fh = open_log(path)
        try:
            for no, line in enumerate(fh, 1):
                ev = parser.parse_line(line.rstrip("\r\n"), f"{name}:{no}")
                if ev:
                    events.append(ev)
        finally:
            if fh is not sys.stdin:
                fh.close()
    return dedupe_invalid(sorted(events, key=lambda e: e.ts))


def dedupe_invalid(events: list[Event]) -> list[Event]:
    """sshd logs `Invalid user x` and then `Failed password for invalid user x` for the same attempt.
    Keep the `Invalid user` line as a failure only when no `Failed` line exists for that sshd process."""
    failed_pids = {(e.where.split(":")[0], e.pid) for e in events if e.kind == "fail" and e.source == "ssh" and e.pid}
    out = []
    for e in events:
        if e.kind == "invalid":
            if e.pid and (e.where.split(":")[0], e.pid) in failed_pids:
                continue
            e.kind = "fail"
        out.append(e)
    return out


# ---------------------------------------------------------------- detection
class Detector:
    def __init__(self, cfg: dict[str, dict], display_tz: dt.timezone):
        self.cfg = cfg
        self.tz = display_tz
        self.ignore = []
        for item in str(cfg["general"]["ignore_ips"]).split(","):
            item = item.strip()
            if item:
                try:
                    self.ignore.append(ipaddress.ip_network(item, strict=False))
                except ValueError as exc:
                    raise UsageError(f"ignore_ips: {item!r} is not an IP or CIDR") from exc
        self.anomalies: list[dict] = []

    def ignored(self, ip: str | None) -> bool:
        if not ip or not self.ignore:
            return False
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in net for net in self.ignore)

    def add(self, rule, severity, start, end, message, ip=None, user=None, events=None, **extra):
        a = {"rule": rule, "severity": severity, "start": start.isoformat(), "end": end.isoformat(),
             "ip": ip, "user": user, "message": message, "evidence": [e.where for e in (events or [])][:20]}
        a.update(extra)
        self.anomalies.append(a)

    def _fmt(self, t: dt.datetime) -> str:
        return t.astimezone(self.tz).strftime("%Y-%m-%d %H:%M:%S")

    @staticmethod
    def _bursts(evts: list[Event], window: int, qualifies) -> list[list[Event]]:
        """Group events into bursts: every event inside a qualifying sliding window is marked, then
        consecutive marked events are joined."""
        marked = [False] * len(evts)
        win: deque[int] = deque()
        for j, e in enumerate(evts):
            win.append(j)
            while (e.ts - evts[win[0]].ts).total_seconds() > window:
                win.popleft()
            if qualifies([evts[k] for k in win]):
                for k in win:
                    marked[k] = True
        bursts, cur = [], []
        for e, m in zip(evts, marked):
            if m and cur and (e.ts - cur[-1].ts).total_seconds() > window:
                bursts.append(cur)  # a quiet gap longer than the window ends the burst
                cur = []
            if m:
                cur.append(e)
            elif cur:
                bursts.append(cur)
                cur = []
        if cur:
            bursts.append(cur)
        return bursts

    def run(self, events: list[Event]) -> list[dict]:
        events = [e for e in events if not self.ignored(e.ip)]
        fails_by_ip: dict[str, list[Event]] = defaultdict(list)
        for e in events:
            if e.kind == "fail" and e.ip:
                fails_by_ip[e.ip].append(e)
        self.brute_force(fails_by_ip)
        self.password_spray(fails_by_ip)
        logins = self.sessions([e for e in events if e.kind == "success"])
        self.success_after_failures([e for e in events if e.kind == "success"], fails_by_ip)
        self.unusual_hours(logins)
        self.new_source_ips(logins)
        self.sudo([e for e in events if e.source == "sudo"])
        self.anomalies.sort(key=lambda a: (a["start"], -SEVERITY.index(a["severity"])))
        return self.anomalies

    def brute_force(self, fails_by_ip):
        c = self.cfg["brute_force"]
        for ip, evts in fails_by_ip.items():
            for b in self._bursts(evts, c["window_seconds"], lambda w: len(w) >= c["threshold"]):
                users = Counter(e.user for e in b if e.user)
                srcs = sorted({e.source for e in b})
                secs = max(1, int((b[-1].ts - b[0].ts).total_seconds()))
                targets = (f"top targets: {', '.join(f'{u} x{n}' for u, n in users.most_common(3))}" if users
                           else f"paths: {', '.join(sorted({e.detail.split()[1] for e in b if ' ' in e.detail}))}")
                self.add("brute_force", "high", b[0].ts, b[-1].ts,
                         f"{len(b)} failed logins from {ip} in {secs}s ({'/'.join(srcs)}), {targets}",
                         ip=ip, events=b, failures=len(b), users=sorted(users))

    def password_spray(self, fails_by_ip):
        c = self.cfg["password_spray"]
        for ip, evts in fails_by_ip.items():
            named = [e for e in evts if e.user]
            for b in self._bursts(named, c["window_seconds"], lambda w: len({e.user for e in w}) >= c["min_users"]):
                users = sorted({e.user for e in b})
                self.add("password_spray", "high", b[0].ts, b[-1].ts,
                         f"{ip} tried {len(users)} different accounts ({', '.join(users[:8])}"
                         f"{', ...' if len(users) > 8 else ''}) with {len(b)} failures",
                         ip=ip, events=b, users=users, failures=len(b))

    def success_after_failures(self, successes, fails_by_ip):
        c = self.cfg["success_after_failures"]
        for s in successes:
            if not s.ip:
                continue
            prior = [f for f in fails_by_ip.get(s.ip, [])
                     if 0 <= (s.ts - f.ts).total_seconds() <= c["window_seconds"]]
            if len(prior) >= c["min_failures"]:
                same_user = sum(1 for f in prior if f.user == s.user)
                sev = "critical" if same_user >= c["min_failures"] else "high"
                self.add("success_after_failures", sev, prior[0].ts, s.ts,
                         f"{s.user} logged in from {s.ip} after {len(prior)} failures from that address "
                         f"({same_user} against {s.user}); the password may have been guessed",
                         ip=s.ip, user=s.user, events=prior[-5:] + [s], failures=len(prior))

    def sessions(self, successes: list[Event]) -> list[Event]:
        """Collapse repeated successes (HTTP auth, reconnects) by the same user from the same IP."""
        gap = self.cfg["general"]["session_gap_seconds"]
        last: dict[tuple, dt.datetime] = {}
        out = []
        for e in successes:
            key = (e.source, e.user, e.ip)
            prev = last.get(key)
            last[key] = e.ts
            if prev is None or (e.ts - prev).total_seconds() > gap:
                out.append(e)
        return out

    def unusual_hours(self, logins: list[Event]):
        c = self.cfg["unusual_hour"]
        by_user: dict[str, list[Event]] = defaultdict(list)
        for e in logins:
            if e.user:
                by_user[e.user].append(e)
        for user, evts in by_user.items():
            if len(evts) - 1 < c["min_history"]:
                continue
            hours = [e.ts.astimezone(self.tz).hour for e in evts]
            for i, e in enumerate(evts):
                others = hours[:i] + hours[i + 1:]
                dist = min(min(abs(hours[i] - h), 24 - abs(hours[i] - h)) for h in others)
                if dist > c["tolerance_hours"]:
                    usual = sorted(set(others))
                    self.add("unusual_hour", "medium", e.ts, e.ts,
                             f"{user} logged in at {self._fmt(e.ts)[11:16]} from {e.ip}; their other "
                             f"{len(others)} logins were at hours {', '.join(f'{h:02d}' for h in usual)}",
                             ip=e.ip, user=user, events=[e], hour=hours[i])

    def new_source_ips(self, logins: list[Event]):
        c = self.cfg["new_source_ip"]
        seen: dict[str, list[str]] = defaultdict(list)
        count: Counter = Counter()
        for e in logins:
            if not e.user or not e.ip:
                continue
            known = seen[e.user]
            if count[e.user] >= c["min_history"] and e.ip not in known and not (
                    c["same_subnet_ok"] and any(_same_subnet(e.ip, k) for k in known)):
                self.add("new_source_ip", "medium", e.ts, e.ts,
                         f"{e.user} logged in from {e.ip} for the first time after {count[e.user]} logins "
                         f"from {', '.join(known[:4])}", ip=e.ip, user=e.user, events=[e])
            if e.ip not in known:
                known.append(e.ip)
            count[e.user] += 1

    def sudo(self, evts: list[Event]):
        c = self.cfg["sudo"]
        allowed = {u.strip() for u in str(c["allowed_users"]).split(",") if u.strip()}
        for e in evts:
            if e.kind == "sudo_denied":
                self.add("sudo_not_in_sudoers", "high", e.ts, e.ts,
                         f"{e.user} is not in sudoers but tried: {e.detail.split(': ', 1)[-1]}", user=e.user, events=[e])
            elif e.kind == "sudo_fail":
                self.add("sudo_failed_password", "medium", e.ts, e.ts, f"{e.user}: {e.detail}", user=e.user, events=[e])
            elif allowed and e.user not in allowed:
                self.add("sudo_unexpected_user", "high", e.ts, e.ts,
                         f"{e.user} used sudo but is not in allowed_users ({e.detail})", user=e.user, events=[e])
            elif c["flag_root_shells"] and ROOT_SHELLS.search(e.detail.split(": ", 1)[-1]):
                self.add("sudo_root_shell", "low", e.ts, e.ts, f"{e.user} opened a root shell ({e.detail})",
                         user=e.user, events=[e])


def _same_subnet(a: str, b: str) -> bool:
    try:
        na = ipaddress.ip_network(a + ("/24" if ":" not in a else "/64"), strict=False)
        return ipaddress.ip_address(b) in na
    except ValueError:
        return False


# ---------------------------------------------------------------- summaries and output
def baselines(events: list[Event], tz: dt.timezone) -> dict:
    per_ip: dict[str, dict] = {}
    per_user: dict[str, dict] = {}
    for e in events:
        if e.ip:
            d = per_ip.setdefault(e.ip, {"failures": 0, "successes": 0, "users": set(), "first": e.ts, "last": e.ts})
            if e.kind == "fail":
                d["failures"] += 1
            elif e.kind == "success":
                d["successes"] += 1
            if e.user:
                d["users"].add(e.user)
            d["last"] = e.ts
        if e.user:
            u = per_user.setdefault(e.user, {"logins": 0, "failures": 0, "sudo": 0, "ips": set(), "hours": Counter()})
            if e.kind == "success":
                u["logins"] += 1
                u["hours"][e.ts.astimezone(tz).hour] += 1
                if e.ip:
                    u["ips"].add(e.ip)
            elif e.kind == "fail":
                u["failures"] += 1
            elif e.kind == "sudo":
                u["sudo"] += 1
    for d in per_ip.values():
        d["users"] = sorted(d["users"])
        d["first"], d["last"] = d["first"].isoformat(), d["last"].isoformat()
    for u in per_user.values():
        u["ips"] = sorted(u["ips"])
        u["hours"] = {f"{h:02d}": n for h, n in sorted(u["hours"].items())}
    return {"per_ip": per_ip, "per_user": per_user}


def timeline(events: list[Event], anomalies: list[dict], show_all: bool) -> list[Event]:
    if show_all:
        return events
    ips = {a["ip"] for a in anomalies if a.get("ip")}
    users = {a["user"] for a in anomalies if a.get("user")}
    return [e for e in events if e.ip in ips or (e.user in users and e.kind != "fail")]


def render(anomalies, events, tz, parser, tl: list[Event] | None, files) -> str:
    out = [f"Read {len(events)} auth events from {', '.join(files)}"
           + (f" ({parser.unparsed} other lines ignored)" if parser.unparsed else "")]
    if not anomalies:
        out.append("No anomalies.")
    else:
        out.append(f"{len(anomalies)} anomal{'y' if len(anomalies) == 1 else 'ies'}:\n")
        for a in anomalies:
            start = dt.datetime.fromisoformat(a["start"]).astimezone(tz).strftime("%Y-%m-%d %H:%M:%S")
            out.append(f"  {a['severity'].upper():<8} {a['rule']:<24} {start}  {a['message']}")
            if a["evidence"]:
                ev = a["evidence"]
                out.append(f"  {'':<8} {'':<24} {'':<19}  evidence: {ev[0]}" + (f" .. {ev[-1]}" if len(ev) > 1 else ""))
    if tl is not None:
        out.append("\nTimeline")
        for e in tl:
            label = {"fail": "FAIL", "success": "LOGIN", "sudo": "SUDO", "sudo_fail": "SUDO-FAIL",
                     "sudo_denied": "SUDO-DENIED"}.get(e.kind, e.kind.upper())
            out.append(f"  {e.ts.astimezone(tz).strftime('%Y-%m-%d %H:%M:%S')}  {e.source:<4} {label:<11} "
                       f"{e.ip or '-':<15} {e.user or '-':<10} {e.detail}  ({e.where})")
    counts = Counter(a["severity"] for a in anomalies)
    if anomalies:
        out.append("\n" + ", ".join(f"{counts[s]} {s}" for s in reversed(SEVERITY) if counts[s]))
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="auth-log-anomaly-detector", description=__doc__)
    p.add_argument("logs", nargs="*", help="auth.log / secure / access.log files (.gz ok, - for stdin)")
    p.add_argument("-c", "--config", help="INI or JSON file with thresholds (see --print-config)")
    p.add_argument("--year", type=int, default=dt.date.today().year,
                   help="year for syslog lines, which carry none (default: this year; Dec->Jan rollover is handled)")
    p.add_argument("--timezone", help="timezone of syslog lines and of the report, e.g. +05:00 (default from config: UTC)")
    p.add_argument("--min-severity", choices=SEVERITY, default="low", help="report and fail only at or above this")
    p.add_argument("--timeline", action="store_true", help="also list the events behind each anomaly in time order")
    p.add_argument("--timeline-all", action="store_true", help="list every parsed event in the timeline")
    p.add_argument("--json", action="store_true", help="JSON report with per-IP and per-user baselines")
    p.add_argument("--print-config", action="store_true", help="print the default settings as INI and exit")
    p.add_argument("--version", action="version", version=__version__)
    a = p.parse_args(argv)
    try:
        cfg = load_config(a.config)
        if a.print_config:
            print(config_ini(cfg).rstrip())
            return 0
        if not a.logs:
            raise UsageError("give at least one log file (or - for stdin)")
        tz = parse_tz(a.timezone or cfg["general"]["timezone"])
        parser = Parser(a.year, tz, str(cfg["web"]["login_paths"]).split(","))
        events = read_events(a.logs, parser)
        det = Detector(cfg, tz)
        anomalies = [x for x in det.run(events) if SEVERITY.index(x["severity"]) >= SEVERITY.index(a.min_severity)]
    except UsageError as exc:
        print(f"auth-log-anomaly-detector: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"auth-log-anomaly-detector: {exc}", file=sys.stderr)
        return 2
    tl = timeline(events, anomalies, a.timeline_all) if (a.timeline or a.timeline_all) else None
    if a.json:
        rep = {"files": a.logs, "events": len(events), "unparsed_lines": parser.unparsed,
               "event_counts": dict(Counter(e.kind for e in events)), "anomalies": anomalies,
               **baselines(events, tz)}
        if tl is not None:
            rep["timeline"] = [e.as_dict() for e in tl]
        print(json.dumps(rep, indent=2))
    else:
        print(render(anomalies, events, tz, parser, tl, a.logs))
    return 1 if anomalies else 0


if __name__ == "__main__":
    raise SystemExit(main())
