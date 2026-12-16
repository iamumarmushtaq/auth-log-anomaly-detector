# auth-log-anomaly-detector

[![CI](https://github.com/iamumarmushtaq/auth-log-anomaly-detector/actions/workflows/ci.yml/badge.svg)](https://github.com/iamumarmushtaq/auth-log-anomaly-detector/actions/workflows/ci.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/iamumarmushtaq/auth-log-anomaly-detector/badge)](https://scorecard.dev/viewer/?uri=github.com/iamumarmushtaq/auth-log-anomaly-detector) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white) ![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen) [![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**Find brute force, password spraying, guessed passwords, odd-hour logins and sudo misuse in sshd, sudo and web logs.**

Reads Linux auth logs (`/var/log/auth.log`, `/var/log/secure`, classic or ISO timestamps, `.gz` too) and nginx/Apache combined access logs, turns them into one timeline of login failures, successes and sudo use, builds a baseline per source IP and per user, and flags what stands out: bursts of failures from one address, one address trying many accounts, a login that succeeded right after a run of failures, a user logging in at an hour they never use or from an address they never used, and sudo by someone who should not have it. Thresholds live in a small INI or JSON file, and the report comes as text, a timeline of the events behind each finding, or JSON with the per-IP and per-user baselines.

## Run

No install and no third-party packages. Python 3.10 or newer:

```bash
python3 auth_log_anomaly_detector.py examples/auth.log examples/access.log --year 2026 -c examples/detector.ini
```

More ways to use it:

```bash
sudo python3 auth_log_anomaly_detector.py /var/log/auth.log /var/log/nginx/access.log
python3 auth_log_anomaly_detector.py /var/log/secure* --timezone +05:00 --timeline
journalctl -u ssh -o short-iso | python3 auth_log_anomaly_detector.py -
python3 auth_log_anomaly_detector.py auth.log -c detector.ini --min-severity high --json
python3 auth_log_anomaly_detector.py --print-config > detector.ini      # every threshold with its default
```

Or install it as a command with `pip install git+https://github.com/iamumarmushtaq/auth-log-anomaly-detector` and run `auth-log-anomaly-detector`.

## Sample output

```console
$ python3 auth_log_anomaly_detector.py examples/auth.log examples/access.log --year 2026 -c examples/detector.ini
Read 116 auth events from examples/auth.log, examples/access.log
9 anomalies:

  HIGH     brute_force              2026-12-09 22:41:05  30 failed logins from 203.0.113.7 in 116s (ssh), top targets: root x30
                                                         evidence: auth.log:10 .. auth.log:29
  HIGH     password_spray           2026-12-10 01:05:29  192.0.2.44 tried 8 different accounts (admin, alice, bob, deploy, git, oracle, test, ubuntu) with 8 failures
                                                         evidence: auth.log:42 .. auth.log:51
  HIGH     brute_force              2026-12-10 04:17:02  25 failed logins from 203.0.113.21 in 144s (web), paths: /wp-login.php
                                                         evidence: access.log:13 .. access.log:32
  HIGH     sudo_not_in_sudoers      2026-12-11 16:02:09  carol is not in sudoers but tried: /usr/bin/cat /etc/shadow
                                                         evidence: auth.log:57
  CRITICAL success_after_failures   2026-12-12 23:50:10  deploy logged in from 203.0.113.99 after 7 failures from that address (7 against deploy); the password may have been guessed
                                                         evidence: auth.log:62 .. auth.log:67
  MEDIUM   sudo_failed_password     2026-12-13 10:20:31  dave: 3 incorrect password attempt(s): /usr/bin/systemctl restart app
                                                         evidence: auth.log:70
  MEDIUM   unusual_hour             2026-12-14 03:12:44  bob logged in at 03:12 from 203.0.113.50; their other 7 logins were at hours 14
                                                         evidence: auth.log:72
  MEDIUM   new_source_ip            2026-12-14 03:12:44  bob logged in from 203.0.113.50 for the first time after 7 logins from 198.51.100.11
                                                         evidence: auth.log:72
  LOW      sudo_root_shell          2026-12-14 03:14:44  bob opened a root shell (as root: /bin/bash)
                                                         evidence: auth.log:73

1 critical, 4 high, 3 medium, 1 low
```

```console
$ python3 auth_log_anomaly_detector.py examples/auth.log --year 2026 --min-severity critical --timeline
Read 69 auth events from examples/auth.log
1 anomaly:

  CRITICAL success_after_failures   2026-12-12 23:50:10  deploy logged in from 203.0.113.99 after 7 failures from that address (7 against deploy); the password may have been guessed
                                                         evidence: auth.log:62 .. auth.log:67

Timeline
  2026-12-12 23:50:10  ssh  FAIL        203.0.113.99    deploy     failed password  (auth.log:60)
  2026-12-12 23:50:30  ssh  FAIL        203.0.113.99    deploy     failed password  (auth.log:61)
  2026-12-12 23:50:50  ssh  FAIL        203.0.113.99    deploy     failed password  (auth.log:62)
  2026-12-12 23:51:10  ssh  FAIL        203.0.113.99    deploy     failed password  (auth.log:63)
  2026-12-12 23:51:30  ssh  FAIL        203.0.113.99    deploy     failed password  (auth.log:64)
  2026-12-12 23:51:50  ssh  FAIL        203.0.113.99    deploy     failed password  (auth.log:65)
  2026-12-12 23:52:10  ssh  FAIL        203.0.113.99    deploy     failed password  (auth.log:66)
  2026-12-12 23:52:40  ssh  LOGIN       203.0.113.99    deploy     accepted password  (auth.log:67)

1 critical
```

## What it flags

- `brute_force` (high): at least `threshold` failures (default 10) from one IP inside `window_seconds` (300); bursts separated by a quiet gap are reported separately
- `password_spray` (high): one IP failing against at least `min_users` different accounts (5) within `window_seconds` (3600), which catches slow sprays that stay under the brute-force threshold
- `success_after_failures` (high, critical when the failures were against the same account): a successful login preceded by `min_failures` (5) failures from that IP within `window_seconds` (900)
- `unusual_hour` (medium): a login more than `tolerance_hours` (1) away from every other login hour of that user, once the user has `min_history` (5) other logins
- `new_source_ip` (medium): a user's first login from an address after `min_history` (3) logins from others; the same /24 (or /64) counts as known unless `same_subnet_ok = false`
- `sudo_not_in_sudoers` (high), `sudo_failed_password` (medium), `sudo_unexpected_user` (high, when `allowed_users` is set) and `sudo_root_shell` (low: `sudo bash`, `sudo -i`, `su`)
- Web logs: 401s, 403s on login paths, and form logins (`POST` to a login path answering 200 is a failure, a redirect is a success); HTTP-auth users count as logins. Login paths are configurable
- sshd's `Invalid user` and `Failed password for invalid user` lines for one attempt are counted once; repeated successes from the same user and IP within `session_gap_seconds` are one session; `ignore_ips` takes IPs and CIDRs

## Exit codes

| Code | Meaning |
| :--- | :--- |
| `0` | No anomalies at or above `--min-severity` |
| `1` | Anomalies were found |
| `2` | Unreadable log or config, bad setting or timezone |

## Scope

Everything runs on your machine and nothing is sent anywhere. Syslog lines carry no year, so pass `--year` for old logs (December to January rollover is handled). These are heuristics: they point you at lines worth reading, they do not prove an intrusion. The sample logs are synthetic and use only the RFC 5737 documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).

## Tests

```bash
python3 -m unittest discover -s tests -v
```

CI runs the tests on Python 3.10 to 3.13, and an OpenSSF Scorecard workflow checks the repo's supply-chain hygiene every week.

## License

[MIT](LICENSE) © 2026 Umar Mushtaq
