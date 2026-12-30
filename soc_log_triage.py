#!/usr/bin/env python3
"""
SOC Log Triage: Failed Login Detector
Author: Pore Camara
Copyright (c) 2026 Pore Camara. All rights reserved.

Parses authentication log text (local files only, no network calls),
detects brute-force patterns, successful logins after failures,
off-hours logins, and new IPs for a user. Outputs a risk score,
a verdict, and plain-language indicators an analyst can act on.
Optionally writes a JSON or CSV report.
"""
import argparse
import csv
import json
import re
import sys
from collections import defaultdict
from datetime import datetime

# Example line formats supported:
# 2026-12-29 02:14:05 FAILED user=admin ip=203.0.113.45
# 2026-12-29 09:02:11 SUCCESS user=pore ip=198.51.100.10
# Dec 29 02:14:05 server sshd[123]: Failed password for admin from 203.0.113.45 port 22
# Dec 29 09:02:11 server sshd[123]: Accepted password for pore from 198.51.100.10 port 22

ISO_RE = re.compile(
    r"(?P<date>\d{4}-\d{2}-\d{2})[ T](?P<time>\d{2}:\d{2}:\d{2}).*?"
    r"(?P<result>FAILED|FAILURE|SUCCESS|ACCEPTED).*?"
    r"user=(?P<user>[\w.\-]+).*?ip=(?P<ip>\d{1,3}(?:\.\d{1,3}){3})",
    re.IGNORECASE,
)
SSHD_RE = re.compile(
    r"(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2}).*?"
    r"(?P<result>Failed|Accepted) password for (?:invalid user )?(?P<user>[\w.\-]+) "
    r"from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})",
)
MONTHS = {m: i + 1 for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"])}

BRUTE_FORCE_THRESHOLD = 5      # failed logins from one IP
USER_TARGET_THRESHOLD = 5      # failed logins against one user
OFF_HOURS = range(0, 6)        # midnight to 6 a.m. local log time


def parse_line(line, year=2026):
    """Return an event dict or None if the line is not a login event."""
    m = ISO_RE.search(line)
    if m:
        ts = datetime.strptime(
            f"{m['date']} {m['time']}", "%Y-%m-%d %H:%M:%S")
        result = "SUCCESS" if m["result"].upper() in ("SUCCESS", "ACCEPTED") else "FAILED"
        return {"time": ts, "result": result,
                "user": m["user"], "ip": m["ip"]}
    m = SSHD_RE.search(line)
    if m:
        ts = datetime(year, MONTHS[m["month"]], int(m["day"]),
                      *map(int, m["time"].split(":")))
        result = "SUCCESS" if m["result"] == "Accepted" else "FAILED"
        return {"time": ts, "result": result,
                "user": m["user"], "ip": m["ip"]}
    return None


def analyze(events):
    """Score events and collect indicators. Returns a report dict."""
    indicators = []
    score = 0

    failures_by_ip = defaultdict(list)
    failures_by_user = defaultdict(list)
    successes = []
    known_ips_by_user = defaultdict(set)

    for e in sorted(events, key=lambda x: x["time"]):
        if e["result"] == "FAILED":
            failures_by_ip[e["ip"]].append(e)
            failures_by_user[e["user"]].append(e)
        else:
            successes.append(e)

    # 1. Brute force: many failures from one IP
    for ip, fails in failures_by_ip.items():
        if len(fails) >= BRUTE_FORCE_THRESHOLD:
            users = sorted({f["user"] for f in fails})
            indicators.append(
                f"BRUTE FORCE: {len(fails)} failed logins from {ip} "
                f"targeting user(s): {', '.join(users)}")
            score += 40 if len(fails) >= 10 else 30

    # 2. Targeted user: many failures against one account
    for user, fails in failures_by_user.items():
        if len(fails) >= USER_TARGET_THRESHOLD:
            ips = sorted({f["ip"] for f in fails})
            if len(ips) > 1:  # distributed guessing, not already one IP
                indicators.append(
                    f"TARGETED ACCOUNT: {len(fails)} failed logins for "
                    f"'{user}' from {len(ips)} different IPs")
                score += 20

    # 3. Success after failures: possible compromise
    for s in successes:
        prior = [f for f in failures_by_user[s["user"]]
                 if f["time"] < s["time"]]
        same_ip = [f for f in prior if f["ip"] == s["ip"]]
        if len(same_ip) >= 3:
            indicators.append(
                f"POSSIBLE COMPROMISE: '{s['user']}' logged in "
                f"successfully from {s['ip']} at "
                f"{s['time']:%Y-%m-%d %H:%M:%S} after "
                f"{len(same_ip)} failed attempts from that IP")
            score += 40
        elif len(prior) >= BRUTE_FORCE_THRESHOLD:
            indicators.append(
                f"SUCCESS AFTER FAILURES: '{s['user']}' logged in from "
                f"{s['ip']} after {len(prior)} failed attempts")
            score += 20

    # 4. Off-hours successful login
    for s in successes:
        if s["time"].hour in OFF_HOURS:
            indicators.append(
                f"OFF-HOURS LOGIN: '{s['user']}' logged in at "
                f"{s['time']:%H:%M} from {s['ip']}")
            score += 15

    # 5. New IP for a user (first success from an IP never seen for them,
    #    after they already have a known IP in this log)
    for s in sorted(successes, key=lambda x: x["time"]):
        known = known_ips_by_user[s["user"]]
        if known and s["ip"] not in known:
            indicators.append(
                f"NEW IP: '{s['user']}' logged in from {s['ip']}, "
                f"not seen before for this user in this log")
            score += 10
        known.add(s["ip"])

    score = min(score, 100)
    if score >= 50:
        verdict = "MALICIOUS ACTIVITY LIKELY"
    elif score >= 25:
        verdict = "SUSPICIOUS"
    elif score > 0:
        verdict = "LOW RISK"
    else:
        verdict = "NO THREAT DETECTED"

    return {
        "events_parsed": len(events),
        "failed_logins": sum(len(v) for v in failures_by_ip.values()),
        "successful_logins": len(successes),
        "risk_score": score,
        "verdict": verdict,
        "indicators": indicators,
    }


def print_report(report, source):
    print("=" * 60)
    print("SOC LOG TRIAGE: FAILED LOGIN DETECTOR")
    print(f"Source: {source}")
    print("=" * 60)
    print(f"Events parsed:      {report['events_parsed']}")
    print(f"Failed logins:      {report['failed_logins']}")
    print(f"Successful logins:  {report['successful_logins']}")
    print(f"Risk score:         {report['risk_score']}/100")
    print(f"Verdict:            {report['verdict']}")
    print("-" * 60)
    if report["indicators"]:
        print("Indicators:")
        for i in report["indicators"]:
            print(f"  [!] {i}")
    else:
        print("Indicators: none. No brute force, off-hours,")
        print("new-IP, or success-after-failure patterns found.")
    print("=" * 60)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Triage an authentication log for failed-login attacks.")
    parser.add_argument("logfile", help="Path to the log file to analyze")
    parser.add_argument("--json", metavar="PATH",
                        help="Also write the report as JSON to PATH")
    parser.add_argument("--csv", metavar="PATH",
                        help="Also write indicators as CSV to PATH")
    args = parser.parse_args(argv)

    try:
        with open(args.logfile, encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
    except OSError as exc:
        print(f"Error: cannot read {args.logfile}: {exc}", file=sys.stderr)
        return 2

    events = [e for e in (parse_line(line) for line in lines) if e]
    if not events:
        print("No login events found. Supported formats: ISO lines with "
              "user=/ip= and sshd Failed/Accepted password lines.")
        return 1

    report = analyze(events)
    print_report(report, args.logfile)

    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
        print(f"JSON report written to {args.json}")
    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["risk_score", "verdict", "indicator"])
            for i in report["indicators"] or ["none"]:
                writer.writerow([report["risk_score"],
                                 report["verdict"], i])
        print(f"CSV report written to {args.csv}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
