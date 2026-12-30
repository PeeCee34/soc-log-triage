# SOC Log Triage: Failed Login Detector

A Python tool for SOC analysts that triages authentication logs and
flags brute-force attacks before they become account compromises.
Built by Pore Camara, cybersecurity student at Columbus State
Community College. Local files only, no network calls, Python
standard library only.

## What it detects

- **Brute force:** 5 or more failed logins from one IP address,
  with the targeted usernames listed.
- **Targeted account:** 5 or more failed logins against one user
  spread across different IPs (distributed guessing).
- **Possible compromise:** a successful login from an IP after
  3 or more failed attempts from that same IP. This is the
  highest-priority signal: the attacker may have guessed right.
- **Success after failures:** a successful login after 5 or more
  failed attempts against that account.
- **Off-hours login:** a successful login between midnight and
  6 a.m.
- **New IP for user:** a successful login from an IP never seen
  before for that user in the log.

## How scoring works

Each indicator adds points: brute force 30 (40 at 10+ failures),
possible compromise 40, targeted account 20, success after
failures 20, off-hours login 15, new IP 10. The score is capped
at 100. Verdicts: 50+ MALICIOUS ACTIVITY LIKELY, 25+ SUSPICIOUS,
1+ LOW RISK, 0 NO THREAT DETECTED. The tool always prints its
indicators, so an analyst can see exactly why it scored that way
and override it with judgment.

## Supported log formats

ISO-style lines:

    2026-12-29 02:14:05 FAILED user=admin ip=203.0.113.45
    2026-12-29 09:02:11 SUCCESS user=pore ip=198.51.100.10

Linux sshd lines:

    Dec 29 02:14:05 server sshd[1234]: Failed password for admin from 203.0.113.45 port 22
    Dec 29 09:02:11 server sshd[1234]: Accepted password for pore from 198.51.100.10 port 22

## How to run

    python3 soc_log_triage.py samples/attack_sample.log
    python3 soc_log_triage.py samples/normal_sample.log
    python3 soc_log_triage.py samples/sshd_sample.log
    python3 soc_log_triage.py your.log --json report.json --csv report.csv

## Sample output (attack sample)

    Events parsed:      13
    Failed logins:      11
    Successful logins:  2
    Risk score:         100/100
    Verdict:            MALICIOUS ACTIVITY LIKELY
    Indicators:
      [!] BRUTE FORCE: 11 failed logins from 203.0.113.45 targeting user(s): admin, pore, root
      [!] POSSIBLE COMPROMISE: 'pore' logged in successfully from 203.0.113.45 at 2026-12-29 02:11:02 after 6 failed attempts from that IP
      [!] OFF-HOURS LOGIN: 'pore' logged in at 02:11 from 203.0.113.45
      [!] NEW IP: 'pore' logged in from 203.0.113.45, not seen before for this user in this log

The normal sample scores 0/100, NO THREAT DETECTED. The sshd
sample scores 30/100, SUSPICIOUS, for 6 failed logins from one IP.

## Why local-only

Authentication logs are sensitive. This tool reads a local file,
makes no network calls, and sends nothing anywhere, so it is safe
to run on real logs in a lab or on an analyst workstation.

## What I learned

- The most dangerous line in a log is not the failures. It is the
  success after the failures.
- Grouping by IP and by user catches two different attacks:
  one loud attacker, and many quiet ones guessing one account.
- A score without reasons is useless in a SOC. Indicators first.

## Planned improvements

- Time-window detection (failures within 10 minutes, not just totals)
- Impossible-travel checks with IP geolocation data
- Windows Event Log (4625/4624) format support
- Alert export for ticketing systems

## Copyright

Copyright (c) 2026 Pore Camara. All rights reserved.
No open-source license is granted. Please contact the author
before reusing this code.
