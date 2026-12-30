# Splunk SSH Brute-Force Detection Lab

A home SIEM lab that detects SSH brute-force attacks with Splunk. I installed
Splunk Enterprise, forwarded Linux authentication logs from a target server,
wrote a detection rule in SPL, saved it as a scheduled alert, and confirmed it
fired automatically on a simulated attack. A dashboard visualizes the results.

## Architecture

| Component | Role |
| --- | --- |
| MacBook (Apple M3, 8 GB) | Runs Splunk Enterprise 10.9.0.3 (the SIEM) |
| Ubuntu Server 24.04 VM (UTM) | Monitored target; runs the Splunk Universal Forwarder |
| Mac terminal (hydra) | The attacker |

The forwarder on Ubuntu watches `/var/log/auth.log` and sends login events to
Splunk on port 9997.

## What it does

1. Collects Linux auth logs from a remote server into Splunk.
2. Detects SSH brute-force attacks with an SPL rule.
3. Fires a scheduled alert automatically when an attack is seen.
4. Shows failed logins over time, top attacking IPs, and total volume on a dashboard.

## The detection rule

```
index=main sourcetype=linux_secure "Failed password"
| rex "from (?<src_ip>\S+) port"
| stats count by src_ip
| where count > 5
```

Runs every 5 minutes over the last 15 minutes. Triggers at High severity when
any IP has more than 5 failed logins. The threshold is tuned to catch a real
attack while ignoring the odd mistyped password.

## Result

A simulated hydra attack produced 24 failed SSH logins from a single IP. The
alert detected it automatically, and no login succeeded, so the account was not
compromised.

## Skills

Splunk (install, data onboarding, SPL, alerts, dashboards), Universal Forwarder,
SSH brute-force detection, log investigation and triage, detection tuning, Linux
administration, UTM virtualization.

## Screenshots

See the `screenshots/` folder.
