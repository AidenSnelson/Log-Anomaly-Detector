>> # Log Anomaly & MITRE ATT&CK Detector
>> 
>> A modular Python CLI tool for parsing SSH authentication logs, detecting suspicious login patterns using sliding time windows, mapping findings to **MITRE ATT&CK** techniques, and exporting structured JSON triage reports.
>> 
>> ## Features
>> - **SSH Log Parser (`src/parser.py`):** Extracts timestamps, hostnames, authentication outcomes (`FAILED` / `ACCEPTED`), usernames, source IPs, ports, and authentication methods.
>> - **Sliding-Window Detection Engine (`src/detector.py`):**
>>   - **RULE-001 (`T1110.001` — Brute Force: Password Guessing):** Flags source IPs exceeding a failed-attempt threshold within a configurable time window.
>>   - **RULE-002 (`T1078` — Valid Accounts):** Flags successful logins from an IP/user pair following recent failed attempts within a lookback window.
>> - **CLI & JSON Reporting (`src/cli.py`):** Supports customizable thresholds/windows and exports structured JSON reports for downstream SIEM or SOAR ingestion.
>> 
>> ## Quick Start
>> 
>> ```bash
>> python3 src/cli.py --input samples/auth.log --output output/alerts.json
>> python3 -m unittest discover -s tests -v 
