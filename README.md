# LogSentry: Brute-force Login Detector

**Week 1 – Reading and Parsing Log Files**  
Cybersecurity Virtual Internship | SkillMe

## Overview

LogSentry is a Python command-line tool that reads authentication log files,
extracts structured login information, and prints a summary of login activity.

For Week 1, the tool focuses on parsing. It extracts the timestamp, username,
IP address, and login result (`SUCCESS` or `FAILED`) from each valid record.

## Features

- Reads authentication logs line by line.
- Uses a regular expression with named groups to extract log fields.
- Stores each valid record as a Python dictionary in a list.
- Counts successful and failed login attempts.
- Skips malformed records and reports how many were skipped.
- Accepts an optional log-file path through `argparse`.
- Handles missing files and permission errors with helpful messages.

## Project Structure

```text
LogSentry/
├── sample_auth.log
├── logsentry.py
├── README.md
└── screenshots/
    └── summary.png
```

## Requirements

- Python 3.8 or newer
- No third-party packages are required.

## Run the Project

Open a terminal in the project directory and run:

```bash
python3 logsentry.py
```

To analyse a different log file:

```bash
python3 logsentry.py path/to/your.log
```

The default input file is `sample_auth.log`.

## Log Format

Each valid line follows this format:

```text
2026-11-28 09:15:02 | user=aanya | ip=192.168.1.10 | status=FAILED
```

The parser extracts four fields:

- `timestamp`
- `username`
- `ip`
- `status`

The sample file contains generated records and intentionally malformed lines
to demonstrate error handling.

## Example Summary

The program reports:

- Total lines read
- Valid records parsed
- Successful logins
- Failed logins
- Malformed lines skipped

The counts are calculated from the input file at runtime.

## Legal and Ethical Note

This project uses only generated sample authentication logs. Analyse logs
only from systems you own or for which you have explicit written permission.
Scanning or attacking systems without ownership or permission may be illegal.
Do not publish real usernames, IP addresses, credentials, or other sensitive
authentication data in a public repository.

## Scope

Week 1 implements log reading, regular-expression parsing, structured record
storage, summary counts, and malformed-line handling. Brute-force detection
using thresholds and time windows is planned for Week 2.

<<<<<<< HEAD
## Output Screenshot

![LogSentry Summary](screenshots/summary.png)
=======

## Week 2 - Brute-force Detection

### Features
- Detects repeated failed login attempts per IP.
- Uses a sliding time window for detection.
- Configurable threshold and time window.
- Displays top 5 IPs by failed login count.
- Displays top 5 usernames by failed login count.
- Generates alerts for suspicious IP addresses.
- Includes automated tests using pytest.

### Detection Configuration

- Failure threshold: 5 attempts
- Time window: 2 minutes

### Running Tests

```bash
python3 -m pytest -v
```

### Test Results

6 automated tests passed successfully.
>>>>>>> abc4fd0 (Complete Week 2 brute force detection)
