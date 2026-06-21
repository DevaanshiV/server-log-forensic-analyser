#!/usr/bin/env python3
"""
Server Log Forensic Analyzer
IIT Kanpur B.Cyber - Portfolio Project

Parses web server access logs (Apache/Nginx combined format) and detects:
- SQL Injection attempts (patterns in request URI)
- Cross-Site Scripting (XSS) attempts (patterns in request URI)
- Brute-force indicators (rapid 401 Unauthorized responses per IP)

Outputs a structured summary table with counts and flags.
"""

import re
import sys
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Dict, List, Tuple, Optional

# ----------------------------------------------------------------------
# 1. LOG LINE PARSER (Apache/Nginx Combined Log Format)
# ----------------------------------------------------------------------
# Sample line:
# 192.168.1.1 - - [10/Oct/2023:13:55:36 +0000] "GET /index.php?id=1 HTTP/1.1" 200 2326
# Regex groups: ip, ident, auth, time, method, url, protocol, status, size
LOG_PATTERN = re.compile(
    r'(?P<ip>\S+) '                     # client IP
    r'(?P<ident>\S+) '                  # remote logname (usually -)
    r'(?P<auth>\S+) '                   # remote user (usually -)
    r'\[(?P<time>[^\]]+)\] '            # timestamp: [day/month/year:hour:min:sec zone]
    r'"(?P<method>\S+) '                # HTTP method (GET, POST, etc.)
    r'(?P<url>\S+) '                    # requested URL (path + query)
    r'(?P<protocol>\S+)" '              # HTTP version
    r'(?P<status>\d{3}) '               # status code
    r'(?P<size>\S+)'                    # response size (bytes or -)
)

# ----------------------------------------------------------------------
# 2. ATTACK SIGNATURE PATTERNS (case-insensitive)
# ----------------------------------------------------------------------
# SQL Injection patterns: classic tautologies, union, comment, etc.
SQL_PATTERNS = re.compile(
    r'(SELECT|UNION|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|EXEC|DECLARE|'
    r'OR\s+1\s*=\s*1|OR\s+1\s*=\s*\'1|'
    r'\' OR \'1\'=\'1|" OR "1"="1|'
    r';--|#|\bINTO\s+OUTFILE|\bLOAD_FILE)',
    re.IGNORECASE
)

# XSS patterns: script tags, event handlers, javascript URIs, etc.
XSS_PATTERNS = re.compile(
    r'<script[^>]*>.*?</script>|'
    r'alert\s*\(|'
    r'onerror\s*=|onload\s*=|onclick\s*=|onmouseover\s*=|'
    r'javascript\s*:|'
    r'<[^>]+on\w+\s*=|'
    r'<iframe[^>]*>|'
    r'<img[^>]+onerror\s*=',
    re.IGNORECASE | re.DOTALL
)

# ----------------------------------------------------------------------
# 3. DATA STRUCTURES
# ----------------------------------------------------------------------
# We keep per-IP data:
# - total_requests: count of all requests
# - sql_attempts: number of requests matching SQL_PATTERNS
# - xss_attempts: number of requests matching XSS_PATTERNS
# - status_401_timestamps: list of datetime objects for 401 responses
# - brute_force_flag: boolean, set if rapid 401s detected
IP_DATA = Dict[str, Dict]

# ----------------------------------------------------------------------
# 4. HELPER: Parse timestamp from log line
# ----------------------------------------------------------------------
def parse_log_time(time_str: str) -> Optional[datetime]:
    """
    Convert Apache log timestamp (e.g., '10/Oct/2023:13:55:36 +0000')
    to datetime object. We ignore timezone for simplicity.
    """
    try:
        # Remove timezone after space (we keep only date and time)
        # Format: day/month/year:hour:min:sec
        # Example: 10/Oct/2023:13:55:36
        dt_part = time_str.split()[0]  # drop timezone
        return datetime.strptime(dt_part, '%d/%b/%Y:%H:%M:%S')
    except ValueError:
        return None

# ----------------------------------------------------------------------
# 5. MAIN ANALYSIS FUNCTION
# ----------------------------------------------------------------------
def analyze_log(file_path: str, brute_window_sec: int = 60, brute_threshold: int = 5):
    """
    Reads the log file line by line, extracts attack indicators,
    and returns a summary dictionary per IP.
    """
    ip_records: Dict[str, Dict] = defaultdict(lambda: {
        'total_requests': 0,
        'sql_attempts': 0,
        'xss_attempts': 0,
        'status_401_timestamps': [],
        'brute_force': False
    })

    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
        for line_num, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue

            match = LOG_PATTERN.match(line)
            if not match:
                # Silently skip malformed lines (could be other log entries)
                continue

            ip = match.group('ip')
            status_str = match.group('status')
            url = match.group('url')  # includes query string
            time_str = match.group('time')

            # Update total requests for this IP
            record = ip_records[ip]
            record['total_requests'] += 1

            # --- Detect SQL Injection in URL ---
            if SQL_PATTERNS.search(url):
                record['sql_attempts'] += 1

            # --- Detect XSS in URL ---
            if XSS_PATTERNS.search(url):
                record['xss_attempts'] += 1

            # --- Track 401 Unauthorized for brute-force ---
            if status_str == '401':
                dt = parse_log_time(time_str)
                if dt:
                    record['status_401_timestamps'].append(dt)

    # Post-processing: determine brute-force per IP by examining 401 timestamps
    for ip, rec in ip_records.items():
        timestamps = rec['status_401_timestamps']
        if len(timestamps) >= brute_threshold:
            # Sort timestamps (they should be in order, but ensure)
            timestamps.sort()
            # Slide a window to check if at least `brute_threshold` occur within `brute_window_sec`
            for i in range(len(timestamps) - brute_threshold + 1):
                start = timestamps[i]
                end = start + timedelta(seconds=brute_window_sec)
                # Count how many timestamps fall within [start, end]
                count = 0
                for t in timestamps[i:]:
                    if t <= end:
                        count += 1
                    else:
                        break
                if count >= brute_threshold:
                    rec['brute_force'] = True
                    break

    return ip_records

# ----------------------------------------------------------------------
# 6. OUTPUT: ASCII TABLE
# ----------------------------------------------------------------------
def print_summary_table(ip_records: Dict[str, Dict]):
    """
    Generate a clean, formatted ASCII table summarizing per-IP findings.
    """
    if not ip_records:
        print("No data to display.")
        return

    # Prepare header and rows
    header = ["IP Address", "Total Req", "SQLi", "XSS", "Brute-Force", "401 Count"]
    rows = []
    for ip, rec in sorted(ip_records.items(), key=lambda x: x[1]['total_requests'], reverse=True):
        rows.append([
            ip,
            rec['total_requests'],
            rec['sql_attempts'],
            rec['xss_attempts'],
            "YES" if rec['brute_force'] else "NO",
            len(rec['status_401_timestamps'])
        ])

    # Compute column widths
    col_widths = [max(len(str(item)) for item in col) for col in zip(header, *rows)]
    # Ensure minimum width
    col_widths = [max(w, len(h)) for w, h in zip(col_widths, header)]

    # Separator line
    sep = "+" + "+".join("-" * (w + 2) for w in col_widths) + "+"

    def format_row(row):
        return "| " + " | ".join(f"{str(item):<{col_widths[i]}}" for i, item in enumerate(row)) + " |"

    # Print table
    print("\n" + "=" * 70)
    print("          SERVER LOG FORENSIC ANALYSIS SUMMARY")
    print("=" * 70)
    print(sep)
    print(format_row(header))
    print(sep)
    for row in rows:
        print(format_row(row))
    print(sep)

    # Additional overall statistics
    total_sql = sum(r['sql_attempts'] for r in ip_records.values())
    total_xss = sum(r['xss_attempts'] for r in ip_records.values())
    total_brute = sum(1 for r in ip_records.values() if r['brute_force'])
    total_ips = len(ip_records)

    print("\nOverall Attack Counts:")
    print(f"  - Total unique IPs: {total_ips}")
    print(f"  - SQLi attempts: {total_sql}")
    print(f"  - XSS attempts: {total_xss}")
    print(f"  - Brute-force sources: {total_brute}")
    print("=" * 70 + "\n")

# ----------------------------------------------------------------------
# 7. MAIN ENTRY POINT
# ----------------------------------------------------------------------
def main():
    if len(sys.argv) < 2:
        print("Usage: python server_log_forensic.py <path_to_log_file>")
        print("Example: python server_log_forensic.py /var/log/nginx/access.log")
        sys.exit(1)

    log_file = sys.argv[1]
    try:
        ip_records = analyze_log(log_file)
        print_summary_table(ip_records)
    except FileNotFoundError:
        print(f"Error: Log file '{log_file}' not found.")
        sys.exit(1)
    except Exception as e:
        print(f"An unexpected error occurred: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()