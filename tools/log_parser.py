# A simple program in python to find and capture possible log entries for malicious system breaking via checking system logs 


#!/usr/bin/env python3
import re
import sys
from collections import defaultdict

# Regex patterns for common web attack indicators
SQLI_PATTERN = re.compile(
    r"(UNION|SELECT|INSERT|UPDATE|DELETE|DROP|--|')", re.IGNORECASE
)
PATH_TRAVERSAL_PATTERN = re.compile(r"(\.\./|\.\.\\)", re.IGNORECASE)

# Robust Combined Log Format regex pattern
# Captures: IP, Ident, User, Timestamp, Request, Status, Bytes, Referrer, User-Agent
LOG_PATTERN = re.compile(
    r'(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>.*?)\]\s+"(?P<request>[^"]+)"\s+(?P<status>\d{3})\s+(?P<bytes>\S+)'
)


def parse_logs(log_file_path, brute_force_threshold=5):
    """Parses a web server log file using regex to reliably identify suspicious activities."""
    failed_logins = defaultdict(int)
    suspicious_ips = defaultdict(list)

    print(f"[*] Analyzing log file: {log_file_path}")

    try:
        with open(log_file_path, "r") as file:
            for line in file:

                # Match against our strict log layout regex
                match = LOG_PATTERN.match(line)
                if not match:
                    continue

                # Extract named groups safely regardless of User-Agent length
                ip_address = match.group("ip")
                status_code = match.group("status")
                request_string = match.group("request")

                # 1. Check for Brute Force (Consecutive 401 Unauthorized errors)
                if status_code == "401":
                    failed_logins[ip_address] += 1

                # 2. Check for sudden post-attack access compromise (302 Redirect / 200 Admin page)
                if "/wp-login.php" in request_string and status_code == "302":
                    suspicious_ips[ip_address].append(
                        f"CRITICAL: Successful login bypass redirect detected! ({request_string})"
                    )
                if "/wp-admin/" in request_string and status_code == "200":
                    suspicious_ips[ip_address].append(
                        f"CRITICAL: Active administration interface session established."
                    )

                # 3. Check for SQL Injection patterns in the request path
                if SQLI_PATTERN.search(request_string):
                    suspicious_ips[ip_address].append(
                        f"Potential SQLi: {request_string.strip()}"
                    )

                # 4. Check for Path Traversal attempts
                if PATH_TRAVERSAL_PATTERN.search(request_string):
                    suspicious_ips[ip_address].append(
                        f"Path Traversal: {request_string.strip()}"
                    )

    except FileNotFoundError:
        print(f"[!] Error: File '{log_file_path}' not found.")
        sys.exit(1)

    print("\n=== [ SECURITY AUDIT REPORT ] ===")

    # Report Brute Force Findings
    print("\n[!] Suspected Brute Force Activity:")
    bf_found = False
    for ip, count in failed_logins.items():
        if count >= brute_force_threshold:
            print(f"  -> IP: {ip} flagged with {count} failed authentication attempts.")
            bf_found = True
    if not bf_found:
        print("  No anomalies detected.")

    # Report Web Application Attack Vectors
    print("\n[!] Web Application Attack Signatures Detected:")
    if not suspicious_ips:
        print("  No anomalies detected.")
    else:
        for ip, alerts in suspicious_ips.items():
            print(f"  -> IP: {ip} triggered {len(alerts)} alert(s):")
            for alert in alerts[:5]:  # Increased cap to see the critical alerts clearly
                print(f"     [- ] {alert}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 log_parser.py <path_to_log_file>")
        sys.exit(1)

    parse_logs(sys.argv[1])
