#!/usr/bin/env python3
import random
from datetime import datetime, timedelta


def generate_logs(filename="brute_force_attack.log"):
    # Target attacker IPs and standard benign IPs
    attacker_ip = "198.51.100.42"
    benign_ips = ["192.168.1.15", "203.0.113.88", "198.51.100.12", "45.79.10.4"]

    # Common assets standard users download
    static_assets = [
        "/assets/css/main.css",
        "/assets/js/app.js",
        "/images/logo.png",
        "/favicon.ico",
        "/about-us",
    ]
    user_agents = [
        '"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"',
        '"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15"',
        '"Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/119.0"',
    ]

    # FIX: Explicitly define the attacker user agent in the function scope
    # This ensures it is always bound when referenced later.
    attacker_ua = '"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Hydra/9.5"'

    base_time = datetime.now() - timedelta(hours=1)
    lines = []

    # 1. Generate baseline clean traffic (Lines 1 to 150)
    for i in range(150):
        current_time = base_time + timedelta(seconds=(i * 5))
        time_str = current_time.strftime("%d/%b/%Y:%H:%M:%S +0000")
        ip = random.choice(benign_ips)
        asset = random.choice(static_assets)
        ua = random.choice(user_agents)

        lines.append(
            f'{ip} - - [{time_str}] "GET {asset} HTTP/1.1" 200 {random.randint(1000, 8000)} "-" {ua}\n'
        )

    # Keep track of where the clean traffic left off in time
    attack_start_time = base_time + timedelta(seconds=(150 * 5))

    # 2. Inject a high-velocity Brute-Force Attack (Lines 151 to 350)
    for i in range(200):
        current_time = attack_start_time + timedelta(seconds=i)
        time_str = current_time.strftime("%d/%b/%Y:%H:%M:%S +0000")

        lines.append(
            f'{attacker_ip} - - [{time_str}] "POST /wp-login.php HTTP/1.1" 401 532 "-" {attacker_ua}\n'
        )

    # 3. Simulate a successful compromise at the end of the brute-force chain
    success_time = attack_start_time + timedelta(seconds=200)
    success_time_str = success_time.strftime("%d/%b/%Y:%H:%M:%S +0000")
    lines.append(
        f'{attacker_ip} - - [{success_time_str}] "POST /wp-login.php HTTP/1.1" 302 0 "-" {attacker_ua}\n'
    )
    lines.append(
        f'{attacker_ip} - - [{success_time_str}] "GET /wp-admin/ HTTP/1.1" 200 12450 "-" {attacker_ua}\n'
    )

    # 4. Generate trailing ambient background traffic (Lines 353 to 450)
    post_attack_time = success_time + timedelta(seconds=10)
    for i in range(98):
        current_time = post_attack_time + timedelta(seconds=(i * 8))
        time_str = current_time.strftime("%d/%b/%Y:%H:%M:%S +0000")
        ip = random.choice(benign_ips)
        asset = random.choice(static_assets)
        ua = random.choice(user_agents)

        lines.append(
            f'{ip} - - [{time_str}] "GET {asset} HTTP/1.1" 200 {random.randint(1000, 8000)} "-" {ua}\n'
        )

    # 5. Injecting the single-shot Web Application Attacks for the parser to catch
    lines.insert(
        80,
        '10.0.0.15 - - [29/Jun/2026:17:33:00 +0000] "GET /products?id=1\'%20OR%201=1-- HTTP/1.1" 200 4520 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"\n',
    )
    lines.insert(
        120,
        '172.16.5.8 - - [29/Jun/2026:17:34:10 +0000] "GET /../../../../etc/passwd HTTP/1.1" 404 230 "-" "curl/7.68.0"\n',
    )

    # NOW write the fully loaded array to the file
    with open(filename, "w") as f:
        f.writelines(lines)

    print(
        f"[+] Successfully generated a realistic web log with {len(lines)} lines inside '{filename}'"
    )


if __name__ == "__main__":
    generate_logs()
