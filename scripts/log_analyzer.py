import re
import os
from collections import Counter
from datetime import datetime


# ==========================================
# 1. READ LINUX LOG FILE
# ==========================================

def read_log_file(file_path):

    try:
        with open(file_path, "r") as file:
            logs = file.readlines()

        return logs

    except FileNotFoundError:
        print(f"[ERROR] Log file not found: {file_path}")
        return []

    except PermissionError:
        print(f"[ERROR] Permission denied: {file_path}")
        return []

    except Exception as error:
        print(f"[ERROR] {error}")
        return []


# ==========================================
# 2. DETECT FAILED SSH LOGIN ATTEMPTS
# ==========================================

def detect_failed_logins(logs):

    failed_logins = []

    for line in logs:

        if "Failed password" in line:

            failed_logins.append(line.strip())

    return failed_logins


# ==========================================
# 3. EXTRACT IP ADDRESSES
# ==========================================

def extract_ip_addresses(failed_logins):

    ip_addresses = []

    for line in failed_logins:

        match = re.search(r'from (\d{1,3}(?:\.\d{1,3}){3})', line)

        if match:

            ip_addresses.append(match.group(1))

    return ip_addresses


# ==========================================
# 4. COUNT FAILED ATTEMPTS PER IP
# ==========================================

def count_ip_attempts(ip_addresses):

    ip_counter = Counter(ip_addresses)

    return ip_counter


# ==========================================
# 5. DETECT POTENTIAL BRUTE-FORCE ACTIVITY
# ==========================================

def detect_brute_force(ip_counter):

    threshold = 5

    print("\n========== BRUTE-FORCE DETECTION ==========")

    detected = False

    for ip, count in ip_counter.items():

        if count >= threshold:

            print(f"[ALERT] Potential brute-force activity from {ip}")
            print(f"Failed Attempts: {count}")

            detected = True

    if not detected:

        print("No potential brute-force activity detected.")


# ==========================================
# 6. APACHE WEB SERVER LOG ANALYSIS
# ==========================================

def analyze_apache_logs(logs):

    errors = []

    for line in logs:

        match = re.search(r'" (\d{3}) ', line)

        if match:

            status = int(match.group(1))

            if 400 <= status <= 599:

                errors.append((line.strip(), status))

    return errors
# ==========================================
# 7. SECURITY REPORT GENERATOR
# ==========================================

def generate_security_report(logs, failed_logins, ip_counter, apache_logs, apache_errors):

    report_path = os.path.expanduser("~/Linux-Log-Analyzer/reports/security_report.txt")

    report_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    with open(report_path, "w") as report:

        report.write("=" * 60 + "\n")
        report.write("          LINUX SECURITY ANALYSIS REPORT\n")
        report.write("=" * 60 + "\n\n")

        report.write(f"Report Generated: {report_time}\n\n")

        report.write("1. AUTHENTICATION LOG ANALYSIS\n")
        report.write("-" * 40 + "\n")

        report.write(f"Total Log Entries: {len(logs)}\n")
        report.write(f"Failed SSH Login Attempts: {len(failed_logins)}\n\n")

        report.write("2. SUSPICIOUS IP ADDRESSES\n")
        report.write("-" * 40 + "\n")

        if ip_counter:

            for ip, count in ip_counter.items():

                report.write(f"IP Address: {ip} | Failed Attempts: {count}\n")

        else:

            report.write("No suspicious IP addresses found.\n")

        report.write("\n3. BRUTE-FORCE DETECTION\n")
        report.write("-" * 40 + "\n")

        detected = False

        for ip, count in ip_counter.items():

            if count >= 5:

                report.write(f"[ALERT] Potential brute-force activity: {ip}\n")
                report.write(f"Failed Attempts: {count}\n")

                detected = True

        if not detected:

            report.write("No potential brute-force activity detected.\n")

        report.write("\n4. APACHE WEB SERVER ANALYSIS\n")
        report.write("-" * 40 + "\n")

        report.write(f"Total Apache Log Entries: {len(apache_logs)}\n")
        report.write(f"Total HTTP Errors: {len(apache_errors)}\n\n")

        report.write("5. SECURITY RECOMMENDATIONS\n")
        report.write("-" * 40 + "\n")

        report.write("- Monitor repeated failed SSH login attempts.\n")
        report.write("- Investigate suspicious IP addresses.\n")
        report.write("- Use firewall rules to restrict unauthorized access.\n")
        report.write("- Monitor Apache HTTP error responses.\n")
        report.write("- Keep Linux security updates installed.\n")

        report.write("\n" + "=" * 60 + "\n")
        report.write("             END OF SECURITY REPORT\n")
        report.write("=" * 60 + "\n")

    print("\n[+] Security report generated successfully!")
    print(f"[+] Report saved at: {report_path}")

# ==========================================
# 7. MAIN PROGRAM
# ==========================================

if __name__ == "__main__":

    # Linux authentication log

    log_file = "/var/log/auth.log"

    logs = read_log_file(log_file)

    print("\n========== LINUX AUTHENTICATION LOG ANALYZER ==========")

    print(f"\nTotal log entries: {len(logs)}")

    # Detect failed SSH logins

    failed_logins = detect_failed_logins(logs)

    print("\n========== FAILED SSH LOGIN ATTEMPTS ==========")

    print(f"Total failed login attempts: {len(failed_logins)}")

    for attempt in failed_logins:

        print(attempt)

    # Extract suspicious IP addresses

    ip_addresses = extract_ip_addresses(failed_logins)

    print("\n========== SUSPICIOUS IP ADDRESSES ==========")

    for ip in ip_addresses:

        print(f"Suspicious IP: {ip}")

    # Count attempts per IP

    ip_counter = count_ip_attempts(ip_addresses)

    print("\n========== IP ATTEMPT SUMMARY ==========")

    for ip, count in ip_counter.items():

        print(f"IP Address: {ip} | Failed Attempts: {count}")

    # Detect brute-force activity

    detect_brute_force(ip_counter)

    # ======================================
    # APACHE LOG ANALYSIS
    # ======================================

    apache_log_file = "/var/log/apache2/access.log"

    apache_logs = read_log_file(apache_log_file)

    apache_errors = analyze_apache_logs(apache_logs)

    print("\n========== APACHE ERROR ANALYSIS ==========")

    print(f"Total Apache log entries: {len(apache_logs)}")

    print(f"Total HTTP errors: {len(apache_errors)}")

    for line, status in apache_errors:

        print(f"HTTP Status: {status} | {line}")
    # ======================================
    # GENERATE SECURITY REPORT
    # ======================================

    generate_security_report(
        logs,
        failed_logins,
        ip_counter,
        apache_logs,
        apache_errors
    )
    # Final message

    print("\n========================================================")

    print("Analysis completed.")

    print("========================================================")

    

