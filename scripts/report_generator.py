import os
from datetime import datetime


def generate_report(total_logs, failed_logins, suspicious_ips):

    report_path = "reports/security_report.txt"

    os.makedirs("reports", exist_ok=True)

    with open(report_path, "w") as file:

        file.write("=" * 50 + "\n")
        file.write("       LINUX SECURITY ANALYSIS REPORT\n")
        file.write("=" * 50 + "\n\n")

        file.write(f"Report Generated: {datetime.now()}\n\n")

        file.write("1. LOG SUMMARY\n")
        file.write("-" * 30 + "\n")
        file.write(f"Total Log Entries: {total_logs}\n\n")

        file.write("2. SSH SECURITY ANALYSIS\n")
        file.write("-" * 30 + "\n")
        file.write(f"Failed Login Attempts: {failed_logins}\n\n")

        file.write("3. SUSPICIOUS IP ADDRESSES\n")
        file.write("-" * 30 + "\n")

        for ip in suspicious_ips:
            file.write(f"{ip}\n")

        file.write("\n" + "=" * 50)

    print(f"\n[+] Security report generated: {report_path}")
