import csv
from datetime import datetime
import os

# ------------------- CONFIG -------------------
FAILED_LOGIN_THRESHOLD = 3
OFF_HOURS = list(range(22, 24)) + list(range(0, 5))  # 10 PM - 5 AM
DATA_FOLDER = "data"
REPORTS_FOLDER = "reports"
LOCAL_LOG = os.path.join(DATA_FOLDER, "syslogs.csv")
CLOUD_LOG = os.path.join(DATA_FOLDER, "cloud_logs.csv")
ALERT_CSV = os.path.join(REPORTS_FOLDER, "alerts.csv")
ALERT_HTML = os.path.join(REPORTS_FOLDER, "alerts.html")

# ------------------- HELPER FUNCTIONS -------------------
def check_local_logs(file):
    alerts = []
    failed_logins = {}

    with open(file, "r") as f:
        reader = csv.DictReader(f)
        for row in reader:
            user = row["User"]
            ip = row["IP"]
            action = row["Action"]
            timestamp = datetime.strptime(row["Timestamp"], "%Y-%m-%d %H:%M")
            hour = timestamp.hour

            # Rule 1: Failed login attempts
            if action == "Login_Fail":
                failed_logins[ip] = failed_logins.get(ip, 0) + 1
                if failed_logins[ip] >= FAILED_LOGIN_THRESHOLD:
                    alerts.append({
                        "Timestamp": row["Timestamp"],
                        "User": user,
                        "IP": ip,
                        "Action": action,
                        "Reason": "Multiple failed logins (Local)"
                    })

            # Rule 2: Off-hours login
            if action.startswith("Login") and hour in OFF_HOURS:
                alerts.append({
                    "Timestamp": row["Timestamp"],
                    "User": user,
                    "IP": ip,
                    "Action": action,
                    "Reason": "Off-hours login (Local)"
                })
    return alerts

def check_cloud_logs(file):
    alerts = []
    failed_cloud_logins = {}

    with open(file, "r") as f:
        reader = csv.DictReader(f)
        for row in reader:
            user = row["User"]
            ip = row["IP"]
            action = row["Action"]
            service = row["Service"]
            timestamp = datetime.strptime(row["Timestamp"], "%Y-%m-%d %H:%M")
            hour = timestamp.hour

            # Rule 1: Failed login attempts in cloud
            if action == "Login_Fail":
                failed_cloud_logins[ip] = failed_cloud_logins.get(ip, 0) + 1
                if failed_cloud_logins[ip] >= FAILED_LOGIN_THRESHOLD:
                    alerts.append({
                        "Timestamp": row["Timestamp"],
                        "User": user,
                        "IP": ip,
                        "Action": action,
                        "Service": service,
                        "Reason": "Multiple failed logins (Cloud)"
                    })

            # Rule 2: Off-hours login
            if action.startswith("Login") and hour in OFF_HOURS:
                alerts.append({
                    "Timestamp": row["Timestamp"],
                    "User": user,
                    "IP": ip,
                    "Action": action,
                    "Service": service,
                    "Reason": "Off-hours login (Cloud)"
                })

            # Rule 3: Cloud console access from unusual IP
            if action.endswith("Access") and ip.startswith("10."):
                alerts.append({
                    "Timestamp": row["Timestamp"],
                    "User": user,
                    "IP": ip,
                    "Action": action,
                    "Service": service,
                    "Reason": "Suspicious console access (Cloud)"
                })
    return alerts

def generate_html(alerts):
    os.makedirs(REPORTS_FOLDER, exist_ok=True)
    html_content = "<html><body><h1>SOC Alert Report</h1><table border='1'>"
    html_content += "<tr><th>Timestamp</th><th>User</th><th>IP</th><th>Action</th><th>Service</th><th>Reason</th></tr>"
    for a in alerts:
        html_content += f"<tr><td>{a.get('Timestamp')}</td><td>{a.get('User')}</td><td>{a.get('IP')}</td><td>{a.get('Action')}</td><td>{a.get('Service','Local')}</td><td>{a.get('Reason')}</td></tr>"
    html_content += "</table></body></html>"
    with open(ALERT_HTML, "w") as f:
        f.write(html_content)
    print(f"HTML report generated: {ALERT_HTML}")

# ------------------- MAIN -------------------
if __name__ == "__main__":
    all_alerts = []
    all_alerts += check_local_logs(LOCAL_LOG)
    all_alerts += check_cloud_logs(CLOUD_LOG)

    if all_alerts:
        print(f"ALERT: {len(all_alerts)} suspicious events detected!")
        for a in all_alerts:
            print(f"[!] {a['Timestamp']} - {a['User']} ({a['IP']}): {a['Reason']}")

        # Save CSV
        os.makedirs(REPORTS_FOLDER, exist_ok=True)
        keys = ["Timestamp","User","IP","Action","Service","Reason"]
        with open(ALERT_CSV, "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=keys)
            writer.writeheader()
            writer.writerows(all_alerts)

        # Generate HTML
        generate_html(all_alerts)
    else:
        print("No suspicious events detected.")