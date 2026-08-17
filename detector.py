import re
import json
from collections import defaultdict

from ai_model import predict_attack
from alerts import send_email_alert
from visualizer import generate_chart

LOG_FILE = "auth.log"

THRESHOLD = 5

PRIVILEGED_USERS = {
    "root", "admin", "administrator", "oracle", "mysql", "postgres",
    "sa", "ftp", "www-data", "sysadmin",
}

pattern = re.compile(
    r"Failed password(?: for (?:invalid user )?(\S+))? from (\d+\.\d+\.\d+\.\d+)"
)

def detect_attacks():

    failed_attempts = defaultdict(int)
    users = defaultdict(set)

    with open(LOG_FILE, "r") as file:

        for line in file:

            match = pattern.search(line)

            if match:

                user, ip = match.group(1), match.group(2)

                failed_attempts[ip] += 1

                if user:
                    users[ip].add(user)

    results = []

    for ip, count in failed_attempts.items():

        unique_users = max(1, len(users[ip]))

        attempts_per_user = round(count / unique_users, 3)

        targets_privileged = 1 if users[ip] & PRIVILEGED_USERS else 0

        prediction, confidence = predict_attack(
            count,
            unique_users,
            attempts_per_user,
            targets_privileged
        )

        # Hybrid Detection Logic

        status = "NORMAL"

        if count >= 6:
            status = "ATTACK"

        elif count >= 4:
            status = "SUSPICIOUS"

        # AI-Assisted Detection

        if prediction == 1 and count >= 4:
            status = "ATTACK"

        # Send Email Alert

        if status == "ATTACK":
            send_email_alert(ip, count)
            pass

        result = {
            "ip": ip,
            "attempts": count,
            "status": status,
            "confidence": confidence
        }

        results.append(result)

    # Save JSON Report

    with open("reports/attacks.json", "w") as f:
        json.dump(results, f, indent=4)

    # Generate Visualization

    generate_chart(failed_attempts)

    return results