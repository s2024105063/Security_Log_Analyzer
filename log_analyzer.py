
import csv
import json
import uuid
from database import save_alerts, save_analysis_summary
from datetime import datetime, timedelta
from collections import defaultdict
from pathlib import Path

FAILED_THRESHOLD = 5
FAILED_WINDOW_MINUTES = 5
VOLUME_THRESHOLD = 5
VOLUME_WINDOW_SECONDS = 60


def parse_logs(file_path):
    events = []
    malformed = []

    with open(file_path, "r", encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)

        required = {
            "timestamp", "source", "event_type",
            "username", "source_ip", "message"
        }

        if not reader.fieldnames or not required.issubset(reader.fieldnames):
            raise ValueError("CSV file is missing required columns.")

        for line_number, row in enumerate(reader, start=2):
            try:
                timestamp = datetime.fromisoformat(
                    row["timestamp"].strip()
                )

                event = {
                    "timestamp": timestamp,
                    "source": row["source"].strip(),
                    "event_type": row["event_type"].strip().lower(),
                    "username": row["username"].strip(),
                    "source_ip": row["source_ip"].strip(),
                    "message": row["message"].strip()
                }

                if not event["event_type"] or not event["source_ip"]:
                    raise ValueError("Missing event type or source IP")

                events.append(event)

            except (ValueError, AttributeError, TypeError) as error:
                malformed.append({
                    "line": line_number,
                    "reason": str(error),
                    "record": row
                })

    events.sort(key=lambda item: item["timestamp"])
    return events, malformed


def create_alert(rule_id, rule_name, severity, entity, evidence, reason, timestamp):
    return {
        "alert_id": str(uuid.uuid4())[:8],
        "timestamp": timestamp.isoformat(),
        "rule_id": rule_id,
        "rule_name": rule_name,
        "severity": severity,
        "affected_entity": entity,
        "evidence": evidence,
        "reason": reason
    }


def detect_threats(events):
    alerts = []

    # RULE 1: Repeated failed logins
    failed_groups = defaultdict(list)

    for event in events:
        if event["event_type"] == "failed_login":
            key = (event["username"], event["source_ip"])
            failed_groups[key].append(event)

    for (username, ip), group in failed_groups.items():
        for index, event in enumerate(group):
            window_start = event["timestamp"]
            window_end = window_start + timedelta(
                minutes=FAILED_WINDOW_MINUTES
            )

            matching = [
                item for item in group
                if window_start <= item["timestamp"] <= window_end
            ]

            if len(matching) >= FAILED_THRESHOLD:
                alerts.append(create_alert(
                    "R1",
                    "Repeated Failed Logins",
                    "High",
                    f"{username} from {ip}",
                    f"{len(matching)} failed logins within 5 minutes",
                    "Possible password guessing or brute-force activity.",
                    matching[-1]["timestamp"]
                ))
                break

    # RULE 2: Successful login after repeated failures
    for (username, ip), group in failed_groups.items():
        successes = [
            event for event in events
            if event["event_type"] == "successful_login"
            and event["username"] == username
            and event["source_ip"] == ip
        ]

        for success in successes:
            recent_failures = [
                failure for failure in group
                if timedelta(0) <= success["timestamp"] - failure["timestamp"]
                <= timedelta(minutes=FAILED_WINDOW_MINUTES)
            ]

            if len(recent_failures) >= FAILED_THRESHOLD:
                alerts.append(create_alert(
                    "R2",
                    "Successful Login After Failures",
                    "Critical",
                    f"{username} from {ip}",
                    f"{len(recent_failures)} failed logins followed by success",
                    "A successful login occurred after repeated failures.",
                    success["timestamp"]
                ))
                break

    # RULE 3: Privileged account activity
    privileged_events = {
        "privilege_change",
        "account_created",
        "admin_group_add"
    }

    for event in events:
        if event["event_type"] in privileged_events:
            alerts.append(create_alert(
                "R3",
                "Privileged Account Activity",
                "High",
                event["username"],
                event["message"],
                "A privileged account or permission change was detected.",
                event["timestamp"]
            ))

    # RULE 4: High event volume from one IP
    ip_groups = defaultdict(list)

    for event in events:
        ip_groups[event["source_ip"]].append(event)

    for ip, group in ip_groups.items():
        for event in group:
            start = event["timestamp"]
            matching = [
                item for item in group
                if timedelta(0) <= item["timestamp"] - start
                <= timedelta(seconds=VOLUME_WINDOW_SECONDS)
            ]

            if len(matching) >= VOLUME_THRESHOLD:
                alerts.append(create_alert(
                    "R4",
                    "Unusual Activity Volume",
                    "Medium",
                    ip,
                    f"{len(matching)} events within 60 seconds",
                    "High event volume from a single source IP was detected.",
                    matching[-1]["timestamp"]
                ))
                break

    return alerts


def save_results(alerts, malformed):
    with open("alerts.json", "w", encoding="utf-8") as file:
        json.dump(alerts, file, indent=4)

    if alerts:
        with open("alerts.csv", "w", encoding="utf-8", newline="") as file:
            writer = csv.DictWriter(file, fieldnames=alerts[0].keys())
            writer.writeheader()
            writer.writerows(alerts)
    else:
        Path("alerts.csv").write_text("No alerts detected.\n", encoding="utf-8")

    with open("malformed_records.json", "w", encoding="utf-8") as file:
        json.dump(malformed, file, indent=4)


def analyze_file(file_path):
    events, malformed = parse_logs(file_path)
    alerts = detect_threats(events)

    save_results(alerts, malformed)
    save_alerts(alerts)
    save_analysis_summary(
        len(events),
        len(malformed),
        len(alerts)
    )

    return events, alerts, malformed


if __name__ == "__main__":
    dataset = Path(__file__).parent / "data" / "security_logs.csv"

    events, alerts, malformed = analyze_file(dataset)

    print("\n===== SECURITY LOG ANALYZER =====")
    print(f"Valid events: {len(events)}")
    print(f"Malformed records: {len(malformed)}")
    print(f"Alerts generated: {len(alerts)}")

    for alert in alerts:
        print(
            f"\n[{alert['severity']}] {alert['rule_name']}"
            f"\nEntity: {alert['affected_entity']}"
            f"\nEvidence: {alert['evidence']}"
        )

    print("\nResults saved to alerts.csv and alerts.json")
