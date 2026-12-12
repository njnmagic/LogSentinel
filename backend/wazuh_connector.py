import json


def read_wazuh_alert(file_path):

    with open(file_path, "r") as file:
        alert = json.load(file)

    return alert
def normalize_wazuh_alert(alert):

    normalized_alert = {
        "timestamp": alert.get("timestamp", ""),
        "agent": alert.get("agent", {}).get("name", "Unknown"),
        "rule_id": alert.get("rule", {}).get("id", ""),
        "severity": alert.get("rule", {}).get("level", 0),
        "description": alert.get("rule", {}).get("description", ""),
        "source_ip": (
    alert.get("data", {}).get("srcip")
    or alert.get("source", {}).get("ip")
    or "Unknown"
)
    }

    return normalized_alert
if __name__ == "__main__":

    alert = read_wazuh_alert("sample_alerts/alert1.json")

    normalized = normalize_wazuh_alert(alert)

    print("Normalized Wazuh Alert:")
    print(normalized)