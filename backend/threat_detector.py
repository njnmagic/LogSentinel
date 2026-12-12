
import json
from pathlib import Path

# Locate the sample alert file
project_folder = Path(__file__).resolve().parent.parent
alert_file = project_folder / "sample_alerts" / "alert1.json"

# Function to classify threats
def classify_severity(level):

    if 0 <= level <= 3:
        return "LOW"

    elif 4 <= level <= 7:
        return "MEDIUM"

    elif 8 <= level <= 11:
        return "HIGH"

    elif 12 <= level <= 15:
        return "CRITICAL"

    else:
        return "INVALID SEVERITY LEVEL"


# Read the security alert
with open(alert_file, "r") as file:
    alert = json.load(file)

# Extract alert details
description = alert["rule"]["description"]
severity = alert["rule"]["level"]
source_ip = alert["source"]["ip"]

# Classify the threat
threat = classify_severity(severity)

# Display the results
print("===== LOGSENTINEL AI =====")
print("THREAT DETECTION REPORT")
print("-------------------------")

print("Description:", description)
print("Source IP:", source_ip)
print("Wazuh Severity Level:", severity)
print("Threat Classification:", threat)

print("-------------------------")
print("Threat analysis completed!")
