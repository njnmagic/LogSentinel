
import json

# Open the sample alert file
with open("sample_alerts/alert1.json", "r") as file:
    alert = json.load(file)

# Extract important information
timestamp = alert["timestamp"]
agent = alert["agent"]["name"]
rule_id = alert["rule"]["id"]
severity = alert["rule"]["level"]
description = alert["rule"]["description"]
source_ip = alert["source"]["ip"]

# Display the alert information
print("===== LOGSENTINEL AI =====")
print("Security Alert Detected!")
print("--------------------------")

print("Timestamp:", timestamp)
print("Agent:", agent)
print("Rule ID:", rule_id)
print("Severity:", severity)
print("Description:", description)
print("Source IP:", source_ip)
