
from fastapi import FastAPI
from pydantic import BaseModel
from backend.database import save_alert, get_all_alerts
from backend.wazuh_connector import normalize_wazuh_alert

app = FastAPI(title="LogSentinel AI")

# Locate the storage file



# Define security alert structure
class SecurityAlert(BaseModel):
    timestamp: str
    agent: str
    rule_id: str
    severity: int
    description: str
    source_ip: str


# Threat classification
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
        return "INVALID"


# Homepage
@app.get("/")
def home():
    return {
        "message": "Welcome to LogSentinel AI Backend",
        "status": "Running"
    }


# Health check
@app.get("/health")
def health():
    return {"status": "Healthy"}


# Receive, analyse and store alerts
@app.post("/alerts")
def receive_alert(alert: SecurityAlert):

    threat_level = classify_severity(alert.severity)

    alert_data = alert.model_dump()
    alert_data["threat_classification"] = threat_level

    # Save alert in SQLite
    save_alert(alert_data)

    return {
        "message": "Alert analysed and stored successfully",
        "alert_details": alert_data
    }

# Retrieve all stored alerts
@app.get("/alerts")
def get_alerts():

    alerts = get_all_alerts()

    return {
        "total_alerts": len(alerts),
        "alerts": alerts
    }
    # Get alert statistics
# Get alert statistics from SQLite
@app.get("/stats")
def get_stats():

    alerts = get_all_alerts()

    stats = {
        "total_alerts": len(alerts),
        "low": 0,
        "medium": 0,
        "high": 0,
        "critical": 0
    }

    for alert in alerts:
        classification = alert["threat_classification"].lower()

        if classification in stats:
            stats[classification] += 1

    return stats