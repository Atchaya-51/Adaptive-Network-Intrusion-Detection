from datetime import datetime

def simulate_response(row):
    """Safe text-only incident response simulation; performs no network changes."""
    category = str(row.get("Threat Category", "Unknown pattern"))
    severity = str(row.get("Severity", "Unknown"))
    if "DDoS" in category:
        steps = [
            "Create an incident-review alert for the administrator.",
            "Request review of aggregate traffic trends and service availability.",
            "Request verification against additional authorized logs and provider monitoring."
        ]
    elif "Port-scan" in category:
        steps = [
            "Create an incident-review alert.",
            "Request an authorized review of exposed services and access policies.",
            "Verify whether the observed activity is expected."
        ]
    elif "connection failures" in category:
        steps = [
            "Create an incident-review alert.",
            "Request review of authentication and connection-failure logs.",
            "Verify whether the failures have a legitimate explanation."
        ]
    else:
        steps = [
            "Create an incident-review alert.",
            "Request comparison with normal traffic baselines.",
            "Verify the prediction using additional authorized evidence."
        ]
    return {
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "record_prediction": str(row.get("Prediction", "Unknown")),
        "threat_category": category,
        "severity": severity,
        "risk_score": str(row.get("Risk Score", "Not available")),
        "simulated_steps": steps,
        "verification": "A human administrator must validate the finding before operational action.",
        "real_world_changes": "None. No IP blocking, firewall changes, or network-device changes are performed."
    }
