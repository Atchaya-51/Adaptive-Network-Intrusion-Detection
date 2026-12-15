def recommend_solution(row):
    if row["Prediction"] == "Normal":
        return "No action needed. Continue routine monitoring."
    category = str(row.get("Threat Category", ""))
    if "DDoS-like" in category:
        return "Review aggregate traffic trends and service availability with the network administrator; validate using additional authorized logs."
    if "Port-scan" in category:
        return "Review exposed services and access rules in an authorized lab; verify whether the activity is expected."
    if "connection failures" in category:
        return "Review authentication and connection logs; check whether repeated failures are expected."
    if "high connection rate" in category:
        return "Compare traffic trends with normal baseline activity and ask an administrator to investigate."
    return "Raise an alert, review related logs, and ask an administrator to investigate."
