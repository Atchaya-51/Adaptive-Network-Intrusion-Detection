def assess_severity(dataframe):
    data = dataframe.copy()
    scores, levels = [], []
    for _, row in data.iterrows():
        if row["Prediction"] == "Normal":
            score, level = 0, "Low"
        else:
            score = float(row.get("Suspicious Probability", 50))
            category = str(row.get("Threat Category", ""))
            # Small transparent rule-based adjustment; this is an educational risk indicator.
            if "DDoS-like" in category:
                score += 5
            elif "Port-scan" in category or "connection failures" in category:
                score += 3
            score = min(100, max(0, round(score)))
            if score >= 85:
                level = "Critical"
            elif score >= 65:
                level = "High"
            elif score >= 40:
                level = "Medium"
            else:
                level = "Low"
        scores.append(score)
        levels.append(level)
    data["Risk Score"] = scores
    data["Severity"] = levels
    return data
