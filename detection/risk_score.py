
def calculate_risk_score(events):

    total_score = 0
    findings = []

    for event in events:

        category = event.get("category")

        if not category:
            continue

        score = event.get("score", 0)
        severity = event.get("severity", "UNKNOWN")

        total_score += score

        findings.append({
            "category": category,
            "score": score,
            "severity": severity
        })

    # Keep the score between 0 and 100
    total_score = min(total_score, 100)

    if total_score >= 80:
        risk_level = "CRITICAL"

    elif total_score >= 50:
        risk_level = "HIGH"

    elif total_score >= 20:
        risk_level = "MEDIUM"

    else:
        risk_level = "LOW"

    return {
        "risk_score": total_score,
        "risk_level": risk_level,
        "findings": findings
    }
