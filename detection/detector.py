from detection.classifier import classify_event
from detection.risk_score import calculate_risk_score

from core.event_manager import log_event


def analyze_event(event):

    classification = classify_event(event)

    if classification is None:
        return None

    finding = {
        **event,
        **classification
    }

    log_event(
        "THREAT_DETECTED",
        session_id=event.get("session_id"),
        source_ip=event.get("source_ip"),
        category=classification["category"],
        severity=classification["severity"],
        score=classification["score"],
        reason=classification["reason"]
    )

    return finding


def analyze_session(events):

    findings = []

    for event in events:

        result = analyze_event(event)

        if result:
            findings.append(result)

    risk = calculate_risk_score(findings)

    return {
        "total_events": len(events),
        "detected_threats": len(findings),
        "risk": risk,
        "findings": findings
    }