from detection.rules import (
    DETECTION_RULES,
    HTTP_SUSPICIOUS_PATHS,
    DATABASE_SUSPICIOUS_KEYWORDS
)


def classify_event(event):

    event_type = event.get("event_type", "")
    command = event.get("command", "").strip()
    endpoint = event.get("endpoint", "").lower()
    query = event.get("query", "").upper()

    if event_type == "COMMAND":

        command_name = command.split()[0] if command else ""

        for category, rule in DETECTION_RULES.items():

            if command_name in rule["commands"]:
                return {
                    "category": category,
                    "severity": rule["severity"],
                    "score": rule["score"],
                    "reason": f"Suspicious command: {command}"
                }

    if event_type == "HTTP_REQUEST":

        for path in HTTP_SUSPICIOUS_PATHS:

            if path in endpoint:
                return {
                    "category": "HTTP_PROBING",
                    "severity": "MEDIUM",
                    "score": 20,
                    "reason": f"Suspicious endpoint: {endpoint}"
                }

    if event_type in ("DB_QUERY", "DATABASE_QUERY"):

        for keyword in DATABASE_SUSPICIOUS_KEYWORDS:

            if keyword in query:
                return {
                    "category": "DATABASE_PROBING",
                    "severity": "HIGH",
                    "score": 40,
                    "reason": f"Suspicious database keyword: {keyword}"
                }

    return None