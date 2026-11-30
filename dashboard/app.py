
from fastapi import FastAPI, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pathlib import Path
from datetime import datetime, timedelta, timezone
import json
import ast

from core.storage import get_connection


app = FastAPI(title="HoneyTrace Dashboard")

BASE_DIR = Path(__file__).resolve().parent


# ==========================================
# STATIC FILES
# ==========================================

app.mount(
    "/static",
    StaticFiles(directory=BASE_DIR / "static"),
    name="static"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


# ==========================================
# HELPER FUNCTIONS
# ==========================================

def parse_details(raw_details):

    try:
        details = json.loads(raw_details)

    except (json.JSONDecodeError, TypeError):
        try:
            details = ast.literal_eval(raw_details)

        except (ValueError, SyntaxError, TypeError):
            details = {}

    return details if isinstance(details, dict) else {}


def is_database_event(event):

    event_type = str(event.get("event_type") or "").upper()
    service = str(event.get("service") or "").lower()

    return (
        event_type.startswith("DB_")
        or event_type.startswith("DATABASE_")
        or "database" in service
    )


def is_suspicious_database_event(event):

    event_type = str(event.get("event_type") or "").upper()

    suspicious_keywords = (
        "AUTH_FAILED",
        "AUTH_FAILURE",
        "LOGIN_FAILED",
        "BRUTE_FORCE",
        "SQL_INJECTION",
        "UNAUTHORIZED",
        "MALICIOUS",
        "ATTACK",
        "SUSPICIOUS"
    )

    return any(
        keyword in event_type
        for keyword in suspicious_keywords
    )


# ==========================================
# HOME
# ==========================================

@app.get("/")
def dashboard_home():

    return FileResponse(
        BASE_DIR / "templates" / "index.html"
    )


# ==========================================
# OVERVIEW STATISTICS
# ==========================================

@app.get("/api/overview")
def get_overview():

    with get_connection() as connection:

        total_events = connection.execute(
            "SELECT COUNT(*) FROM events"
        ).fetchone()[0]

        total_sessions = connection.execute(
            """
            SELECT COUNT(DISTINCT session_id)
            FROM events
            WHERE session_id IS NOT NULL
            """
        ).fetchone()[0]

        unique_ips = connection.execute(
            """
            SELECT COUNT(DISTINCT source_ip)
            FROM events
            WHERE source_ip IS NOT NULL
            """
        ).fetchone()[0]

        total_threats = connection.execute(
            """
            SELECT COUNT(*)
            FROM events
            WHERE event_type = 'THREAT_DETECTED'
            """
        ).fetchone()[0]

        database_events = connection.execute(
            """
            SELECT *
            FROM events
            ORDER BY id DESC
            """
        ).fetchall()

        database_threats = sum(
            1 for row in database_events
            if is_database_event(dict(row))
            and is_suspicious_database_event(dict(row))
        )

    return {
        "total_events": total_events,
        "total_sessions": total_sessions,
        "total_threats": total_threats + database_threats,
        "unique_ips": unique_ips
    }


# ==========================================
# RECENT EVENTS
# ==========================================

@app.get("/api/events")
def get_events(limit: int = 50):

    limit = max(1, min(limit, 200))

    with get_connection() as connection:

        cursor = connection.execute(
            """
            SELECT *
            FROM events
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,)
        )

        events = [dict(row) for row in cursor.fetchall()]

    return {"events": events}


# ==========================================
# DATABASE DECOY EVENTS
# ==========================================

@app.get("/api/database-events")
def get_database_events(limit: int = 50):

    limit = max(1, min(limit, 200))

    with get_connection() as connection:

        cursor = connection.execute(
            """
            SELECT *
            FROM events
            ORDER BY id DESC
            """
        )

        all_events = [
            dict(row)
            for row in cursor.fetchall()
        ]

    database_events = [
        event for event in all_events
        if is_database_event(event)
    ]

    database_events.sort(
        key=lambda event: event.get("id") or 0,
        reverse=True
    )

    database_events = database_events[:limit]

    return {
        "total": len(database_events),
        "events": database_events
    }


# ==========================================
# THREAT INTELLIGENCE
# ==========================================

@app.get("/api/threats")
def get_threats():

    with get_connection() as connection:

        cursor = connection.execute(
            """
            SELECT *
            FROM events
            WHERE event_type = 'THREAT_DETECTED'
            ORDER BY id DESC
            LIMIT 100
            """
        )

        threats = []

        for row in cursor.fetchall():

            threat = dict(row)

            details = parse_details(
                threat.get("details")
            )

            threat["category"] = details.get(
                "category", "UNKNOWN"
            )

            threat["severity"] = details.get(
                "severity", "UNKNOWN"
            )

            threat["score"] = details.get(
                "score", 0
            )

            threat["reason"] = details.get(
                "reason", "No reason available"
            )

            threats.append(threat)

        # Include suspicious database events

        db_cursor = connection.execute(
            """
            SELECT *
            FROM events
            ORDER BY id DESC
            """
        )

        for row in db_cursor.fetchall():

            event = dict(row)

            if not is_database_event(event):
                continue

            if not is_suspicious_database_event(event):
                continue

            details = parse_details(
                event.get("details")
            )

            event["category"] = "DATABASE ATTACK"

            event["severity"] = details.get(
                "severity", "HIGH"
            )

            event["score"] = details.get(
                "score", 75
            )

            event["reason"] = details.get(
                "reason",
                event.get("event_type")
            )

            threats.append(event)

    threats.sort(
        key=lambda item: item.get("id") or 0,
        reverse=True
    )

    return {
        "threats": threats[:100]
    }


# ==========================================
# ATTACK ANALYTICS
# ==========================================

# 1. ATTACK TRENDS

@app.get("/api/analytics/trends")
def get_attack_trends(
    period: str = Query(
        "7d",
        pattern="^(7d|30d|all)$"
    )
):

    today = datetime.now(timezone.utc).date()

    with get_connection() as connection:

        rows = connection.execute(
            """
            SELECT *
            FROM events
            ORDER BY id DESC
            """
        ).fetchall()

    attack_events = []

    for row in rows:

        event = dict(row)

        is_threat = (
            event.get("event_type") == "THREAT_DETECTED"
        )

        is_db_threat = (
            is_database_event(event)
            and is_suspicious_database_event(event)
        )

        if is_threat or is_db_threat:
            attack_events.append(event)

    daily_counts = {}

    if period == "all":

        for event in attack_events:

            date = str(
                event.get("timestamp") or ""
            )[:10]

            if date:
                daily_counts[date] = (
                    daily_counts.get(date, 0) + 1
                )

        trends = [
            {
                "date": date,
                "count": count
            }
            for date, count in sorted(daily_counts.items())
        ]

    else:

        days = 7 if period == "7d" else 30

        start_date = today - timedelta(days=days - 1)

        for event in attack_events:

            date = str(
                event.get("timestamp") or ""
            )[:10]

            try:
                event_date = datetime.strptime(
                    date, "%Y-%m-%d"
                ).date()

            except ValueError:
                continue

            if start_date <= event_date <= today:

                daily_counts[date] = (
                    daily_counts.get(date, 0) + 1
                )

        trends = []

        for i in range(days):

            current_date = (
                start_date + timedelta(days=i)
            ).isoformat()

            trends.append({
                "date": current_date,
                "count": daily_counts.get(current_date, 0)
            })

    return {
        "period": period,
        "total_attacks": sum(
            item["count"] for item in trends
        ),
        "trends": trends
    }


# ==========================================
# 2. ATTACK CATEGORY DISTRIBUTION
# ==========================================

@app.get("/api/analytics/categories")
def get_attack_categories():

    category_counts = {}

    with get_connection() as connection:

        rows = connection.execute(
            """
            SELECT *
            FROM events
            ORDER BY id DESC
            """
        ).fetchall()

    for row in rows:

        event = dict(row)

        is_threat = (
            event.get("event_type") == "THREAT_DETECTED"
        )

        is_db_threat = (
            is_database_event(event)
            and is_suspicious_database_event(event)
        )

        if not (is_threat or is_db_threat):
            continue

        if is_db_threat:
            category = "DATABASE ATTACK"

        else:
            details = parse_details(
                event.get("details")
            )

            category = str(
                details.get("category") or "UNKNOWN"
            ).upper()

        category_counts[category] = (
            category_counts.get(category, 0) + 1
        )

    categories = [
        {
            "category": category,
            "count": count
        }
        for category, count in sorted(
            category_counts.items(),
            key=lambda item: item[1],
            reverse=True
        )
    ]

    return {
        "total_attacks": sum(category_counts.values()),
        "categories": categories
    }


# ==========================================
# 3. SEVERITY DISTRIBUTION
# ==========================================

@app.get("/api/analytics/severity")
def get_severity_distribution():

    severity_counts = {
        "LOW": 0,
        "MEDIUM": 0,
        "HIGH": 0,
        "CRITICAL": 0
    }

    with get_connection() as connection:

        rows = connection.execute(
            """
            SELECT *
            FROM events
            ORDER BY id DESC
            """
        ).fetchall()

    for row in rows:

        event = dict(row)

        is_threat = (
            event.get("event_type") == "THREAT_DETECTED"
        )

        is_db_threat = (
            is_database_event(event)
            and is_suspicious_database_event(event)
        )

        if not (is_threat or is_db_threat):
            continue

        details = parse_details(
            event.get("details")
        )

        default_severity = (
            "HIGH" if is_db_threat else "UNKNOWN"
        )

        severity = str(
            details.get("severity") or default_severity
        ).upper()

        if severity not in severity_counts:
            continue

        severity_counts[severity] += 1

    distribution = [
        {
            "severity": severity,
            "count": count
        }
        for severity, count in severity_counts.items()
    ]

    return {
        "total_attacks": sum(severity_counts.values()),
        "distribution": distribution
    }


# ==========================================
# HEALTH CHECK
# ==========================================

@app.get("/health")
def health():

    return {
        "status": "Dashboard API running"
    }


# ==========================================
# DATABASE HEALTH
# ==========================================

@app.get("/api/database-health")
def database_health():

    try:

        with get_connection() as connection:

            connection.execute(
                "SELECT 1"
            )

        return {
            "status": "connected",
            "database": "SQLite"
        }

    except Exception as error:

        return {
            "status": "error",
            "message": str(error)
        }



@app.get("/api/database-events")
def get_database_events(limit: int = 100):

    with get_connection() as connection:

        cursor = connection.execute("""
            SELECT *
            FROM events
            WHERE service = 'database'
               OR event_type LIKE 'DB_%'
            ORDER BY id DESC
            LIMIT ?
        """, (limit,))

        return [dict(row) for row in cursor.fetchall()]

