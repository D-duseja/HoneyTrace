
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


# HELPER: PARSE EVENT DETAILS

def parse_details(raw_details):

    try:
        details = json.loads(raw_details)
    except (json.JSONDecodeError, TypeError):
        try:
            details = ast.literal_eval(raw_details)
        except (ValueError, SyntaxError, TypeError):
            details = {}

    return details if isinstance(details, dict) else {}


# HOME

@app.get("/")
def dashboard_home():
    return FileResponse(BASE_DIR / "templates" / "index.html")


# OVERVIEW STATISTICS

@app.get("/api/overview")
def get_overview():

    with get_connection() as connection:

        total_events = connection.execute(
            "SELECT COUNT(*) FROM events"
        ).fetchone()[0]

        total_sessions = connection.execute(
            "SELECT COUNT(DISTINCT session_id) FROM events "
            "WHERE session_id IS NOT NULL"
        ).fetchone()[0]

        total_threats = connection.execute(
            "SELECT COUNT(*) FROM events "
            "WHERE event_type = 'THREAT_DETECTED'"
        ).fetchone()[0]

        unique_ips = connection.execute(
            "SELECT COUNT(DISTINCT source_ip) FROM events "
            "WHERE source_ip IS NOT NULL"
        ).fetchone()[0]

    return {
        "total_events": total_events,
        "total_sessions": total_sessions,
        "total_threats": total_threats,
        "unique_ips": unique_ips
    }


# RECENT EVENTS

@app.get("/api/events")
def get_events(limit: int = 50):

    limit = max(1, min(limit, 200))

    with get_connection() as connection:

        cursor = connection.execute(
            "SELECT * FROM events ORDER BY id DESC LIMIT ?",
            (limit,)
        )

        events = [dict(row) for row in cursor.fetchall()]

    return {"events": events}


# THREAT INTELLIGENCE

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
            details = parse_details(threat.get("details"))

            threat["category"] = details.get("category", "UNKNOWN")
            threat["severity"] = details.get("severity", "UNKNOWN")
            threat["score"] = details.get("score", 0)
            threat["reason"] = details.get(
                "reason", "No reason available"
            )

            threats.append(threat)

    return {"threats": threats}


# ==========================================
# ATTACK ANALYTICS
# ==========================================

# 1. ATTACK TRENDS

@app.get("/api/analytics/trends")
def get_attack_trends(
    period: str = Query("7d", pattern="^(7d|30d|all)$")
):

    today = datetime.now(timezone.utc).date()

    with get_connection() as connection:

        if period == "all":

            rows = connection.execute(
                """
                SELECT
                    SUBSTR(timestamp, 1, 10) AS attack_date,
                    COUNT(*) AS total
                FROM events
                WHERE event_type = 'THREAT_DETECTED'
                GROUP BY attack_date
                ORDER BY attack_date ASC
                """
            ).fetchall()

            trends = [
                {
                    "date": row["attack_date"],
                    "count": row["total"]
                }
                for row in rows
            ]

        else:

            days = 7 if period == "7d" else 30
            start_date = today - timedelta(days=days - 1)

            start_timestamp = (
                datetime.combine(
                    start_date,
                    datetime.min.time(),
                    tzinfo=timezone.utc
                ).isoformat()
            )

            rows = connection.execute(
                """
                SELECT
                    SUBSTR(timestamp, 1, 10) AS attack_date,
                    COUNT(*) AS total
                FROM events
                WHERE event_type = 'THREAT_DETECTED'
                AND timestamp >= ?
                GROUP BY attack_date
                ORDER BY attack_date ASC
                """,
                (start_timestamp,)
            ).fetchall()

            daily_counts = {
                row["attack_date"]: row["total"]
                for row in rows
            }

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
        "total_attacks": sum(item["count"] for item in trends),
        "trends": trends
    }


# 2. ATTACK CATEGORY DISTRIBUTION

@app.get("/api/analytics/categories")
def get_attack_categories():

    category_counts = {}

    with get_connection() as connection:

        rows = connection.execute(
            """
            SELECT details
            FROM events
            WHERE event_type = 'THREAT_DETECTED'
            """
        ).fetchall()

        for row in rows:

            details = parse_details(row["details"])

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


# 3. SEVERITY DISTRIBUTION

@app.get("/api/analytics/severity")
def get_severity_distribution():

    severity_levels = [
        "LOW",
        "MEDIUM",
        "HIGH",
        "CRITICAL"
    ]

    severity_counts = {
        level: 0 for level in severity_levels
    }

    with get_connection() as connection:

        rows = connection.execute(
            """
            SELECT details
            FROM events
            WHERE event_type = 'THREAT_DETECTED'
            """
        ).fetchall()

        for row in rows:

            details = parse_details(row["details"])

            severity = str(
                details.get("severity") or "UNKNOWN"
            ).upper()

            if severity not in severity_counts:
                severity_counts[severity] = 0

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


# HEALTH CHECK

@app.get("/health")
def health():
    return {"status": "Dashboard API running"}
