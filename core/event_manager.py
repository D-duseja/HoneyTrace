
import json
import threading
from pathlib import Path
from datetime import datetime, timezone

from config import EVENT_LOG
from core.storage import save_event

_lock = threading.Lock()


def log_event(event_type, **details):

    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": event_type,
        **details
    }

    # 1. Save to JSONL
    try:
        log_path = Path(EVENT_LOG)
        log_path.parent.mkdir(parents=True, exist_ok=True)

        with _lock:
            with open(log_path, "a", encoding="utf-8") as file:
                file.write(
                    json.dumps(event, default=str) + "\n"
                )
                file.flush()

        print(f"[JSONL] Event saved: {event_type}")

    except Exception as error:
        print(f"[JSONL ERROR] {error}")
        raise

    # 2. Save independently to SQLite
    try:
        save_event(event)
        print(f"[SQLITE] Event saved: {event_type}")

    except Exception as error:
        print(f"[SQLITE ERROR] {error}")

    # 3. Automatic threat detection
    if event_type != "THREAT_DETECTED":

        try:
            from detection.detector import analyze_event
            analyze_event(event)

        except Exception as error:
            print(f"[DETECTION ERROR] {error}")

    return event
