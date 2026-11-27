import json
import threading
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

    with _lock:
        with open(EVENT_LOG, "a", encoding="utf-8") as file:
            file.write(json.dumps(event) + "\n")

        save_event(event)

    # Automatic threat detection
    if event_type != "THREAT_DETECTED":
        from detection.detector import analyze_event
        analyze_event(event)

    return event