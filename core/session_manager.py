import uuid
import time

from core.event_manager import log_event


class SessionManager:

    def __init__(self, source_ip, source_port, service):
        self.session_id = str(uuid.uuid4())
        self.source_ip = source_ip
        self.source_port = source_port
        self.service = service
        self.start_time = time.time()
        self.command_count = 0

        log_event(
            "SESSION_STARTED",
            session_id=self.session_id,
            source_ip=self.source_ip,
            source_port=self.source_port,
            service=self.service
        )

    def record_command(self, command):

        self.command_count += 1

        log_event(
            "COMMAND",
            session_id=self.session_id,
            source_ip=self.source_ip,
            service=self.service,
            command=command,
            command_number=self.command_count
        )

    def end_session(self):

        duration = round(time.time() - self.start_time, 2)

        log_event(
            "SESSION_ENDED",
            session_id=self.session_id,
            source_ip=self.source_ip,
            service=self.service,
            command_count=self.command_count,
            duration_seconds=duration
        )