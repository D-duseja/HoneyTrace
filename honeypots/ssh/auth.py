import paramiko

from core.event_manager import log_event


class HoneyTraceAuth(paramiko.ServerInterface):

    def __init__(self, session):
        self.session = session

    def check_auth_password(self, username, password):

        log_event(
            "AUTH_ATTEMPT",
            session_id=self.session.session_id,
            source_ip=self.session.source_ip,
            service="ssh",
            username=username,
            accepted=True
        )

        return paramiko.AUTH_SUCCESSFUL

    def get_allowed_auths(self, username):
        return "password"

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED

        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_shell_request(self, channel):
        return True

    def check_channel_pty_request(
        self, channel, term, width, height,
        pixelwidth, pixelheight, modes
    ):
        return True