import uuid
import paramiko
import threading
from logger import log_auth_attempt
from bruteforce import track_attempt

MAX_ATTEMPTS_BEFORE_SUCCESS = 3


class HoneypotServer(paramiko.ServerInterface):

    def __init__(self, client_ip, client_port):
        self.client_ip = client_ip
        self.client_port = client_port
        self.session_id = str(uuid.uuid4())
        self.event = threading.Event()
        self.attempt_count = 0

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def get_allowed_auths(self, username):
        return "password"

    def check_auth_password(self, username, password):
        self.attempt_count += 1

        # cross-session brute-force tracking, independent of whether
        # this particular attempt succeeds or fails
        track_attempt(self.client_ip)

        accepted = self.attempt_count >= MAX_ATTEMPTS_BEFORE_SUCCESS

        log_auth_attempt(
            session_id=self.session_id,
            ip=self.client_ip,
            port=self.client_port,
            username=username,
            password=password,
            accepted=accepted,
        )

        if accepted:
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def check_channel_pty_request(self, channel, term, width, height,
                                  pixelwidth, pixelheight, modes):
        return True

    def check_channel_shell_request(self, channel):
        self.event.set()
        return True
