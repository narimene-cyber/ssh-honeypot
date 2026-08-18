import json
import logging
from datetime import datetime, timezone

honeypot_logger = logging.getLogger("honeypot")
honeypot_logger.setLevel(logging.INFO)

handler = logging.FileHandler("honeypot_events.log")
formatter = logging.Formatter("%(message)s")
handler.setFormatter(formatter)
honeypot_logger.addHandler(handler)


def log_auth_attempt(session_id, ip, port, username, password, accepted=False):
    event = {
        "event": "auth_attempt",
        "session_id": session_id,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "src_ip": ip,
        "src_port": port,
        "username": username,
        "password": password,
        "accepted": accepted,
    }
    honeypot_logger.info(json.dumps(event))
    print(
        f"[AUTH] session={session_id[:8]} {ip}:{port} tried {username}:{password}")


def log_command(session_id, ip, port, command):
    event = {
        "event": "command",
        "session_id": session_id,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "src_ip": ip,
        "src_port": port,
        "command": command,
    }
    honeypot_logger.info(json.dumps(event))
    print(f"[CMD] session={session_id[:8]} {ip}:{port} ran: {command}")


def log_bruteforce_alert(ip, attempt_count, window_seconds):
    event = {
        "event": "bruteforce_alert",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "src_ip": ip,
        "attempt_count": attempt_count,
        "window_seconds": window_seconds,
    }
    honeypot_logger.info(json.dumps(event))
    print(
        f"[ALERT] {ip} exceeded {attempt_count} attempts in {window_seconds}s")
