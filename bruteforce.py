import threading
from datetime import datetime, timezone
from logger import log_bruteforce_alert

FLAG_THRESHOLD = 5          # number of attempts from one IP
WINDOW_SECONDS = 60         # within this many seconds

_lock = threading.Lock()
_attempts_by_ip = {}  # ip -> list of datetime objects


def track_attempt(ip):
    now = datetime.now(timezone.utc)

    with _lock:
        timestamps = _attempts_by_ip.setdefault(ip, [])
        timestamps.append(now)

        # drop timestamps older than the window so this stays a
        # rolling count, not a lifetime total
        cutoff = now.timestamp() - WINDOW_SECONDS
        timestamps[:] = [t for t in timestamps if t.timestamp() >= cutoff]

        if len(timestamps) == FLAG_THRESHOLD:
            # only fire once right when it crosses the threshold,
            # not on every attempt after
            log_bruteforce_alert(ip=ip, attempt_count=len(
                timestamps), window_seconds=WINDOW_SECONDS)
