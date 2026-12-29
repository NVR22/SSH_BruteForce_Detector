
from datetime import datetime, timedelta
from collections import defaultdict


def detect_bruteforce(events, threshold=5, time_window=60):

    ip_events = defaultdict(list)

    # Группируем неудачные попытки по IP
    for event in events:

        if event["event"] == "failed_login":

            timestamp = datetime.strptime(
                event["timestamp"],
                "%b %d %H:%M:%S"
            )

            ip_events[event["ip"]].append(timestamp)

    alerts = []

    # Анализируем каждый IP
    for ip, timestamps in ip_events.items():

        timestamps.sort()

        left = 0
        max_attempts = 0

        for right in range(len(timestamps)):

            while (
                timestamps[right] - timestamps[left]
                > timedelta(seconds=time_window)
            ):
                left += 1

            attempts = right - left + 1

            max_attempts = max(max_attempts, attempts)

        # Формируем предупреждение
        if max_attempts >= threshold:

            alerts.append({
                "ip": ip,
                "attempts": max_attempts,
                "time_window": time_window,
                "level": "HIGH"
            })

    return alerts
