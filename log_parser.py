
import re
import ipaddress


def parse_auth_log(filepath):
    """
    Анализирует auth.log и извлекает SSH-события.
    """

    patterns = {
        "failed_login": re.compile(
            r"Failed password for (?:invalid user )?(\S+) "
            r"from (\S+)"
        ),

        "successful_login": re.compile(
            r"Accepted password for (\S+) from (\S+)"
        ),

        "invalid_user": re.compile(
            r"Invalid user (\S+) from (\S+)"
        )
    }

    events = []

    try:
        with open(filepath, "r", encoding="utf-8") as file:

            for line in file:

                event_type = None
                match = None

                for name, pattern in patterns.items():

                    match = pattern.search(line)

                    if match:
                        event_type = name
                        break

                if not match:
                    continue

                username = match.group(1)
                ip_address = match.group(2)

                # Проверяем корректность IP
                try:
                    ipaddress.IPv4Address(ip_address)
                except ipaddress.AddressValueError:
                    continue

                # Извлекаем дату и время
                timestamp = " ".join(line.split()[:3])

                events.append({
                    "timestamp": timestamp,
                    "username": username,
                    "ip": ip_address,
                    "event": event_type
                })

    except FileNotFoundError:
        print(f"[!] Файл не найден: {filepath}")
        return []

    return events
