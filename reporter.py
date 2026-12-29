
import json
from datetime import datetime


def print_report(events, alerts):
    """
    Выводит результаты анализа в консоль.
    """

    print("=" * 60)
    print("              SSH BRUTE FORCE DETECTOR")
    print("=" * 60)

    print(f"\nВсего событий: {len(events)}")
    print(f"Обнаружено подозрительных IP: {len(alerts)}")

    if not alerts:
        print("\n[+] Подозрительная активность не обнаружена.")
        return

    print("\n[!] ОБНАРУЖЕНА ПОДОЗРИТЕЛЬНАЯ АКТИВНОСТЬ\n")

    for alert in alerts:

        print(f"IP-адрес: {alert['ip']}")
        print(f"Попыток: {alert['attempts']}")
        print(f"Временное окно: {alert['time_window']} секунд")
        print(f"Уровень: {alert['level']}")
        print("-" * 40)


def save_report(events, alerts, filepath="reports/report.json"):
    """
    Сохраняет результаты анализа в JSON.
    """

    report = {
        "scan_time": datetime.now().isoformat(timespec="seconds"),
        "total_events": len(events),
        "suspicious_ips": len(alerts),
        "alerts": alerts
    }

    try:
        with open(filepath, "w", encoding="utf-8") as file:

            json.dump(
                report,
                file,
                indent=4,
                ensure_ascii=False
            )

        print(f"\n[+] Отчёт сохранён: {filepath}")

    except OSError as error:
        print(f"\n[!] Ошибка сохранения отчёта: {error}")
