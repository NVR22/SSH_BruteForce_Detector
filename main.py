from log_parser import parse_auth_log
from detector import detect_bruteforce
from reporter import print_report, save_report


def main():

    filepath = "samples/auth.log"

    events = parse_auth_log(filepath)

    if not events:
        print("[!] Нет событий для анализа.")
        return

    alerts = detect_bruteforce(
        events,
        threshold=5,
        time_window=60
    )

    print_report(events, alerts)
    save_report(events, alerts)


if __name__ == "__main__":
    main()
