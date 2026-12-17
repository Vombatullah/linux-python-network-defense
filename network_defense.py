import argparse
import re
import subprocess
from collections import Counter
from pathlib import Path

# Регулярка для поиска IPv4 в строках с неудачными попытками входа / сетевыми алертами
FAILED_PATTERN = re.compile(
    r"(?:Failed password|Invalid user|authentication failure|DROP|SCAN).*?(\d{1,3}(?:\.\d{1,3}){3})",
    re.IGNORECASE,
)


def is_valid_ipv4(ip: str) -> bool:
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    return all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)


def analyze_log(log_path: Path, threshold: int) -> dict[str, int]:
    if not log_path.exists():
        raise FileNotFoundError(f"Файл лога не найден: {log_path}")

    ip_counts: Counter[str] = Counter()

    with log_path.open("r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            match = FAILED_PATTERN.search(line)
            if match:
                ip = match.group(1)
                if is_valid_ipv4(ip):
                    ip_counts[ip] += 1

    # Возвращаем только тех, кто превысил порог
    return {ip: count for ip, count in ip_counts.items() if count >= threshold}


def block_ip_ufw(ip: str, dry_run: bool = True) -> None:
    cmd = ["sudo", "ufw", "deny", "from", ip, "to", "any"]
    if dry_run:
        print(f"[DRY-RUN] Выполнилась бы команда: {' '.join(cmd)}")
        return

    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode == 0:
        print(f"[OK] IP {ip} заблокирован через ufw.")
    else:
        print(f"[ERR] Не удалось заблокировать {ip}: {result.stderr.strip()}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Анализ сетевых угроз по логам и базовая блокировка IP в Linux"
    )
    parser.add_argument(
        "logfile",
        type=Path,
        help="Путь к лог-файлу (например, /var/log/auth.log или тестовый sample.log)",
    )
    parser.add_argument(
        "--threshold",
        type=int,
        default=5,
        help="Порог срабатываний с одного IP (по умолчанию: 5)",
    )
    parser.add_argument(
        "--block",
        action="store_true",
        help="Реально заблокировать найденные IP через ufw (без этого флага идёт dry-run)",
    )

    args = parser.parse_args()
    threats = analyze_log(args.logfile, args.threshold)

    if not threats:
        print("Подозрительной активности выше заданного порога не обнаружено.")
        return

    print(f"Обнаружены источники угроз (порог >= {args.threshold}):")
    for ip, count in sorted(threats.items(), key=lambda x: x[1], reverse=True):
        print(f"  - {ip}: {count} событий")
        if args.block:
            block_ip_ufw(ip, dry_run=False)
        else:
            block_ip_ufw(ip, dry_run=True)


if __name__ == "__main__":
    main()