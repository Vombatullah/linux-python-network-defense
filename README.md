# linux-python-network-defense
UFW / iptables: включение фаервола (sudo ufw enable), закрытие лишних портов, политика по умолчанию deny incoming.

sysctl (защита сетевого стека ядра): net.ipv4.tcp_syncookies = 1 (защита от SYN-flood), отключение ip_forward если не нужен роутинг, игнорирование broadcast ICMP.

fail2ban / SSH hardening: запрет входа по паролю (PasswordAuthentication no), отключение root по SSH (PermitRootLogin no), автобан за повторяющиеся ошибки.
