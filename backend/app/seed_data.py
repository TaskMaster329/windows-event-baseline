"""Event Analyzer seed: Linux (LEBA) + Windows (WEBA) in one database.

Linux: OS profiles + SIEM correlation rules for OAC.
Windows: host profiles + Event ID catalog from WEBA.
"""

from __future__ import annotations

from app import windows_seed_data as _win

LINUX_PROFILES = [
    ("ubuntu", "Ubuntu", "Хост на Ubuntu. Оценка ОАЦ §3.1 идёт по привязанным правилам SIEM из ClickHouse."),
    ("debian", "Debian", "Хост на Debian. Оценка ОАЦ §3.1 идёт по привязанным правилам SIEM из ClickHouse."),
    ("astra", "Astra Linux", "Хост на Astra Linux. Оценка ОАЦ §3.1 идёт по привязанным правилам SIEM из ClickHouse."),
    ("redos", "РЕД ОС", "Хост на РЕД ОС. Оценка ОАЦ §3.1 идёт по привязанным правилам SIEM из ClickHouse."),
    ("rhel", "RHEL / Rocky", "Хост на RHEL, Rocky или Alma. Оценка ОАЦ §3.1 идёт по привязанным правилам SIEM из ClickHouse."),
    ("alt", "ALT Linux", "Хост на ALT Linux. Оценка ОАЦ §3.1 идёт по привязанным правилам SIEM из ClickHouse."),
]

# (code, name, description, platform)
PROFILES = [(code, name, desc, "linux") for code, name, desc in LINUX_PROFILES] + [
    (code, name, desc, "windows") for code, name, desc in _win.PROFILES
]

# Linux mode uses SIEM rules; Windows mode uses Event ID catalog.
EVENTS: list[dict] = [{**item, "platform": "windows"} for item in _win.EVENTS]

MITRE = list(_win.MITRE) + [
    ("T1059.004", "Unix Shell", "Execution", "Выполнение через Unix shell.", "Смотреть правила SIEM по запуску shell и скриптов.", "https://attack.mitre.org/techniques/T1059/004/"),
    ("T1548.001", "Setuid and Setgid", "Privilege Escalation", "Повышение привилегий через SUID/SGID.", "Смотреть правила по изменению capabilities и SUID/SGID.", "https://attack.mitre.org/techniques/T1548/001/"),
    ("T1136.001", "Local Account", "Persistence", "Создание локальной учётной записи.", "Смотреть правила по useradd/userdel и смене групп.", "https://attack.mitre.org/techniques/T1136/001/"),
    ("T1098", "Account Manipulation", "Persistence", "Изменение учётных записей и доступа.", "Смотреть правила по sudoers, SSH authorized_keys, группам.", "https://attack.mitre.org/techniques/T1098/"),
    ("T1070.002", "Clear Linux or Mac System Logs", "Defense Evasion", "Очистка системных журналов Linux.", "Смотреть правила по truncate/delete journal и history.", "https://attack.mitre.org/techniques/T1070/002/"),
    ("T1562.004", "Disable or Modify System Firewall", "Defense Evasion", "Отключение или изменение МСЭ.", "Смотреть правила по firewall/nftables/iptables.", "https://attack.mitre.org/techniques/T1562/004/"),
    ("T1053.003", "Cron", "Persistence, Execution", "Задания cron.", "Смотреть правила по изменению crontab.", "https://attack.mitre.org/techniques/T1053/003/"),
    ("T1543.002", "Systemd Service", "Persistence, Privilege Escalation", "Закрепление через systemd.", "Смотреть правила по созданию/изменению unit-файлов.", "https://attack.mitre.org/techniques/T1543/002/"),
    ("T1110", "Brute Force", "Credential Access", "Подбор учётных данных.", "Смотреть правила по failed SSH/login и password spraying.", "https://attack.mitre.org/techniques/T1110/"),
    ("T1046", "Network Service Discovery", "Discovery", "Разведка сетевых служб.", "Смотреть правила по port scan / service discovery.", "https://attack.mitre.org/techniques/T1046/"),
]
