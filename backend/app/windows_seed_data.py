"""Curated Windows event catalog.

Event IDs, official names and channels come from Microsoft Learn and the
Sysinternals Sysmon documentation. The catalog is not a complete list of
every Windows event. MITRE technique IDs are attached only where the event
is a documented detection data source for that technique.
"""

from __future__ import annotations

SEC = "Security"
SEC_PROVIDER = "Microsoft-Windows-Security-Auditing"
SYS = "System"
APP = "Application"
PS_OP = "Microsoft-Windows-PowerShell/Operational"
PS_PROVIDER = "Microsoft-Windows-PowerShell"
PS_CLASSIC = "Windows PowerShell"
SYSMON_CH = "Microsoft-Windows-Sysmon/Operational"
SYSMON_PROVIDER = "Microsoft-Windows-Sysmon"

SERVERS = [
    "domain_controller",
    "member_server",
    "file_server",
    "dns_server",
    "dhcp_server",
    "exchange_server",
    "web_server",
    "sql_server",
    "generic_server",
]
ALL = SERVERS + ["workstation"]
DC = ["domain_controller"]
FILE = ["file_server"]
SQL = ["sql_server"]

PROFILES = [
    (
        "domain_controller",
        "Domain Controller",
        "Контроллер домена. К общему серверному набору добавлены Kerberos, NTLM, изменение политик домена, учётные записи компьютеров и операции с объектами каталога.",
    ),
    (
        "member_server",
        "Member Server",
        "Сервер — член домена. Ожидаются вход, процессы, службы, задания, PowerShell и очистка журналов.",
    ),
    (
        "file_server",
        "File Server",
        "Файловый сервер. Дополнительно ожидаются доступ к объектам и сетевым общим ресурсам.",
    ),
    (
        "dns_server",
        "DNS Server",
        "Сервер DNS. Встроенный набор покрывает безопасность Windows-хоста. Специализированные Event ID службы DNS не добавлены, пока для них нет отдельной проверенной карточки: их можно включить вручную.",
    ),
    (
        "dhcp_server",
        "DHCP Server",
        "Сервер DHCP. Встроенный набор покрывает безопасность Windows-хоста. События службы DHCP добавляются вручную после проверки официального идентификатора.",
    ),
    (
        "exchange_server",
        "Exchange Server",
        "Сервер Exchange. Ожидается серверный набор Windows Security, служб и PowerShell. Отдельные Event ID Exchange не включены без карточки Microsoft для конкретного ID.",
    ),
    (
        "web_server",
        "Web Server / IIS",
        "Веб-сервер. Ожидаются вход, создание процессов, установка служб, PowerShell и очистка журналов.",
    ),
    (
        "sql_server",
        "SQL Server",
        "Сервер SQL. К серверному набору добавлен документированный MSSQLSERVER 18456 (неудачный вход) из журнала Application.",
    ),
    (
        "workstation",
        "Windows Workstation",
        "Рабочая станция. Ожидаются вход, процессы, PowerShell, задания, очистка журналов и рекомендуемые события Sysmon.",
    ),
    (
        "generic_server",
        "Generic Windows Server",
        "Универсальный сервер Windows, если роль ещё не уточнена.",
    ),
]


def _security_url(event_id: int) -> str:
    return f"https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-{event_id}"


def ev(
    event_id: int,
    channel: str,
    provider: str,
    name: str,
    description: str,
    category: str,
    subcategory: str,
    severity: str,
    profiles: list[str],
    reason: str,
    impact: str,
    audit: str,
    mitre: str | None = None,
    mandatory: bool = True,
    doc_url: str | None = None,
    source: str | None = None,
):
    if doc_url is None:
        if channel == SEC:
            doc_url = _security_url(event_id)
        else:
            doc_url = "https://learn.microsoft.com/en-us/windows/win32/eventlog/event-logging"
    if source is None:
        source = f"Microsoft Learn, {channel}, {provider}, Event ID {event_id}"
    return {
        "event_id": event_id,
        "channel": channel,
        "provider": provider,
        "name": name,
        "description": description,
        "category": category,
        "subcategory": subcategory,
        "severity": severity,
        "profiles": profiles,
        "mandatory": mandatory,
        "mitre": mitre,
        "inclusion_reason": reason,
        "absence_impact": impact,
        "audit_recommendation": audit,
        "doc_url": doc_url,
        "source": source,
        "source_confidence": "official",
    }


def _s(event_id, name, description, category, subcategory, severity, profiles, reason, impact, audit, mitre=None, mandatory=True):
    return ev(
        event_id,
        SEC,
        SEC_PROVIDER,
        name,
        description,
        category,
        subcategory,
        severity,
        profiles,
        reason,
        impact,
        audit,
        mitre=mitre,
        mandatory=mandatory,
    )


EVENTS = [
    _s(4624, "An account was successfully logged on", "Успешный вход в систему. В XML есть тип входа, но сам идентификатор фиксирует факт успешной аутентификации.", "Authentication", "Logon", "critical", ALL, "Без успешных входов не видно легитимное и нелегитимное использование учётных записей.", "Невозможно отслеживать интерактивные, сетевые и удалённые входы, включая использование учётных данных.", "Включить Advanced Audit Policy: Logon/Logoff → Audit Logon (Success и Failure).", "T1078"),
    _s(4625, "An account failed to log on", "Неуспешная попытка входа.", "Authentication", "Logon", "high", ALL, "Неуспешные входы нужны для выявления подбора пароля и ошибок аутентификации.", "Не видно массовых и точечных неудачных попыток входа.", "Включить Logon/Logoff → Audit Logon (Failure).", "T1110"),
    _s(4634, "An account was logged off", "Завершение сеанса входа.", "Authentication", "Logoff", "medium", ALL, "Выход дополняет картину сеанса, начатого событием 4624.", "Сложнее оценивать длительность и завершение сеансов.", "Включить Logon/Logoff → Audit Logoff."),
    _s(4647, "User initiated logoff", "Пользователь инициировал выход.", "Authentication", "Logoff", "low", ALL, "Отличает инициированный пользователем выход от завершения сеанса.", "Теряется деталь о том, кто инициировал выход.", "Включить Logon/Logoff → Audit Logoff.", mandatory=False),
    _s(4648, "A logon was attempted using explicit credentials", "Попытка входа с явно указанными учётными данными.", "Authentication", "Explicit Credentials", "high", ALL, "Фиксирует сценарии, где процесс предъявляет другие учётные данные, что важно для бокового перемещения.", "Не видно запуска процессов и подключений с явно переданными учётными данными.", "Включить Logon/Logoff → Audit Logon и Account Logon → Audit Other Logon/Logoff Events.", "T1078"),
    _s(4672, "Special privileges assigned to new logon", "Новому входу назначены специальные привилегии.", "Authentication", "Special Logon", "high", ALL, "Показывает привилегированные входы, а не только факт аутентификации.", "Не видно, какие входы получили привилегии администратора.", "Включить Logon/Logoff → Audit Special Logon.", "T1078"),
    _s(4778, "A session was reconnected to a Window Station", "Сеанс снова подключён к Window Station. Характерно для переподключения, в том числе RDP.", "Lateral Movement", "RDP", "medium", ALL, "Помогает видеть переподключение к существующему сеансу.", "Переподключения сеанса, включая RDP, хуже отличимы от обычного входа.", "Включить Logon/Logoff → Audit Other Logon/Logoff Events.", "T1021.001"),
    _s(4779, "A session was disconnected from a Window Station", "Сеанс отключён от Window Station.", "Lateral Movement", "RDP", "low", ALL, "Дополняет 4778 фактом отключения сеанса.", "Не видно отключений сеанса.", "Включить Logon/Logoff → Audit Other Logon/Logoff Events.", "T1021.001", False),
    _s(4825, "A user was denied the access to Remote Desktop", "Пользователю отказано в доступе к Remote Desktop.", "Lateral Movement", "RDP", "medium", SERVERS, "Прямой признак отказа в RDP из-за ограничений учётной записи.", "Не видны отклонённые попытки RDP этого типа.", "Включить Logon/Logoff → Audit Other Logon/Logoff Events.", "T1021.001"),
    _s(4964, "Special groups have been assigned to a new logon", "Входу сопоставлены специальные группы из таблицы Special Groups.", "Authentication", "Special Groups", "medium", ["domain_controller", "member_server", "generic_server"], "Показывает вход члена отслеживаемых привилегированных групп.", "Не видно входов учётных записей из заданных специальных групп.", "Настроить Special Groups и включить соответствующий аудит входа.", mandatory=False),
    _s(4649, "A replay attack was detected", "Обнаружена попытка повторного использования учётных данных Kerberos.", "Authentication", "Kerberos", "high", DC, "Редкое, но значимое событие подсистемы Kerberos на контроллере домена.", "Не фиксируется обнаруженная контроллером попытка replay.", "Включить Account Logon → Audit Kerberos Authentication Service.", mandatory=True),
    _s(4768, "A Kerberos authentication ticket (TGT) was requested", "Запрошен билет Kerberos TGT.", "Authentication", "Kerberos", "critical", DC, "На контроллере домена это основной источник запросов TGT.", "Не видно запросов TGT, в том числе аномалий предварительной аутентификации.", "Включить Account Logon → Audit Kerberos Authentication Service (Success и Failure).", "T1558"),
    _s(4769, "A Kerberos service ticket was requested", "Запрошен сервисный билет Kerberos. Тип шифрования, указывающий на Kerberoasting, находится в полях события, а не в самом номере.", "Authentication", "Kerberos", "critical", DC, "Без сервисных билетов нечем контролировать доступ к службам домена и связанные техники.", "Не видно запросов TGS.", "Включить Account Logon → Audit Kerberos Service Ticket Operations.", "T1558"),
    _s(4770, "A Kerberos service ticket was renewed", "Сервисный билет Kerberos продлён.", "Authentication", "Kerberos", "medium", DC, "Продление дополняет 4769 и показывает долгоживущее использование билета.", "Не видно продления сервисных билетов.", "Включить Account Logon → Audit Kerberos Service Ticket Operations."),
    _s(4771, "Kerberos pre-authentication failed", "Предварительная аутентификация Kerberos не удалась.", "Authentication", "Kerberos", "high", DC, "Основной источник неудачных Kerberos-аутентификаций на контроллере домена.", "Не видно перебора и ошибок предварительной аутентификации Kerberos.", "Включить Account Logon → Audit Kerberos Authentication Service (Failure).", "T1110"),
    _s(4776, "The computer attempted to validate the credentials for an account", "Компьютер проверял учётные данные через NTLM. Успех или отказ записан в поле статуса, а не в номере события.", "Authentication", "NTLM", "high", DC, "Покрывает проверку NTLM, которую не заменяет журнал Kerberos.", "Не видно NTLM-проверок учётных данных на контроллере домена.", "Включить Account Logon → Audit Credential Validation.", "T1110"),
    _s(4720, "A user account was created", "Создана учётная запись пользователя.", "Account Management", "User Account Management", "high", ALL, "Создание учётной записи — базовая операция для закрепления.", "Не видно появления новых пользователей.", "Включить Account Management → Audit User Account Management.", "T1136"),
    _s(4722, "A user account was enabled", "Учётная запись пользователя включена.", "Account Management", "User Account Management", "medium", ALL, "Включение ранее отключённой учётной записи меняет поверхность доступа.", "Не видно повторной активации учётных записей.", "Включить Account Management → Audit User Account Management."),
    _s(4723, "An attempt was made to change an account's password", "Попытка изменить пароль учётной записи.", "Authentication", "Password Change", "medium", ALL, "Фиксирует смену пароля самим субъектом.", "Не видно попыток смены пароля.", "Включить Account Management → Audit User Account Management."),
    _s(4724, "An attempt was made to reset an account's password", "Попытка сбросить пароль учётной записи.", "Authentication", "Password Reset", "high", ALL, "Сброс пароля — привилегированная операция и частый шаг захвата учётной записи.", "Не видно сбросов паролей администраторами.", "Включить Account Management → Audit User Account Management."),
    _s(4725, "A user account was disabled", "Учётная запись пользователя отключена.", "Account Management", "User Account Management", "medium", ALL, "Отключение учётной записи нужно и для расследований, и для контроля злоупотреблений.", "Не видно отключения учётных записей.", "Включить Account Management → Audit User Account Management."),
    _s(4726, "A user account was deleted", "Учётная запись пользователя удалена.", "Account Management", "User Account Management", "high", ALL, "Удаление может скрывать следы или выводить учётную запись из эксплуатации.", "Не видно удаления пользователей.", "Включить Account Management → Audit User Account Management."),
    _s(4738, "A user account was changed", "Учётная запись пользователя изменена.", "Account Management", "User Account Management", "high", ALL, "Покрывает изменение атрибутов учётной записи.", "Не видно изменений учётных записей вне отдельных событий пароля и групп.", "Включить Account Management → Audit User Account Management.", "T1098"),
    _s(4740, "A user account was locked out", "Учётная запись заблокирована.", "Account Management", "User Account Management", "high", ALL, "Блокировка часто связана с подбором пароля или ошибкой службы.", "Не видно блокировок учётных записей.", "Включить Account Management → Audit User Account Management.", "T1110"),
    _s(4767, "A user account was unlocked", "Учётная запись разблокирована.", "Account Management", "User Account Management", "medium", ALL, "Разблокировка завершает эпизод блокировки.", "Не видно, кто снял блокировку.", "Включить Account Management → Audit User Account Management."),
    _s(4781, "The name of an account was changed", "Учётная запись переименована.", "Account Management", "User Account Management", "medium", ALL, "Переименование меняет сопоставление имени и SID в последующих событиях.", "История переименований теряется.", "Включить Account Management → Audit User Account Management."),
    _s(4728, "A member was added to a security-enabled global group", "Участник добавлен в глобальную группу безопасности. Для Domain Admins отдельного Event ID нет: членство видно в этом событии по имени группы.", "Account Management", "Security Group Management", "critical", DC, "Изменение глобальных групп на контроллере домена покрывает привилегированные группы домена.", "Не видно добавления в глобальные группы, включая привилегированные.", "Включить Account Management → Audit Security Group Management.", "T1098"),
    _s(4729, "A member was removed from a security-enabled global group", "Участник удалён из глобальной группы безопасности.", "Account Management", "Security Group Management", "high", DC, "Удаление из группы тоже меняет привилегии и может скрывать изменение.", "Не видно изъятия из глобальных групп.", "Включить Account Management → Audit Security Group Management."),
    _s(4732, "A member was added to a security-enabled local group", "Участник добавлен в локальную группу безопасности, в том числе в локальные Administrators.", "Account Management", "Security Group Management", "critical", ALL, "Локальные администраторы и другие локальные группы — прямой путь к привилегиям на хосте.", "Не видно расширения локальных групп.", "Включить Account Management → Audit Security Group Management.", "T1098"),
    _s(4733, "A member was removed from a security-enabled local group", "Участник удалён из локальной группы безопасности.", "Account Management", "Security Group Management", "medium", ALL, "Фиксирует обратное изменение локальной группы.", "Не видно удаления из локальных групп.", "Включить Account Management → Audit Security Group Management."),
    _s(4756, "A member was added to a security-enabled universal group", "Участник добавлен в универсальную группу безопасности.", "Account Management", "Security Group Management", "critical", DC, "Универсальные группы участвуют в привилегированном доступе в лесу.", "Не видно изменения универсальных групп.", "Включить Account Management → Audit Security Group Management.", "T1098"),
    _s(4757, "A member was removed from a security-enabled universal group", "Участник удалён из универсальной группы безопасности.", "Account Management", "Security Group Management", "high", DC, "Удаление из универсальной группы нужно сохранять вместе с 4756.", "Не видно изъятия из универсальных групп.", "Включить Account Management → Audit Security Group Management."),
    _s(4741, "A computer account was created", "Создана учётная запись компьютера.", "Account Management", "Computer Account Management", "high", DC, "Новые учётные записи компьютеров используются при добавлении узлов и в отдельных атаках на домен.", "Не видно создания computer accounts.", "Включить Account Management → Audit Computer Account Management.", "T1136.002"),
    _s(4742, "A computer account was changed", "Учётная запись компьютера изменена.", "Account Management", "Computer Account Management", "medium", DC, "Изменение computer account дополняет создание и удаление.", "Не видно изменений учётных записей компьютеров.", "Включить Account Management → Audit Computer Account Management."),
    _s(4743, "A computer account was deleted", "Учётная запись компьютера удалена.", "Account Management", "Computer Account Management", "medium", DC, "Удаление computer account — заметное изменение каталога.", "Не видно удаления учётных записей компьютеров.", "Включить Account Management → Audit Computer Account Management."),
    _s(4739, "Domain Policy was changed", "Изменена политика домена.", "Defense Evasion", "Domain Policy", "high", DC, "Смена доменной политики влияет на пароли, блокировку и другие параметры сразу для домена.", "Не видно изменения Domain Policy.", "Включить Account Management → Audit Authentication Policy Change и Policy Change → Audit Authentication Policy Change."),
    _s(4713, "Kerberos policy was changed", "Изменена политика Kerberos.", "Defense Evasion", "Kerberos Policy", "high", DC, "Политика Kerberos влияет на билеты и аутентификацию в домене.", "Не видно ослабления или изменения политики Kerberos.", "Включить Policy Change → Audit Authentication Policy Change."),
    _s(4704, "A user right was assigned", "Пользователю назначено право.", "Persistence", "User Right", "high", ALL, "Назначение прав, включая SeDebugPrivilege и подобные, расширяет возможности учётной записи.", "Не видно выдачи пользовательских прав.", "Включить Policy Change → Audit Authorization Policy Change."),
    _s(4705, "A user right was removed", "У пользователя удалено право.", "Persistence", "User Right", "medium", ALL, "Снятие права тоже является изменением политики авторизации.", "Не видно отзыва пользовательских прав.", "Включить Policy Change → Audit Authorization Policy Change."),
    _s(4688, "A new process has been created", "Создан процесс. Командная строка появляется, если отдельно включено её включение в это событие.", "Process Execution", "Process Creation", "critical", ALL, "Создание процесса — основной источник факта запуска программ на Windows без Sysmon.", "Не видно, какие процессы запускались на хосте.", "Включить Detailed Tracking → Audit Process Creation. Отдельно включить Include command line in process creation events, если нужна командная строка.", "T1059"),
    _s(4689, "A process has exited", "Процесс завершён.", "Process Execution", "Process Termination", "medium", ALL, "Завершение процесса дополняет 4688 временем жизни.", "Не видно завершения процессов.", "Включить Detailed Tracking → Audit Process Termination."),
    _s(4697, "A service was installed in the system", "В системе установлена служба. Событие журнала Security.", "Persistence", "Service Installation", "high", ALL, "Установка службы — распространённый способ закрепления.", "Не видно установки служб в журнале Security.", "Включить System → Audit Security System Extension.", "T1543.003"),
    _s(4698, "A scheduled task was created", "Создано назначенное задание.", "Persistence", "Scheduled Task", "high", ALL, "Планировщик заданий — стандартный механизм закрепления и запуска.", "Не видно создания заданий.", "Включить Object Access → Audit Other Object Access Events.", "T1053.005"),
    _s(4699, "A scheduled task was deleted", "Назначенное задание удалено.", "Persistence", "Scheduled Task", "medium", ALL, "Удаление задания может убирать инструмент закрепления.", "Не видно удаления заданий.", "Включить Object Access → Audit Other Object Access Events."),
    _s(4700, "A scheduled task was enabled", "Назначенное задание включено.", "Persistence", "Scheduled Task", "medium", ALL, "Включение существующего задания меняет фактическое расписание запуска.", "Не видно включения заданий.", "Включить Object Access → Audit Other Object Access Events."),
    _s(4701, "A scheduled task was disabled", "Назначенное задание отключено.", "Persistence", "Scheduled Task", "low", ALL, "Отключение задания полезно при разборе изменений планировщика.", "Не видно отключения заданий.", "Включить Object Access → Audit Other Object Access Events.", mandatory=False),
    _s(4702, "A scheduled task was updated", "Назначенное задание изменено.", "Persistence", "Scheduled Task", "high", ALL, "Изменение действия или триггера задания не покрывается одним только событием создания.", "Не видно модификации заданий.", "Включить Object Access → Audit Other Object Access Events.", "T1053.005"),
    _s(1102, "The audit log was cleared", "Журнал аудита Security очищен.", "Defense Evasion", "Audit Log Cleared", "critical", ALL, "Очистка журнала безопасности сама является значимым действием сокрытия.", "Факт очистки Security не попадает в телеметрию.", "Событие относится к Policy Change. Проверить, что журнал Security собирается и что агент не теряет 1102.", "T1070.001"),
    _s(4719, "System audit policy was changed", "Изменена системная политика аудита.", "Defense Evasion", "Audit Policy Change", "critical", ALL, "Отключение категорий аудита лишает последующей телеметрии.", "Не видно, что набор аудита меняли.", "Включить Policy Change → Audit Audit Policy Change.", "T1562.002"),
    _s(1100, "The event logging service has shut down", "Служба журналирования событий остановлена.", "Defense Evasion", "Event Logging Service", "high", ALL, "Остановка службы журналирования прерывает запись последующих событий.", "Не видно останова Event Log.", "Проверить сбор Security и доступность службы Event Log.", "T1562.002"),
    _s(1101, "Audit events have been dropped by the transport", "Транспорт аудита отбросил события.", "Defense Evasion", "Event Logging Service", "medium", ALL, "Показывает потерю событий ещё до того, как их увидит SIEM.", "Потеря событий аудита на хосте остаётся незамеченной.", "Проверить переполнение и транспорт аудита."),
    _s(1104, "The security log is now full", "Журнал Security заполнен.", "Defense Evasion", "Event Log", "high", ALL, "Полный журнал означает, что новые события могут не сохраняться.", "Не видно переполнения Security.", "Проверить размер и политику ротации журнала Security."),
    _s(4907, "Auditing settings on object were changed", "Изменены настройки аудита объекта.", "Defense Evasion", "Object Auditing", "medium", ALL, "Локальное изменение SACL меняет, какие операции с объектом будут видны.", "Не видно изменения аудита на объекте.", "Включить Policy Change → Audit Audit Policy Change и Object Access → Audit Handle Manipulation.", mandatory=False),
    _s(4616, "The system time was changed", "Изменено системное время.", "System Activity", "System Time", "medium", ALL, "Сдвиг времени влияет на корреляцию и на Kerberos.", "Не видно ручного или программного изменения времени.", "Включить System → Audit Security State Change."),
    _s(4608, "Windows is starting up", "Windows запускается.", "System Activity", "Startup", "medium", ALL, "Фиксирует загрузку с точки зрения аудита безопасности.", "Хуже подтверждается перезагрузка узла по журналу Security.", "Включить System → Audit Security State Change."),
    _s(4609, "Windows is shutting down", "Windows завершает работу.", "System Activity", "Shutdown", "medium", ALL, "Фиксирует штатное завершение работы в журнале Security.", "Не видно аудита выключения.", "Включить System → Audit Security State Change."),
    _s(4656, "A handle to an object was requested", "Запрошен дескриптор объекта.", "File and Object Access", "Handle", "medium", FILE, "На файловом сервере показывает запрос доступа к объекту с настроенным SACL.", "Не видно запросов дескрипторов к отслеживаемым объектам.", "Включить Object Access → Audit Handle Manipulation и настроить SACL только на нужных объектах: категория очень объёмная."),
    _s(4663, "An attempt was made to access an object", "Попытка доступа к объекту.", "File and Object Access", "File Access", "high", FILE, "Основное событие фактической операции с объектом, если на нём включён аудит.", "Доступ к выбранным файлам и каталогам не попадает в телеметрию.", "Включить Object Access → Audit File System и задать SACL на чувствительных объектах, а не на всём томе.", "T1078"),
    _s(4660, "An object was deleted", "Объект удалён.", "File and Object Access", "Object Deletion", "medium", FILE, "Удаление объекта дополняет 4663 для отслеживаемых путей.", "Не видно удаления объектов с включённым аудитом.", "Включить Object Access → Audit File System и SACL на удаление."),
    _s(4670, "Permissions on an object were changed", "Изменены разрешения объекта.", "File and Object Access", "Permissions", "high", FILE, "Смена DACL сама по себе является значимым изменением доступа.", "Не видно изменения разрешений на отслеживаемых объектах.", "Включить Object Access → Audit File System / Registry в части смены разрешений."),
    _s(4657, "A registry value was modified", "Изменено значение реестра, для которого включён аудит.", "Persistence", "Registry", "medium", ALL, "Покрывает изменение значений реестра при настроенном SACL, включая часть механизмов автозагрузки.", "Изменения наблюдаемых значений реестра не попадают в Security.", "Включить Object Access → Audit Registry и SACL на конкретных ключах. Не включает весь реестр.", "T1112"),
    _s(5140, "A network share object was accessed", "Выполнен доступ к объекту общего сетевого ресурса.", "Lateral Movement", "SMB", "high", ["file_server", "domain_controller", "member_server", "generic_server"], "Показывает обращение к общей папке.", "Не видно сетевого доступа к общим ресурсам.", "Включить Object Access → Audit File Share.", "T1021.002"),
    _s(5145, "A network share object was checked to see whether client can be granted desired access", "Проверена возможность выдать клиенту запрошенный доступ к объекту на общей папке.", "Lateral Movement", "SMB", "medium", ["file_server", "domain_controller", "member_server", "generic_server"], "Детализирует проверку доступа к файлу на share, если включён подробный аудит.", "Не видно детальной проверки доступа на общих папках.", "Включить Object Access → Audit Detailed File Share. Категория объёмная.", "T1021.002"),
    _s(4662, "An operation was performed on an object", "Выполнена операция с объектом каталога, для которого задан аудит.", "Account Management", "Directory Service Access", "high", DC, "На контроллере домена показывает операции с объектами AD, включая чувствительные, если настроен SACL.", "Операции с аудируемыми объектами каталога не видны.", "Включить DS Access → Audit Directory Service Access и проверить SACL контейнеров с чувствительными объектами."),
    _s(5136, "A directory service object was modified", "Изменён объект службы каталогов.", "Account Management", "Directory Service Changes", "high", DC, "Фиксирует изменение атрибутов объектов AD.", "Не видно изменений объектов каталога.", "Включить DS Access → Audit Directory Service Changes."),
    _s(5137, "A directory service object was created", "Создан объект службы каталогов.", "Account Management", "Directory Service Changes", "medium", DC, "Создание объекта AD дополняет специализированные события учётных записей.", "Не видно создания объектов каталога.", "Включить DS Access → Audit Directory Service Changes."),
    _s(5138, "A directory service object was undeleted", "Объект службы каталогов восстановлен из удалённых.", "Account Management", "Directory Service Changes", "medium", DC, "Восстановление объекта возвращает ранее удалённую учётную запись или объект.", "Не видно восстановления объектов AD.", "Включить DS Access → Audit Directory Service Changes."),
    _s(5139, "A directory service object was moved", "Объект службы каталогов перемещён.", "Account Management", "Directory Service Changes", "medium", DC, "Перемещение между контейнерами меняет область действия политик и делегирования.", "Не видно перемещения объектов AD.", "Включить DS Access → Audit Directory Service Changes."),
    _s(5141, "A directory service object was deleted", "Объект службы каталогов удалён.", "Account Management", "Directory Service Changes", "high", DC, "Удаление объекта каталога должно быть видно отдельно от журнала учётных записей.", "Не видно удаления объектов AD.", "Включить DS Access → Audit Directory Service Changes."),
    _s(4673, "A privileged service was called", "Вызвана привилегированная служба.", "Authentication", "Sensitive Privilege Use", "medium", SERVERS, "Показывает использование чувствительных привилегий.", "Не видно вызовов привилегированных служб.", "Включить Privilege Use → Audit Sensitive Privilege Use. Категория объёмная.", mandatory=False),
    _s(4674, "An operation was attempted on a privileged object", "Попытка операции с привилегированным объектом.", "Authentication", "Sensitive Privilege Use", "low", SERVERS, "Дополняет контроль привилегированных операций.", "Не видно попыток операций с привилегированными объектами.", "Включить Privilege Use → Audit Sensitive Privilege Use.", mandatory=False),
    ev(7045, SYS, "Service Control Manager", "A new service was installed in the system", "В журнале System зафиксирована установка новой службы.", "Persistence", "Service Installation", "high", ALL, "Дублирует ценность 4697 в другом журнале: часть агентов собирает System, но не Security, либо наоборот.", "Установка службы может отсутствовать, если не собирается канал System.", "Проверить сбор журнала System. Это не замена 4697 в Security.", "T1543.003", True, "https://learn.microsoft.com/en-us/windows/win32/services/service-control-manager", "Microsoft Windows System log, Service Control Manager, Event ID 7045"),
    ev(7040, SYS, "Service Control Manager", "The start type of a service was changed", "Изменён тип запуска службы.", "System Activity", "Service Configuration", "medium", ALL, "Смена типа запуска может включать отключённую службу или отключать защитную.", "Не видно смены StartupType служб.", "Проверить сбор журнала System.", None, True, "https://learn.microsoft.com/en-us/windows/win32/services/service-control-manager", "Microsoft Windows System log, Service Control Manager, Event ID 7040"),
    ev(7034, SYS, "Service Control Manager", "A service terminated unexpectedly", "Служба завершилась неожиданно.", "System Activity", "Service Configuration", "medium", SERVERS, "Падение службы полезно при разборе устойчивости и отдельных сценариев воздействия.", "Не видны аварийные остановки служб.", "Проверить сбор журнала System.", None, False, "https://learn.microsoft.com/en-us/windows/win32/services/service-control-manager", "Microsoft Windows System log, Service Control Manager, Event ID 7034"),
    ev(104, SYS, "Microsoft-Windows-Eventlog", "The event log was cleared", "Журнал событий очищен. В отличие от 1102, событие относится к каналу System и может описывать очистку конкретного журнала.", "Defense Evasion", "Audit Log Cleared", "critical", ALL, "Очистка журналов вне Security тоже скрывает следы.", "Не видна очистка журналов, которую Windows пишет в System как 104.", "Проверить сбор System и сохранность Event ID 104 при пересылке.", "T1070.001", True, "https://learn.microsoft.com/en-us/windows/win32/eventlog/event-logging", "Microsoft Windows System log, Microsoft-Windows-Eventlog, Event ID 104, The event log was cleared"),
    ev(6005, SYS, "EventLog", "The Event log service was started", "Служба журнала событий запущена.", "System Activity", "Event Log", "low", ALL, "Помогает видеть перезапуск подсистемы журналирования.", "Не видно старта службы Event Log.", "Проверить сбор журнала System.", None, False, "https://learn.microsoft.com/en-us/windows/win32/eventlog/event-logging", "Microsoft Windows System log, EventLog, Event ID 6005"),
    ev(6006, SYS, "EventLog", "The Event log service was stopped", "Служба журнала событий остановлена.", "System Activity", "Event Log", "medium", ALL, "Штатная остановка службы дополняет Security 1100.", "Не виден останов Event Log в System.", "Проверить сбор журнала System.", None, False, "https://learn.microsoft.com/en-us/windows/win32/eventlog/event-logging", "Microsoft Windows System log, EventLog, Event ID 6006"),
    ev(6008, SYS, "EventLog", "The previous system shutdown was unexpected", "Предыдущее завершение работы системы было неожиданным.", "System Activity", "Startup", "medium", ALL, "Отличает аварийную перезагрузку от запланированной.", "Не видны неожиданные выключения.", "Проверить сбор журнала System.", None, True, "https://learn.microsoft.com/en-us/windows/win32/eventlog/event-logging", "Microsoft Windows System log, EventLog, Event ID 6008"),
    ev(1074, SYS, "User32", "The process has initiated the power off", "Процесс инициировал выключение или перезагрузку компьютера.", "System Activity", "Shutdown", "low", ALL, "Показывает, какой процесс запросил перезагрузку.", "Не видно инициатора перезагрузки.", "Проверить сбор журнала System.", None, False, "https://learn.microsoft.com/en-us/windows/win32/shutdown/system-shutdown", "Microsoft Windows System log, User32, Event ID 1074"),
    ev(4103, PS_OP, PS_PROVIDER, "Executing Pipeline", "Module Logging: выполнена конвейерная команда PowerShell.", "Process Execution", "PowerShell", "medium", ALL, "Даёт детали выполнения команд PowerShell, если включён Module Logging.", "Не видно выполнения командлетов при включённом модульном журналировании.", "Включить Turn on Module Logging для нужных модулей.", "T1059.001", True, "https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows", "Microsoft Learn, about_Logging_Windows, Event ID 4103"),
    ev(4104, PS_OP, PS_PROVIDER, "Creating Scriptblock text", "Script Block Logging: записан текст выполняемого блока скрипта.", "Process Execution", "PowerShell", "high", ALL, "Текст скриптового блока — основной источник разбора PowerShell, когда командная строка 4688 недостаточна.", "Содержимое скриптов PowerShell не попадает в телеметрию.", "Включить Turn on PowerShell Script Block Logging.", "T1059.001", True, "https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows", "Microsoft Learn, about_Logging_Windows, Event ID 4104"),
    ev(4105, PS_OP, PS_PROVIDER, "Scriptblock logging start", "Начало выполнения блока скрипта.", "Process Execution", "PowerShell", "low", ALL, "Служебное начало блока, дополняет 4104.", "Не фиксируется старт блока.", "Включается вместе со Script Block Logging.", None, False, "https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows", "Microsoft Learn, about_Logging_Windows, Event ID 4105"),
    ev(4106, PS_OP, PS_PROVIDER, "Scriptblock logging stop", "Окончание выполнения блока скрипта.", "Process Execution", "PowerShell", "low", ALL, "Служебное завершение блока, дополняет 4104.", "Не фиксируется окончание блока.", "Включается вместе со Script Block Logging.", None, False, "https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows", "Microsoft Learn, about_Logging_Windows, Event ID 4106"),
    ev(400, PS_CLASSIC, "PowerShell", "Engine state is changed from None to Available", "Движок Windows PowerShell перешёл в состояние Available.", "Process Execution", "PowerShell", "low", ALL, "Классический журнал показывает жизненный цикл движка Windows PowerShell.", "Не виден старт движка в классическом журнале.", "Проверить журнал Windows PowerShell. Это не замена 4104.", None, False, "https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows", "Microsoft Learn, Windows PowerShell classic log, Event ID 400"),
    ev(403, PS_CLASSIC, "PowerShell", "Engine state is changed from Available to Stopped", "Движок Windows PowerShell остановлен.", "Process Execution", "PowerShell", "low", ALL, "Завершение движка дополняет событие 400.", "Не виден останов движка.", "Проверить журнал Windows PowerShell.", None, False, "https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows", "Microsoft Learn, Windows PowerShell classic log, Event ID 403"),
    ev(800, PS_CLASSIC, "PowerShell", "Pipeline execution details", "В классическом журнале записаны детали выполнения конвейера.", "Process Execution", "PowerShell", "low", ALL, "Дополнительный источник команд PowerShell в классическом журнале.", "Не видны детали конвейера в Windows PowerShell.", "Проверить журнал Windows PowerShell.", None, False, "https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows", "Microsoft Learn, Windows PowerShell classic log, Event ID 800"),
    ev(18456, APP, "MSSQLSERVER", "Login failed for user", "SQL Server записал в журнал Application неудачную попытку входа. Номер ошибки используется как Event ID.", "Authentication", "SQL Login", "high", SQL, "Для роли SQL Server неудачные входы в экземпляр не видны в одном только журнале Security Windows.", "Не видно отказов входа SQL Server.", "Включить аудит входа SQL Server (failed logins) и сбор журнала Application от источника MSSQLSERVER.", "T1110", True, "https://learn.microsoft.com/en-us/sql/relational-databases/errors-events/mssqlserver-18456-database-engine-error", "Microsoft Learn, MSSQLSERVER 18456"),
]

_SYSMON_DOC = "https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon"
_SYSMON = [
    (1, "Process creation", "high", "T1059", "Создание процесса: командная строка, образ, хеш и родитель. Поля задаются конфигурацией Sysmon."),
    (2, "A process changed a file creation time", "medium", "T1070.006", "Процесс явно изменил время создания файла."),
    (3, "Network connection", "high", None, "Сетевое соединение процесса. В схеме Sysmon событие по умолчанию выключено и включается конфигурацией."),
    (4, "Sysmon service state changed", "medium", None, "Изменилось состояние службы Sysmon: запущена или остановлена."),
    (5, "Process terminated", "medium", None, "Процесс завершён."),
    (6, "Driver loaded", "medium", None, "Загружен драйвер, с хешем и сведениями о подписи."),
    (7, "Image loaded", "medium", None, "Процесс загрузил образ модуль."),
    (8, "CreateRemoteThread", "high", "T1055", "Процесс создал поток в другом процессе."),
    (9, "RawAccessRead", "medium", None, "Процесс прочитал диск в обход файловой системы."),
    (10, "ProcessAccess", "high", "T1003", "Процесс открыл другой процесс. Связь с доступом к учётным данным обоснована, когда цель — LSASS; сам номер события этого не доказывает."),
    (11, "FileCreate", "medium", None, "Создан файл."),
    (12, "RegistryEvent (Object create and delete)", "medium", "T1112", "Создан или удалён объект реестра."),
    (13, "RegistryEvent (Value Set)", "medium", "T1112", "Установлено значение реестра. Связь с автозагрузкой есть только если путь относится к ключам запуска; Sysmon сам по себе пишет любое значение из конфигурации."),
    (14, "RegistryEvent (Key and Value Rename)", "low", "T1112", "Переименован ключ или значение реестра."),
    (15, "FileCreateStreamHash", "low", None, "Создан именованный поток файла, записан хеш."),
    (16, "ServiceConfigurationChange", "medium", None, "Изменение конфигурации службы в схеме Sysmon."),
    (17, "PipeEvent (Pipe Created)", "medium", None, "Создан именованный канал."),
    (18, "PipeEvent (Pipe Connected)", "medium", None, "Подключение к именованному каналу."),
    (19, "WmiEvent (WmiEventFilter activity detected)", "high", "T1047", "Зафиксирована активность фильтра WMI."),
    (20, "WmiEvent (WmiEventConsumer activity detected)", "high", "T1047", "Зафиксирована активность потребителя WMI."),
    (21, "WmiEvent (WmiEventConsumerToFilter activity detected)", "high", "T1047", "Потребитель WMI привязан к фильтру."),
    (22, "DNSEvent (DNS query)", "medium", "T1071.004", "Процесс выполнил DNS-запрос. Событие зависит от версии и конфигурации Sysmon."),
    (23, "FileDelete (File Delete archived)", "medium", None, "Удаление файла с архивированием, как описано в схеме Sysmon."),
    (24, "ClipboardChange (New content in the clipboard)", "low", None, "Изменилось содержимое буфера обмена."),
    (25, "ProcessTampering (Process image change)", "high", None, "Обнаружено изменение образа процесса."),
    (26, "FileDeleteDetected (File Delete logged)", "medium", None, "Удаление файла записано без обязательного архива, согласно схеме Sysmon."),
    (27, "FileBlockExecutable", "medium", None, "Sysmon заблокировал создание исполняемого файла по конфигурации."),
    (28, "FileBlockShredding", "low", None, "Sysmon заблокировал измельчение файла по конфигурации."),
    (29, "FileExecutableDetected", "low", None, "Обнаружено появление исполняемого содержимого."),
    (255, "Error", "low", None, "Внутренняя ошибка Sysmon."),
]
for event_id, name, severity, mitre, description in _SYSMON:
    EVENTS.append(
        ev(
            event_id,
            SYSMON_CH,
            SYSMON_PROVIDER,
            name,
            description,
            "Process Execution" if event_id in (1, 5, 7, 8, 10, 25) else "System Activity",
            "Sysmon",
            severity,
            ALL,
            "Sysmon дополняет журнал Security и не заменяет его. Событие рекомендуется, если Sysmon входит в стандарт сбора.",
            "Если Sysmon используется как источник, этого типа события нет в выгрузке.",
            "Проверить конфигурацию Sysmon и канал Microsoft-Windows-Sysmon/Operational. Отсутствие в CSV не доказывает, что Sysmon не установлен: событие могло не наступить или быть отфильтровано.",
            mitre=mitre,
            mandatory=False,
            doc_url=_SYSMON_DOC,
            source=f"Microsoft Sysinternals Sysmon, Event ID {event_id}: {name}",
        )
    )


MITRE = [
    ("T1078", "Valid Accounts", "Initial Access, Persistence, Privilege Escalation, Defense Evasion", "Использование существующих учётных записей.", "События входа и явных учётных данных показывают применение учётной записи. Они не доказывают, что учётная запись украдена.", "https://attack.mitre.org/techniques/T1078/"),
    ("T1078.002", "Domain Accounts", "Defense Evasion, Persistence, Privilege Escalation, Initial Access", "Использование доменной учётной записи.", "На контроллере домена смотрите вместе с Kerberos 4768/4769.", "https://attack.mitre.org/techniques/T1078/002/"),
    ("T1110", "Brute Force", "Credential Access", "Подбор пароля.", "Неуспешные 4625, 4771 и блокировка 4740 — источники обнаружения. 4776 содержит и успешные проверки NTLM: исход смотрите в поле статуса.", "https://attack.mitre.org/techniques/T1110/"),
    ("T1136", "Create Account", "Persistence", "Создание учётной записи.", "4720 фиксирует создание пользователя. Локальная это запись или доменная, по одному номеру события не определяется.", "https://attack.mitre.org/techniques/T1136/"),
    ("T1136.002", "Domain Account", "Persistence", "Создание доменной учётной записи.", "4741 — создание учётной записи компьютера в домене.", "https://attack.mitre.org/techniques/T1136/002/"),
    ("T1098", "Account Manipulation", "Persistence, Privilege Escalation", "Изменение учётной записи и её прав.", "Изменение групп 4728, 4732, 4756 и учётной записи 4738. Имя группы нужно смотреть в полях события.", "https://attack.mitre.org/techniques/T1098/"),
    ("T1558", "Steal or Forge Kerberos Tickets", "Credential Access", "Кража или подделка билетов Kerberos.", "4768 и 4769 — нормальные операции выдачи билетов и одновременно источник обнаружения. Признак Kerberoasting зависит от типа шифрования и учётки службы, а не от номера 4769.", "https://attack.mitre.org/techniques/T1558/"),
    ("T1558.003", "Kerberoasting", "Credential Access", "Запрос сервисных билетов для офлайн-подбора пароля службы.", "Ищите 4769 с слабым типом шифрования. Само наличие 4769 технику не подтверждает.", "https://attack.mitre.org/techniques/T1558/003/"),
    ("T1059", "Command and Scripting Interpreter", "Execution", "Выполнение команд и скриптов.", "4688 и Sysmon 1 показывают запуск процесса. Текст команды есть только если он включён в событие.", "https://attack.mitre.org/techniques/T1059/"),
    ("T1059.001", "PowerShell", "Execution", "Выполнение через PowerShell.", "4104 содержит текст блока скрипта при включённом Script Block Logging. 4103 — Module Logging.", "https://attack.mitre.org/techniques/T1059/001/"),
    ("T1543.003", "Windows Service", "Persistence, Privilege Escalation", "Закрепление через службу Windows.", "4697 в Security и 7045 в System фиксируют установку службы.", "https://attack.mitre.org/techniques/T1543/003/"),
    ("T1053.005", "Scheduled Task", "Execution, Persistence, Privilege Escalation", "Закрепление или запуск через планировщик.", "4698 и 4702 показывают создание и изменение задания.", "https://attack.mitre.org/techniques/T1053/005/"),
    ("T1070.001", "Clear Windows Event Logs", "Defense Evasion", "Очистка журналов Windows.", "1102 — очистка журнала аудита, 104 в System — очистка журнала событий.", "https://attack.mitre.org/techniques/T1070/001/"),
    ("T1562.002", "Disable Windows Event Logging", "Defense Evasion", "Отключение журналирования Windows.", "4719 фиксирует смену политики аудита, 1100 — останов службы журналирования.", "https://attack.mitre.org/techniques/T1562/002/"),
    ("T1021.001", "Remote Desktop Protocol", "Lateral Movement", "Вход по RDP.", "4778/4779 и 4825 относятся к сеансу и отказу RDP. Успешный RDP в 4624 определяется типом входа 10, которого нет в номере события.", "https://attack.mitre.org/techniques/T1021/001/"),
    ("T1021.002", "SMB/Windows Admin Shares", "Lateral Movement", "Доступ к административным и общим ресурсам SMB.", "5140 и 5145 показывают доступ к share, если включён аудит File Share.", "https://attack.mitre.org/techniques/T1021/002/"),
    ("T1047", "Windows Management Instrumentation", "Execution", "Использование WMI.", "Sysmon 19, 20 и 21 относятся к фильтрам и потребителям WMI, если эти правила включены.", "https://attack.mitre.org/techniques/T1047/"),
    ("T1055", "Process Injection", "Defense Evasion, Privilege Escalation", "Внедрение в процесс.", "Sysmon 8 CreateRemoteThread — источник обнаружения, не доказательство внедрения само по себе.", "https://attack.mitre.org/techniques/T1055/"),
    ("T1003", "OS Credential Dumping", "Credential Access", "Снятие учётных данных из ОС.", "Sysmon 10 полезен, когда открывается LSASS. Доступ к произвольному процессу техникой T1003 не является.", "https://attack.mitre.org/techniques/T1003/"),
    ("T1070.006", "Timestomp", "Defense Evasion", "Подмена меток времени файла.", "Sysmon 2 пишется, когда процесс меняет время создания файла. Легитимные программы делают это тоже.", "https://attack.mitre.org/techniques/T1070/006/"),
    ("T1112", "Modify Registry", "Defense Evasion", "Изменение реестра.", "4657 при включённом аудите реестра и Sysmon 12/13/14. Путь ключа определяет, относится ли изменение к автозагрузке.", "https://attack.mitre.org/techniques/T1112/"),
    ("T1071.004", "DNS", "Command and Control", "Протокол прикладного уровня: DNS.", "Sysmon 22 записывает DNS-запрос процесса, если событие включено конфигурацией.", "https://attack.mitre.org/techniques/T1071/004/"),
    ("T1021", "Remote Services", "Lateral Movement", "Использование удалённых служб.", "4648 показывает попытку входа с явно указанными учётными данными и используется как источник для бокового перемещения.", "https://attack.mitre.org/techniques/T1021/"),
]

from app.windows_catalog_reference import reference_events

_catalog_keys = {(item["event_id"], item["channel"], item["provider"]) for item in EVENTS}
for _item in reference_events():
    _key = (_item["event_id"], _item["channel"], _item["provider"])
    if _key not in _catalog_keys:
        EVENTS.append(_item)
        _catalog_keys.add(_key)
