# Интеграция SIEM

WEBA умеет подтягивать уникальные Windows Event ID из SIEM (ClickHouse KQL) и создавать анализ без CSV.

## Поля, которые вводите сами

| Поле | Где | Пример | В запросе |
|------|-----|--------|-----------|
| **SIEM URL** | Админ → Системные настройки | `https://siem.tech:8082` | base URL |
| **Bearer TOKEN_ID** | Админ → Системные настройки | token | `Authorization: Bearer …` |
| **HOST_IP** | Карточка хоста / страница SIEM | `10.0.0.15` | `eventsource_ipv4 == '…'` |
| **Дни** | Страница SIEM (окно) | `1`, `7`, `30` | `ago(Nd)` — только число, суффикс `d` добавляется сам |

Опционально: проверка TLS-сертификата SIEM (по умолчанию выкл., как `curl -sk`).

## Запрос

```text
events
 | where eventsource_ipv4 == 'HOST_IP'
 | where receive_timestamp > ago(Nd)
 | summarize by event_source_windows_event_event_id
```

## API

- `GET/PUT /api/settings/siem`
- `POST /api/siem/preview` — только список Event ID
- `POST /api/siem/analyze` — запрос + новая версия анализа

Миграция: добавляется nullable `hosts.siem_host_ip` (существующие данные не ломаются).
