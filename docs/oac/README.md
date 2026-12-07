# Соответствие Приказам ОАЦ (№130 / №98)

WEBA оценивает покрытие требований к событиям кибербезопасности **операционных систем** (§3.1) по уже загруженным Windows Event ID.

## Документы

- [Приказ ОАЦ № 130 от 25.07.2023](https://www.oac.gov.by/public/content/files/files/law/prikaz-oac/2023%20-%20130.pdf)
- [Приказ ОАЦ № 98 от 27.05.2026](https://www.oac.gov.by/public/content/files/files/law/prikaz-oac/2026-98.pdf) — изменения к №130 (в т.ч. аудит команд/скриптов, журналы DNS)

## Безопасность для БД

Оценка — **read-only overlay**:

- не создаёт таблиц и миграций;
- не меняет baseline / catalog / analyses;
- читает только `AnalysisRun.snapshot.detected` уже существующих анализов.

## API

| Method | Path | Описание |
|--------|------|----------|
| GET | `/api/oac/catalog` | Статический перечень категорий §3.1 |
| GET | `/api/oac/compliance` | Сводка по организации |
| GET | `/api/oac/compliance/hosts/{id}` | Последний анализ хоста |
| GET | `/api/oac/compliance/analyses/{id}` | Конкретная версия анализа |

## UI

Кнопка **«Соответствие Приказам ОАЦ»** / пункт меню **Приказы ОАЦ** на Dashboard, Хосты, Хост, Сводный режим, Анализ, История, Отчёты, Baseline, Каталог.
