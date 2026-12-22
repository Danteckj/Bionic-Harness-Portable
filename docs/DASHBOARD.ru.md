# Dashboard / Project Supervisor — переносимый статический режим

Патч устанавливает связку в существующий checkout. Не копируйте реальные state, evidence, архивные сессии, LaunchAgents, секреты или утверждения о текущих моделях. `dashboard/` содержит проверенные исходники Stage4, `current/` — Harness 3.2.1. Обновите именно соответствующие файлы portable копии, не рабочую установку.

## 1. Инициализация (явная команда)

```zsh
/usr/bin/python3 current/portable_dashboard.py init --dashboard-root "$PWD/dashboard"
```

Владелец checkout — текущий пользователь; нет ссылок и небезопасных групповых разрешений. `dashboard/evidence`, `evidence/supervisor`, `evidence/dashboard` создаются приватными (`0700`), HTML (`0600`) содержит честное OFFLINE/не измерено. Повторный init не перезаписывает существующий файл. Если старые evidence каталоги были включены в checkout с публичным режимом, не меняйте права действующей системы — используйте чистый portable checkout без этих каталогов.

```zsh
/usr/bin/python3 current/portable_dashboard.py publish --dashboard-root "$PWD/dashboard"
```

Вызов только существующего статического renderer `--evidence-only --refresh 30`. Никаких HTTP серверов, Strata live-probe, model load, новых сессий или dispatch. Готовый локальный файл `dashboard/evidence/dashboard/stage4-local.html` обновляется атомарно. Вся папка evidence исключается из Git. Если исторический Stage4 pilot fixture не предоставлен, показываются только подтверждённые доступные сведения и пустые/неизвестные данные; нельзя принимать старый artifact/transport или включать legacy registry. Сам legacy gateway продолжает отказывать при отсутствии его исходной проверенной fixture.

## 2. Живой наблюдатель — только для заранее зарегистрированной реальной задачи

После подтверждённой native Bionic handoff, получения ID сессии и действующего immutable TASK/CHECKPOINT оператор запускает существующий monitor один раз:

```zsh
STATE="$HOME/Library/Application Support/BionicHarnessPortable/state"
CONFIG="$HOME/Library/Application Support/BionicHarnessPortable/runtime.json"
/usr/bin/python3 -B current/supervisor_live.py \
  --config "$CONFIG" --state "$STATE" --project my-project \
  --task "$STATE/supervisor-active.json" --once \
  --skip-resource-probe --dashboard-root "$PWD/dashboard" --publish-dashboard
```

`--output` по умолчанию checkout-relative `dashboard/evidence/supervisor/progress.json`, при `--publish-dashboard` разрешён только точно этот файл выбранного root; вручную указанный иной `--output` без publish остаётся прежней CLI возможностью. `--skip-resource-probe` не пытается SSH/resource measurement, RAM/VRAM остаются UNKNOWN. Bionic/LM CLI читаются через действующую штатную связку только для явно согласованной задачи. Peer mapping и реальные LM Link/SSH окружения требуется подтвердить на новой машине. `--recovery-monitor` добавляет **наблюдение** текущей `RecoveryManager(allow_recovery=False)`, не перезапускает приложение, не посылает новый prompt и не выполняет действие восстановления. Потребуется native операторский handoff для разрешённого восстановления, сверка текущей сессии, checkpoint и защиты от дублей. До LIVE проверки автоматическое восстановление не обещано.

## 3. Необязательный launchd-кандидат

```zsh
/usr/bin/python3 current/portable_dashboard.py plist \
  --dashboard-root "$PWD/dashboard" --state "$STATE" --config "$CONFIG" \
  --task "$STATE/supervisor-active.json" --project my-project \
  --destination "$STATE/portable-monitor.plist" --recovery-monitor
```

Генерирует файл **в приватном state, не в LaunchAgents**; `RunAtLoad=false`, интервал 30 секунд, stdout/stderr в private state. Не вызывает launchctl и не загружает его. Существующий destination не перезаписывается. Только после проверки фактической native-сессии, правильного model/peer mapping, политики действий восстановления и отсутствия второго работающего supervisor можно отдельно согласовать регистрацию ровно одного наблюдателя. Не запускайте кандидата на устаревшем `supervisor-active.json`. Удаление файла-кандидата не изменяет никаких процессов. Для реально зарегистрированного наблюдателя требуется отдельная штатная отмена по его точному Label после подтверждённого idle; генератор этим не занимается.

## Доказательства

Проверено offline: 7/7 новых synthetic tests (инициализация/повтор, static publish, failure preservation, symlink/hardlink/private mode, unloaded plist, relative path) плюс 4/4 прежних supervisor_live synthetic tests. Изолированная копия настоящего Stage4 renderer с исходниками, без fixture/state, отрисовала 7472 байта HTML, маркер Project Supervisor 3.2 присутствует. Никакой активной Bionic, LM Studio или модели не затронуто. **OFFLINE_PASS**. Native handoff / live monitor/recovery on new host: **NOT_RUN**.
