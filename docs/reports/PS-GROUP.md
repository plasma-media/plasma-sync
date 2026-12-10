# PS-GROUP — сервер принимает смену group

Дата: 2026-12-10. Основание: задача PS-GROUP — `Repository.Commit`, шаг 4: при непустой голове staging обязан иметь `parent == head`, но group может отличаться; CAS по revision, шаги 1–3 и 5 не меняются; пустой сервер — как сейчас.

## Результат

- `internal/storage/repository.go`: из шага 4 убрано условие равенства group головы и staging (`group != s.GroupID`). Осталось только требование цепочки: при непустой голове `parent` обязателен и равен голове; при пустом сервере — первый публикация без `parent` (как раньше). Ошибки, коды и порядок шагов 1–3, 5 не изменились; схема БД не менялась (`generations.group_id` хранится построчно).
- Где group ещё закреплена:
  - `internal/server/packets.go` — проверка `probe.Group != head.GroupID` динамическая, относительно текущей головы: после смены пакеты старой group отклоняются (400 invalid), новой — принимаются. Правка PS-GROUP-2: проверка поколения выполняется раньше проверки group, поэтому пакет старой group в старом поколении после смены получает 409 bootstrap_required с текущей головой (клиент перечитывает голову), а не постоянный 400; повтор после потерянного ACK — то же. Старая group в новом поколении — по-прежнему 400 invalid.
  - `internal/server/staging.go` — group не закреплена: staging принимает любое имя группы, решения принимает commit.
  - Авторизация и приглашения (`internal/server/auth.go`, `identity.go`, `cmd/plasma-sync`) — ссылок на group нет.
  - Риск потери данных не найден: поколения и их group неизменяемы после commit; пакеты привязаны к generation; `CleanupStaging` удаляет только просроченные незакоммиченные staging; committed-данные старого поколения сохраняются. Останавливаться не потребовалось.
- Тесты (сначала красные, затем правка):
  - `internal/storage/group_switch_test.go`:
    - `TestCommitAcceptsGroupSwitch` — потомок с новой group и `parent == head` принят, голова сменилась;
    - `TestCommitGroupSwitchRejectsBrokenChains` — без `parent`, с чужим `parent` и с устаревшей revision отклонены (`ErrGenerationConflict`, `ErrRevisionMismatch`);
    - `TestSimultaneousGroupSwitchChildren` — два одновременных потомка с разными group → один победитель, один конфликт;
    - `TestGroupSwitchAncestorsCleanupAndRetry` — ancestors содержит старое поколение; пакеты только в новое поколение (старое — `ErrBootstrapRequired`); уборка удаляет только просроченный незакоммиченный staging и не трогает committed поколения обеих групп; точный повтор commit возвращает текущую ревизию;
    - `TestGroupSwitchSurvivesRestart` — перезапуск (повторное открытие БД) сохраняет голову, ancestors и ревизию.
  - `internal/server/groupswitch_test.go`: `TestGroupSwitchPacketGroups` — пакеты старой group 400 invalid, новой 201, старое поколение 409 bootstrap_required; GET /v1/dataset показывает новую группу и старое поколение в ancestors. `TestGroupSwitchLaggingPacketBootstrap` (PS-GROUP-2) — после смены пакет старой group в старом поколении, включая повтор после потерянного ACK, получает 409 bootstrap_required с новой головой; старая group в новом поколении — 400 invalid.
  - `internal/server/reviewfix_test.go`: `TestCommitRejectsForeignGroup` заменён на `TestCommitAcceptsGroupSwitch` (прежний regression R1 устаревший по новому требованию): смена group с `parent == head` принята, чужой `parent` по-прежнему конфликтует.
- `docs/openapi.yaml` точечно: описание `POST /v1/dataset/head` (parent должен быть текущей головой, публикация может сменить группу, старые поколения остаются ancestors), описание `PUT .../packets/{id}` (пакет с чужой group — 400 invalid), свойство `StagingRequest.group` (допустима смена группы при commit).
- CHANGELOG в репозитории отсутствует — обновлять нечего.

## Валидация

- Красный прогон до правки: все новые тесты падали (409 generation_conflict / 412 revision_mismatch вместо приёма смены).
- Go 1.27.5 (toolchain загружен для этого прогона; CI фиксирует 1.27.4): `go vet ./...` — PASS; `go test -race ./...` — PASS (cmd 31.1 c, server 56.6 c, storage 5.2 c и остальные пакеты).
- `docs/openapi.yaml` остаётся валидным JSON (проверено), `TestOpenAPIRouterParity` — PASS.
- `git diff --check` — PASS.

## Не проверено

- `scripts/conformance.py` (Docker-контейнер) не запускался; гейты задачи — только vet и race-тесты.
- Реальные серверы не трогались; push, тег и релиз не выполнялись.