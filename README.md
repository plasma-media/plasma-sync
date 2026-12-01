# Plasma Sync

Self-hosted сервер синхронизации Plasma TV на Go и SQLite. **В разработке**:
доступны каркас S1, хранилище S2 и HTTP API данных S3 (один набор данных на
сервер). Вход по паролю и токены устройств (S4) ещё не реализованы: данные
эндпоинты отвечают 401, пока в БД нет устройств. Лицензия —
[GPL-3.0](LICENSE).

## Запуск

```sh
docker compose up --build -d
curl --fail http://127.0.0.1:8080/healthz
curl --fail http://127.0.0.1:8080/v1/info
docker compose logs plasma-sync
docker compose down
```

Compose собирает локальный образ, сохраняет БД в именованном volume и публикует
порт только на loopback. Для внешнего доступа поставьте обратный прокси с HTTPS;
сам сервер слушает HTTP. `docker compose down` сохраняет данные.
Процесс работает как UID/GID 65532; при bind mount создайте каталог заранее и
разрешите этому пользователю запись. Отсутствующий или недоступный каталог — ошибка
старта. В образе `/data` подготовлен для nonroot; новый именованный volume
наследует его права.

## Конфигурация

| Переменная | По умолчанию | Значение |
| --- | --- | --- |
| `PLASMA_SYNC_ADDR` | `:8080` | Адрес HTTP `host:port`, порт 1–65535; IPv6 в скобках |
| `PLASMA_SYNC_DATA_DIR` | `/data` | Существующий абсолютный путь к доступному для записи каталогу |
| `PLASMA_SYNC_PUBLIC_URL` | пусто | Необязательный внешний HTTP(S) origin без credentials, пути, query и fragment |
| `PLASMA_SYNC_TRUST_PROXY` | `false` | Строго `true`/`false`; заготовка для будущих обработчиков за доверенным прокси |
| `PLASMA_SYNC_MAX_STORAGE` | `1GiB` | Предел объёма файлов БД (байты или `KiB`/`MiB`/`GiB`/`TiB`); запись сверх → `507 storage_full`, чтение работает |

Для `PUBLIC_URL` HTTP допускается только с буквальным частным IP (RFC 1918 / IPv6
ULA); для доменных имён используйте HTTPS. Проверка адресов ТВ остаётся задачей
клиента. В S1 `PUBLIC_URL` и `TRUST_PROXY` валидируются и сохраняются в конфигурации;
обработчики пока не используют forwarded-заголовки.

Логи — JSON в stderr (`log/slog`). Окружение целиком не логируется. Атрибуты с
`PASSWORD`, `TOKEN`, `SECRET` в имени фильтруются без учёта регистра; строковые
значения таких переменных окружения скрываются также в сообщениях и ошибках.
Фильтр фиксирует окружение при запуске.

## HTTP и хранение

- `GET /healthz` → `200 {"status":"ok"}`, при недоступности БД — 503.
- `GET /v1/info` → `{"server":"plasma-sync","version":"dev","protocols":[1],"serverId":"…","limits":{…}}`.
  Версию можно задать при сборке через Docker `--build-arg VERSION=...`.
- API данных v1 (токен устройства обязателен, `Authorization: Bearer`):
  `GET /v1/dataset`, `GET /v1/dataset/changes?since=&timeout=` (long-poll),
  `POST /v1/stagings`, `PUT /v1/stagings/{s}/blocks/{i}`,
  `GET /v1/stagings/{s}/blocks/{i}`, `POST /v1/dataset/head`,
  `PUT /v1/generations/{g}/packets/{id}`, `GET /v1/generations/{g}/packets`,
  `DELETE /v1/dataset?confirm=<serverId>`. Ошибки — `application/problem+json`
  (RFC 9457) с машинным полем `code`, включая автоматические 404/405.
  Клиент шлёт `Plasma-Sync-Protocol: 1`; иные версии — `400 protocol_unsupported`.
  Запись пакета требует `id` = SHA-256 тела и заголовок
  `Content-Digest: sha-256=:…:`; для блоков digest проверяется при наличии.
  `POST /v1/login` и `/v1/devices` появятся в S4.
- Лимит тела запроса — 1 MiB (пакет), блок — 256 KiB, JSON-тела — 16 KiB,
  страница пакетов — 64 пакета / 4 MiB; превышение → 413. На токен —
  10 запросов/с и 4 одновременных запроса (long-poll держит один),
  один long-poll; превышение → 429 с `Retry-After`.
- Таймауты: заголовки 5 с, чтение 15 с, запись 30 с, idle 60 с.
- SIGINT/SIGTERM прекращают приём соединений и дают активным запросам до 15 с;
  затем соединения закрываются. Compose даёт процессу 20 с до SIGKILL.
- `/data/plasma-sync.db`: SQLite без CGO, WAL, synchronous=FULL,
  foreign_keys=ON, busy_timeout=5000, одно соединение.
- Встроенные миграции 001–003 создают meta, devices, stagings, blocks,
  generations и packets; текущая `user_version=3`, seq пакета равен revision записи.
  Перед каждым шагом создаётся
  согласованная копия `backups/pre-v<N>-<unique>.db`; при ошибке копирования
  миграция не выполняется. Повторный запуск сохраняет данные; более новая схема
  отклоняется. Копия пишется во временный файл, синхронизируется и атомарно
  публикуется через Linux renameat2(RENAME_NOREPLACE), затем синхронизируется каталог.
  На других ОС используется hard link и удаление временного имени. Если файловая
  система не поддерживает hard links, имя резервируется через O_CREATE|O_EXCL
  перед rename: существующая копия защищена от перезаписи, но при аварии между
  резервированием и rename может остаться пустой файл назначения.
  PRAGMA восстанавливаются при замене соединения.
- Репозиторий хранит только bcrypt-хеш пароля (cost ≥12) в `meta.password_hash`
  и SHA-256 токенов в devices; таблицы кодов подключения нет. Вход реализуется в S4.
- Незакоммиченные staging старше 7 суток удаляются при старте и каждый час.
  Опубликованные поколения и их блоки сохраняются; политика удаления старых
  поколений пока не определена.

Согласованная резервная копия без остановки сервера:

```sh
docker compose exec plasma-sync /plasma-sync backup /data/backups/manual.db
```

Назначение должно отсутствовать, родительский каталог должен существовать.
Копия содержит парольный хеш и данные: файл создаётся с правами 0600.
Команда открывает хранилище обычным способом, включая необходимые миграции.
Для восстановления остановите сервер, сохраните текущие файлы, замените
`plasma-sync.db` копией и уберите старые `plasma-sync.db-wal`/`plasma-sync.db-shm`
перед запуском. Копирование одного живого файла БД не заменяет эту команду.

Проверка контейнера выполняется самим бинарником: `/plasma-sync healthcheck`.
Она учитывает `PLASMA_SYNC_ADDR`, заменяет wildcard на loopback, не использует
HTTP proxy из окружения и завершается ненулевым кодом при ошибке/таймауте.

## Разработка и CI

Go **1.27.4** ([стабильный релиз](https://go.dev/dl/?mode=json), проверено 2026-12-01)
закреплён в go.mod, Dockerfile и CI. Прямые зависимости —
`modernc.org/sqlite v1.63.0`, `golang.org/x/crypto v0.50.0` (bcrypt)
и `golang.org/x/sys v0.49.0` (атомарная публикация backup на Linux);
транзитивные зависимости зафиксированы в go.mod/go.sum. Actions закреплены полными SHA.

```sh
go test ./...
go vet ./...
go install honnef.co/go/tools/cmd/staticcheck@2026.2.2
staticcheck ./...
CGO_ENABLED=0 go build -o bin/plasma-sync ./cmd/plasma-sync
docker build -t plasma-sync:local .
```

GitHub Actions проверяет тесты, vet, staticcheck 2026.2.2 (v0.8.2) и собирает
buildx-образ для linux/amd64 и linux/arm64 без push. Workflow добавлен в репозиторий;
запуск GitHub Actions и публикация в рамках S1 не выполняются.

## Замеры

Замеры S1 от **2026-12-01** (Asia/Almaty), Linux/amd64, Docker 29.10.1,
Go 1.27.4, sqlite v1.63.0, версия бинарника `dev`:

| Показатель | Результат |
| --- | --- |
| Размер образа (`docker image inspect --format '{{.Size}}' plasma-sync:ps-s1`) | 24 045 208 байт, 22,93 MiB; локальный размер Docker, не размер скачивания |
| RAM контейнерного процесса (`/proc/<State.Pid>/status`, VmRSS) | 16 212 kB, 15,83 MiB после 5 с, двух HTTP-запросов и healthcheck |
| RAM самостоятельного бинарника (VmRSS) | 14 628 kB, 14,29 MiB после запуска и healthcheck |

Это одиночные замеры каркаса с пустой БД, без синхронизации и нагрузки. Для
повторения запустите контейнер, выполните healthcheck, получите PID командой
`docker inspect --format '{{.State.Pid}}' <container>` и прочитайте `VmRSS` в
`/proc/<pid>/status` на Docker-host.

Локально проверены тесты, vet, staticcheck, сборка Docker, запуск с новым volume
под UID 65532, оба HTTP-ответа, встроенный HEALTHCHECK (`healthy`), остановка с
кодом 0 и перезапуск над существующей БД. Проверены ошибки занятого порта,
отсутствующего/недоступного каталога и SIGTERM во время получения тела запроса:
активный запрос завершился HTTP 200, процесс — кодом 0.

Multi-arch buildx-сборка прошла локально с экспортом в OCI-архив без push;
ELF-заголовки бинарников проверены: amd64=62, arm64=183.

Не проверены запуск arm64-контейнера на arm64-оборудовании, реальный обратный
прокси и GitHub Actions. Публикация образа и push в GitHub не выполнялись.
