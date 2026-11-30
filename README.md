# Plasma Sync

Self-hosted сервер синхронизации Plasma TV на Go и SQLite. **В разработке**:
сейчас доступен каркас S1, один набор данных на сервер. API синхронизации и вход
ещё не реализованы. Лицензия — [GPL-3.0](LICENSE).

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
- `GET /v1/info` → `{"name":"plasma-sync","version":"dev","protocol":1}`.
  Версию можно задать при сборке через Docker `--build-arg VERSION=...`.
- Лимит тела запроса — 1 MiB, превышение → 413, включая chunked-тела.
- Таймауты: заголовки 5 с, чтение 15 с, запись 30 с, idle 60 с.
- SIGINT/SIGTERM прекращают приём соединений и дают активным запросам до 15 с;
  затем соединения закрываются. Compose даёт процессу 20 с до SIGKILL.
- `/data/plasma-sync.db`: SQLite без CGO, WAL, synchronous=FULL,
  foreign_keys=ON, busy_timeout=5000, одно соединение.
- Встроенная миграция 001 создаёт пустую `meta(key, value)` и ставит
  `PRAGMA user_version=1` в одной транзакции. Повторный запуск сохраняет данные;
  более новая схема отклоняется. Резервирование перед будущими миграциями и
  остальные таблицы относятся к S2.

Проверка контейнера выполняется самим бинарником: `/plasma-sync healthcheck`.
Она учитывает `PLASMA_SYNC_ADDR`, заменяет wildcard на loopback, не использует
HTTP proxy из окружения и завершается ненулевым кодом при ошибке/таймауте.

## Разработка и CI

Go **1.27.4** ([стабильный релиз](https://go.dev/dl/?mode=json), проверено 2026-12-01)
закреплён в go.mod, Dockerfile и CI. Единственная прямая внешняя зависимость —
`modernc.org/sqlite v1.63.0`; транзитивные зависимости зафиксированы в go.mod/go.sum.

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
