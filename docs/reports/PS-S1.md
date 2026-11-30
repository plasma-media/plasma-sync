# PS-S1: результат

Дата: 2026-12-01 (Asia/Almaty). Ветка: `alternativniy/ps-s1`.

## Сделано

Создан Go-сервис с конфигурацией из четырёх переменных окружения, проверкой
адресов и каталога, JSON-логами slog с фильтром секретов, `/healthz`, `/v1/info`,
HTTP-таймаутами, лимитом тела 1 MiB и graceful shutdown. SQLite открывается в
существующем доступном каталоге: WAL, FULL, foreign keys, busy timeout, миграция
001 в транзакции, пустая meta и user_version=1; повторный запуск идемпотентен,
будущая версия схемы отклоняется.

Добавлены nonroot distroless Dockerfile с кросс-компиляцией без CGO, встроенным
healthcheck и volume, Compose, CI тестов/vet/staticcheck и buildx без push,
полный текст GPL-3.0, README с инструкциями и замерами. Вход и API синхронизации
не реализованы согласно границе S1; резервирование будущих миграций относится к S2.

## Версии

- Go 1.27.4 — закреплён в go.mod, CI и Dockerfile; актуальность проверена по
  [официальному списку релизов](https://go.dev/dl/?mode=json).
- modernc.org/sqlite v1.63.0 — единственная прямая внешняя runtime-зависимость;
  [версия из Go proxy](https://proxy.golang.org/modernc.org/sqlite/@latest).
  Остальные записи go.mod — необходимые транзитивные зависимости SQLite.
- staticcheck 2026.2.2, модуль v0.8.2 — отдельный инструмент проверки,
  в runtime-зависимости не включён.
- Docker 29.10.1, Linux/amd64; distroless/static:nonroot, UID/GID 65532.

На хосте Go отсутствовал: для локальных проверок официальный архив Go распакован
в `/tmp/plasma-toolchain` после сверки опубликованного SHA-256.

## Проверки

Ниже команды выполнялись из корня задачи; для Go использован временный PATH
`/tmp/plasma-toolchain/go/bin`, для staticcheck — `/tmp/plasma-toolchain/bin`.

| Проверка / команда | Код выхода / результат |
| --- | --- |
| `go mod tidy` | 0 |
| `go test ./...` | 0, все пять пакетов успешно |
| `go vet ./...` | 0, замечаний нет |
| `go install honnef.co/go/tools/cmd/staticcheck@2026.2.2` | 0 |
| `staticcheck ./...` | 0, замечаний нет |
| `go build -trimpath -ldflags='-s -w' -o /tmp/plasma-sync-s1 ./cmd/plasma-sync` | 0 |
| `CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o /tmp/plasma-sync-s1-arm64 ./cmd/plasma-sync` | 0 |
| `docker compose config --quiet` | 0 |
| `docker build -t plasma-sync:ps-s1 .` (финальный прогон) | 0 |
| `docker buildx build --platform linux/amd64,linux/arm64 --output type=oci,dest=/tmp/plasma-sync-s1-multiarch.tar .` | 0, без push |
| Проверка ELF внутри OCI-слоёв через Python tarfile/struct | 0; amd64=62, arm64=183 |
| `docker run -d --name plasma-sync-s1-probe --mount type=volume,src=plasma-sync-s1-probe-data,dst=/data -p 127.0.0.1::8080 --health-interval=1s --health-start-period=0s plasma-sync:ps-s1` | 0 |
| `curl --fail --silent http://127.0.0.1:32768/healthz` | 0, `{"status":"ok"}` |
| `curl --fail --silent http://127.0.0.1:32768/v1/info` | 0, name/version/protocol соответствуют заданию |
| `docker exec plasma-sync-s1-probe /plasma-sync healthcheck` | 0; Docker health=`healthy` |
| `docker stop`, `docker inspect`, `docker start`, повторный healthcheck | 0; exit контейнера 0, БД открывается повторно |
| Запуск бинарника с занятым портом | ожидаемый код 1, понятное `address already in use` |
| Запуск с отсутствующим каталогом | ожидаемый код 1, понятное `data directory is unavailable` |
| Тесты каталога без прав записи и схемы из будущего | 0, отказ корректен |
| SIGTERM во время запроса с частично переданным телом | проверочный сценарий 0; ответ HTTP 200, exit процесса 0 |

Первый преждевременный запуск Docker-сборки до завершения `go mod tidy` дал код 1
из-за ещё не созданного go.sum; финальная сборка после появления lock-файла прошла.
При проверке multi-arch исправлены значения по умолчанию ARG TARGETARCH/TARGETOS,
которые перекрывали автоматические параметры buildx; финальный OCI проверен по ELF.
Проверочные контейнер и volume удалены; локальный образ и OCI-архив не публиковались.

## Замеры и границы проверки

Образ: **24 045 208 байт (22,93 MiB)** по docker image inspect .Size, локальный
размер Docker, не сжатый download. VmRSS контейнерного процесса: **16 212 kB
(15,83 MiB)** после 5 с с пустой БД, двух HTTP-запросов и healthcheck; PID на хосте
319115, измерен `/proc/319115/status`. Самостоятельный бинарник: 14 628 kB.
Результаты и способ повторения внесены в README, раздел «Замеры».

Не проверены выполнение arm64-образа на arm64-оборудовании, внешний reverse proxy
и GitHub Actions. CI только записан в репозитории; workflow не запускался,
push в GitHub и публикация образов не выполнялись.
