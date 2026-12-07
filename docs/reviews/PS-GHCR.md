# PS-GHCR — публикация Docker-образа Plasma Sync

7 декабря 2026 года. Репозиторий `plasma-media/plasma-sync`, образ `ghcr.io/plasma-media/plasma-sync`.

## Выполнено

- Ветка влита в `main` через `git merge --no-ff` (коммит `601c39744d51285efdea3764b00e8fe06e19b353`). После успешного CI на этом коммите создан и отправлен первый аннотированный тег `v0.1.0`.
- Workflow `.github/workflows/ci.yaml` публикует `edge` при push в `main`, а стабильный Git-тег публикует теги образа `vX.Y.Z`, `vX.Y` и `latest`. Публикация использует `GITHUB_TOKEN` с `contents: read` и `packages: write` в задании сборки. Экшены закреплены полными SHA.
- Образ содержит OCI-метки `source`, `licenses=GPL-3.0` и `revision`. BuildKit публикует провенанс и SBOM для обеих платформ.
- В README добавлен пример Compose с образом `ghcr.io/plasma-media/plasma-sync:latest` и `network_mode: host` для mDNS на Linux.

## Проверка

- Локально прошли `actionlint` 1.7.9, `git diff --check` и `docker compose config --quiet` для примера из README.
- CI после слияния успешно опубликовал `edge` и проверил обе архитектуры. [Запуск CI для main](https://github.com/plasma-media/plasma-sync/actions/runs/47787787269)
- Релизный CI успешно опубликовал `v0.1.0`, `v0.1` и `latest` с одним OCI-индексом `sha256:8ce8f0bf551bbb4e2bcb58bd65d96fc51be4ae1feee1ae7c20c78dc53384c3e6`. Авторизованный `docker pull` загрузил `v0.1.0`, а `docker buildx imagetools inspect` подтвердил `linux/amd64`, `linux/arm64` и два манифеста аттестаций. Журнал BuildKit подтверждает генерацию SBOM для обеих платформ. [Запуск CI для v0.1.0](https://github.com/plasma-media/plasma-sync/actions/runs/47788506201)
- GitHub Actions предупредил об устаревшем Node.js 20 у закреплённых экшенов. В обоих запусках runner выполнил их на Node.js 24.

## Видимость пакета

GHCR создал пакет с приватной видимостью по умолчанию. Локальный `docker pull ghcr.io/plasma-media/plasma-sync:v0.1.0` вернул `unauthorized`, а локальный `docker buildx imagetools inspect` вернул HTTP 401 при запросе анонимного токена. Для анонимного скачивания владелец должен открыть пакет. Видимость осталась исходной. [Документация GHCR](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry)
