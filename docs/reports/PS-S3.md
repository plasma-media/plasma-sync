# PS-S3: HTTP API данных синхронизации

Дата: 2026-12-01. Основание: plasma-sync-server.md §3 (3.1 общие правила, 3.2
эндпоинты данных, 3.3 ошибки→SyncError, 3.4 лимиты, 3.5 exchange/long-poll)
поверх хранилища S2; эталоны протокола — 22-sync-contract.md («Требования к
self-hosted протоколу») и 28-sync-provider-api.md. Вход `/v1/login`, выдача
токенов и `/v1/devices` не делались — это S4; здесь middleware проверки токена
через интерфейс `Authenticator`, в тестах — фейковый источник токенов.

## Реализация

Пакет `internal/server`: api.go (маршруты, middleware, dataset, changes,
delete), staging.go (staging/блоки/commit), packets.go (PUT/GET пакетов,
Content-Digest), auth.go (интерфейс и storage-проверка токена), watch.go
(watcher long-poll + реестр «один long-poll на токен»), problems.go
(problem+json RFC 9457 с машинным `code`), limits.go (лимиты §3.4 в
`/v1/info.limits`), quota.go (`PLASMA_SYNC_MAX_STORAGE` → 507).

- **Эндпоинты §3.2**: `GET /v1/dataset` (`head:null` на пустом сервере, не
  404; предки — старейший первым, без головы), `GET /v1/dataset/changes`
  (long-poll), `POST /v1/stagings`, `PUT|GET /v1/stagings/{s}/blocks/{i}`,
  `POST /v1/dataset/head`, `PUT /v1/generations/{g}/packets/{id}`,
  `GET /v1/generations/{g}/packets`, `DELETE /v1/dataset?confirm=<serverId>`.
  `GET /v1/info` приведён к форме §3.2: `{server, version, protocols:[1],
  serverId, limits}` (было `{name, protocol}` — заменено по спецификации).
  `/v1/login`, `/v1/devices` не зарегистрированы (S4): 404.
- **CAS головы** по §3.2 с точным порядком шагов: (1) точный повтор текущей
  публикации → 200 с текущей ревизией среза (включая пакеты после публикации);
  (2) поколение уже в цепочке с другим staging → 409 generation_conflict —
  проверка идёт до CAS, поэтому срабатывает при любой `expectedRevision`;
  (3) `expectedRevision ≠ revision` → **412 revision_mismatch** → STALE_CHOICE;
  (4) родитель ≠ голова / родитель у пустого сервера → 409 generation_conflict
  («создать, только если пусто»); (5) блоки 0..N-1 не полны → 400
  staging_incomplete, staging исчез → 404 staging_expired → STALE_CHOICE;
  (6) commit → 201, повтор → 200. Замечание к формулировке задачи «409 при
  конфликте ревизии»: эталон §3.2/§3.3 требует именно `412 revision_mismatch`
  (409 оставлен для generation_conflict/bootstrap_required), реализовано по
  эталону.
- **Идемпотентный PUT пакета**: тот же `{g}/{id}` с теми же байтами → 200 с
  исходным `seq`, ревизия не двигается; 201 — новая запись. `id` сервер
  считает непрозрачным 64-символьным hex-ключом (в §3.2 список серверных
  проверок не включает равенство id=SHA-256 тела), поэтому «те же id с другими
  байтами → 409 object_conflict» достижим через провод и покрыт тестом;
  равенство id=sha256(body) остаётся конвенцией клиента, целостность тела
  проверяет `Content-Digest: sha-256=:…:` (RFC 9530), при наличии — иначе 400.
  *(По ревью изменено: id=sha-256 и Content-Digest обязательны — см. раздел
  «Исправления по PS-S3-review».)*
- **Старое поколение**: PUT в не-головное поколение → 409 bootstrap_required
  с текущей головой в problem (включая повторы после потерянного ACK —
  проверка стоит раньше поиска дубликата, как в S2-review); GET пакетов
  старого поколения → 410 (§3.3 «410 для старого поколения» →
  BOOTSTRAP_REQUIRED, сверки через reconcile); неизвестное поколение → 404.
- **Лимиты §3.4** с понятными ошибками: пакет 1 MiB, блок 256 KiB, ≤256
  блоков/индексов, JSON-тела 16 KiB, страница ≤64 пакетов и ≤4 MiB с
  минимумом одним пакетом и курсором `next`; всё отдаётся в `/v1/info.limits`.
  «Один long-poll на токен»: второй конкурентный → 429 rate_limited с
  `Retry-After` (остаток активного ожидания). `PLASMA_SYNC_MAX_STORAGE`
  (по умолчанию 1 GiB, байты или KiB/MiB/GiB/TiB): записи, добавляющие байты
  (пакеты и блоки), → 507 storage_full; чтение работает (§5). Лимиты
  «10 запросов/с» и «4 соединения на токен» объявлены в limits, но учитывает
  их S4 вместе с реальными токенами — в S3 нет per-token учётчика запросов.
  *(По ревью изменено: оба лимита enforced — см. раздел «Исправления по
  PS-S3-review».)*
- **Long-poll §3.5**: `since`/`timeout` (клэмп к максимуму 25 с из §3.2),
  200 `{serverId,revision}` при изменении, 204 по таймауту, отмена при
  закрытии соединения и при отзыве устройства — через контекст из
  `Authenticator.Authorize`; будит watcher после подтверждённого commit
  (пакет/голова/удаление). `/healthz` без auth; `/v1/*` требует
  `Plasma-Sync-Protocol: 1` при наличии заголовка, иначе 400
  protocol_unsupported.
- **Ошибки §3.3**: problem+json с `code`: unauthorized/revoked (401),
  protocol_unsupported (400), bootstrap_required (409), generation_conflict
  (409), revision_mismatch (412), staging_expired (404),
  staging_incomplete (400), invalid (400), object_conflict (409),
  too_large (413), rate_limited (429 + Retry-After), storage_full (507),
  generation_gone (410), not_found (404), internal (500). Ответы о наборе
  содержат `serverId` (dataset, changes, PUT, commit, delete и problems с
  головой).

Хранилище поверх S2 (сигнатуры S2 не менялись; все новые ошибки оборачивают
`ErrConflict`, поэтому регрессионные тесты S2 проходят без правок):

- типизированные конфликты `ErrRevisionMismatch`/`ErrGenerationConflict`/
  `ErrStagingIncomplete` ( CAS/поколения/блоки) для различения §3.3;
- `Commit` переработан под порядок шагов §3.2 (шаг 2 «поколение уже в
  цепочке» добавлен, CAS — шаг 3, исчезнувший staging сообщается после CAS
  как в эталоне);
- `PutBlock` сообщает `ErrNotFound` для отсутствующего staging внутри
  транзакции (было нарушение FK);
- новые методы: `Dataset` (голова + предки одной читающей операцией),
  `Revision` (счётчик для long-poll на пустом сервере), `PacketsPage`
  (страница с `excludeOwn`), `DeleteDataset` (одна транзакция: пакеты,
  поколения, staging каскадно, head из meta, revision++ — пробуждает
  long-poll и снова допускает первую публикацию с parent=null).

main.go собирает `Dependencies` c storage-backed `TokenAuthenticator`
(SHA-256 токена по таблице devices), watcher и quota. Отзыв устройства в
боевой конфигурации подействует на открытый long-poll только со следующего
запроса: push-отмену через контекст даёт интерфейс `Authenticator`
(проверена фейком в тестах), а in-process отзыв появляется в S4 вместе с
`DELETE /v1/devices/{id}`. `last_seen_at` устройства S3 не обновляет — это
решение S4 с его списком устройств. Обновлён README (форма `/v1/info`,
эндпоинты, `PLASMA_SYNC_MAX_STORAGE`).

## Проверки

Toolchain: /tmp/plasma-toolchain/go/bin/go (1.27.4, как в go.mod),
staticcheck /tmp/plasma-toolchain/bin/staticcheck (2026.2.2).

| Проверка | Результат |
| --- | --- |
| go test -count=1 ./... | PASS |
| go test -race -count=1 ./... | PASS |
| CGO_ENABLED=0 go test -count=1 ./... | PASS |
| go vet ./... | PASS |
| staticcheck ./... | PASS |
| gofmt -l . | пусто |
| git diff --check | PASS |

Тесты `internal/server` (conformance-набор по духу S6/§8): реальные SQLite +
фейковый источник токенов, каждый пункт — поведение через провод. Покрыто:
401 без токена на всех маршрутах данных, unauthorized/revoked, форма
`/v1/info` и протокольный заголовок, инспект набора с явным `head:null`,
staging/блоки/commit со всеми конфликтами, идемпотентный PUT пакета и
конфликт «тот же id — другие байты», старое поколение (409 bootstrap + 410
на чтение), лимиты размеров/страницы/JSON-тел, long-poll (таймаут 204,
пробуждение от записи, отмена по закрытию соединения, отмена по отзыву,
один на токен 429+Retry-After, валидация и клэмп параметров), квота 507 при
работающем чтении, удаление набора с confirm и повторной первой публикацией,
конкурентные публикации и конкурентные PUT пакетов.

## Conformance-мутации

Каждая мутация временно вносилась в код, прогонялся целевой тест, ожидался
FAIL, затем код восстанавливался из резервной копии и проверялся зелёным.
«FAIL» ниже — реально наблюдавшийся провал именно целевого теста.

| # | Мутация | Убит тест(ами) |
| --- | --- | --- |
| М1 | знак сравнения CAS в storage.Commit: `current != expected` → `current < expected` | FAIL: TestCommitRevisionMismatch, TestCreateOnlyIfEmpty (TestConcurrentHeadCommits выживает: единственный писатель SQLite всё равно даёт одного победителя — мутацию добивают первые два) |
| М2 | убрана проверка «создать, только если пусто» (`head=="" && parent!=null`) | FAIL: TestCreateOnlyIfEmpty (HTTP), TestCommitCreateOnlyIfEmpty (storage) |
| М3 | убрана отмена long-poll (`case <-ctx.Done()`) | FAIL: TestLongPollCancelOnDisconnect, TestLongPollRevocationCancels (каждый по таймауту ожидания) |
| М4 | убран таймаут long-poll (`case <-timer.C`) | FAIL: TestLongPollTimeoutReturns204 |
| М5 | `excludeOwn` игнорируется | FAIL: TestPacketsPagination |
| М6 | `upTo` игнорируется (всегда текущая ревизия) | FAIL: TestPacketsPagination — исходная проверка была слабой (лимит страницы маскировал мутацию), тест усилен обходом всех страниц под срезом |
| М7 | отключено сопоставление 409 object_conflict (→ 500) | FAIL: TestPutPacketIdempotent, TestConcurrentPacketPuts |
| М8 | убрана проверка «старое поколение → bootstrap» | FAIL: TestOldGenerationRequiresBootstrap (мутация и в обработчике, и в storage; мутация только storage добивается S2-тестом TestOldGenerationPacketRetryRequiresBootstrap — уровни дублируют друг друга) |
| М9 | убран реестр «один long-poll на токен» | FAIL: TestLongPollOnePerToken |
| М10 | убрана проверка квоты в PUT пакета | FAIL: TestStorageFullRejectsWrites |
| М11 | убрана проверка заголовка протокола | FAIL: TestInfoEndpointAndProtocolHeader |
| М12 | middleware пропускает авторизацию | FAIL: TestAuthRequired |
| М13 | убрана проверка group == группа головы | FAIL: TestPutPacketRejections |
| М14 | убран лимит размера JSON-тела в readBody | FAIL: TestStagingBlocksCommit (413 → 400) |
| М15 | убрана проверка confirm в DELETE /v1/dataset | FAIL: TestDeleteDataset |
| М16 | убрана проверка Content-Digest | FAIL: TestPutPacketRejections |
| М17 | убрана идемпотентность AppendPacket (дубликат читается как новая запись) | FAIL: TestPutPacketIdempotent, TestConcurrentPacketPuts |
| М18 | знак сравнения ревизии в long-poll (`rev > since` → `rev < since`, все три вхождения) | FAIL: TestLongPollWakesOnPublication, TestDeleteDataset |
| М19 | убран «минимум один пакет» в байтовом ограничении страницы | FAIL: TestPacketsPagination |

Выводы протокола мутаций: два теста пришлось усиливать по его результатам
(М6 — слабое утверждение; М8 — двойная защита уровней, у каждого уровня свой
убивающий тест). Мутация М1 показала, что конкурентный тест сам по себе не
различает знак сравнения — его добивают прямые CAS-тесты; в наборе оба.

## Границы и замечания

- Статусы 201/200 «новая запись или идемпотентный повтор» для PUT пакета
  выводятся сравнением `seq` с прочитанной до записи ревизией среза; при
  точной конкурентной записи того же пакета статус может быть косметически
  201 у нескольких запросов — все отвечают тем же `seq`, ревизия двигается
  один раз (проверено тестом).
- Квота проверяет размер живых файлов БД+WAL и только на эндпоинтах,
  добавляющих байты (пакеты, блоки): commit/staging не блокируются, чтобы не
  оставить уже загруженную публикацию в подвешенном состоянии.
  *(По ревью изменено: новое staging под исчерпанной квотой отклоняется,
  байт-в-байт повторы проходят — см. раздел «Исправления по PS-S3-review».)*
- `DELETE /v1/dataset` удаляет и незакоммиченные staging: их владельцы
  получают 404 staging_expired → STALE_CHOICE и начинают публикацию заново.
- Anchors `ancestors` — старейший первым, без самой головы (голова уже есть
  в `generation`); для дополнительного пустого назначения с parent=null
  список пуст.
- Long-poll удерживает одно соединение до 25 с (клэмп); WriteTimeout сервера
  30 с из S1 достаточен. Graceful shutdown ждёт активные запросы до 15 с из
  S1, затем закрывает — long-poll завершается отменой контекста.
- Не проверено: arm64-контейнер на arm64-железе, GitHub Actions, сквозной
  прогон с ТВ (T5), обратный прокси. Коммиты локальные; push не выполнялся.

## Исправления по PS-S3-review

Дата: 2026-12-01, ревью `a18fe48` коммита `0a8c060`. Исправлены все находки,
кроме боевого push-отзыва long-poll (остаётся за S4 по решению координатора:
интерфейс уведомления — контекст из `Authenticator.Authorize`, отменяемый
при отзыве, — сохранён и покрыт тестом с фейковым источником токенов).

1. **Согласованный ответ commit** (средняя). Ответ успешного commit больше
   не собирается из независимых чтений: дескриптор строится из неизменяемых
   строк staging и родительской цепочки (`storage.AncestorsOf`) с ревизией
   из той же транзакции `Commit`. Точный повтор (200) возвращает текущую
   ревизию среза из своей транзакции, как в S2. Если публикация удалена
   между commit и чтением staging, ответ откатывается к согласованному
   текущему состоянию. Тест `TestConsecutiveCommitsAnswerOwnCut`: A
   публикует ревизию 2, четыре конкурирующих преемника немедленно публикуют
   ревизию 3; ответ A всегда описывает только его собственную публикацию.
2. **Обязательная целостность пакета** (средняя). `PUT` пакета теперь
   требует `id == sha256(body)` (§3.2) и обязательный заголовок
   `Content-Digest: sha-256=:…:` (§3.1), обе проверки до записи; блоки
   проверяют digest при наличии. «Тот же id с другими байтами» через провод
   теперь невозможен (разные байты ⇒ другой sha-256): повтор с чужим id
   даёт 400 invalid, а 409 object_conflict остаётся инвариантом хранилища
   (S2-тесты). Хелпер тестов `putPacket` шлёт id и digest по спецификации.
3. **Дефекты квоты** (средняя). `POST /v1/stagings` проверяет квоту (новая
   запись отклоняется 507); повтор уже сохранённых пакета/блока
   байт-в-байт проходит под исчерпанной квотой (пре-чтение через новые
   `storage.Packet` и `Block`), новые байты — 507; commit уже
   застейдженной публикации остаётся разрешён. Тест переписан в две фазы
   (щедрая квота → тесная над той же БД).
4. **Per-token лимиты** (средняя). Реализованы `tokenLimiter`:
   скользящее окно 10 запросов/с и 4 одновременных запроса на устройство
   (long-poll держит слот всё ожидание, отмена освобождает слот при
   выходе из обработчика); 429 rate_limited с `Retry-After`. Бюджет
   ключуется по устройству: S4 выдаёт один токен на устройство.
5. **Отзыв long-poll** (средняя, интерфейс — S4). Ветка отмены различает
   источники: закрытое соединение (`r.Context()` отменён) завершается
   молча, а отзыв через контекст аутентификатора при живом соединении
   отвечает 401 revoked (раньше — пустой 200). Боевой `TokenAuthenticator`
   проверяет devices на каждый запрос; push-отмену при `DELETE
   /v1/devices/{id}` добавит S4 — контракт зафиксирован в комментарии
   интерфейса, тест ведёт тот же путь через фейк.
6. **Переполнение timeout** (низкая). Клэмп секунд выполняется до
   умножения на `time.Second`: `timeout=9223372036854775807` клэмпится к
   максимуму вместо мгновенного 204.
7. **Автоматические 404/405** (низкая). Маршрутизация переведена на
   диспетчеры по методу с fallback `/`: неверный метод отвечает
   problem+json с `Allow`, неизвестный путь — 404 problem+json (код
   `invalid`/`not_found`); HEAD разделяет GET-обработчик.

Мутации по находкам вносились по одной и откатывались восстановлением из
резервной копии; «упала» = целевой тест провалился именно на мутации.

| Находка | Тест | Мутация упала |
| --- | --- | --- |
| Согласованный revision/head commit | TestConsecutiveCommitsAnswerOwnCut | возврат к старой композиции (rev из Commit + позднее Dataset): FAIL на 2-й итерации из 60 |
| id = sha-256 тела | TestPutPacketRejections/id_not_the_body_sha | отключена проверка id: FAIL (201 вместо 400) |
| Обязательный Content-Digest пакета | TestPutPacketRejections (missing digest) | отсутствие digest разрешено: FAIL (201) |
| Digest блока при наличии | TestBlockDigestVerifiedWhenPresent | проверка удалена: FAIL (201) |
| Квота на создание staging | TestStorageFullRejectsWrites (new staging) | проверка удалена: FAIL (201) |
| Идемпотентный повтор пакета под квотой | TestStorageFullRejectsWrites (retry) | квота без исключения для повтора: FAIL (507 вместо 200) |
| Идемпотентный повтор блока под квотой | TestStorageFullRejectsWrites (block retry) | квота без исключения: FAIL (507) |
| 10 запросов/с на токен | TestPerTokenRateLimit | окно отключено: FAIL (200 вместо 429) |
| 4 соединения на токен | TestPerTokenConnectionLimit | слоты отключены: FAIL (200 вместо 429) |
| Определённый ответ отозванного poll | TestLongPollRevocationCancels | голый return: FAIL (пустой 200 вместо 401 revoked) |
| Клэмп timeout до переполнения | TestChangesParameterValidation | умножение до клэмпа: FAIL (204 через 149 мкс) |
| problem+json для 404/405 | TestRoutingProblems | текстовые ответы: FAIL (не problem+json) |
| **R1 ревьюера** (group в storage.Commit) | TestCommitRejectsForeignGroup | повторена: FAIL (201 вместо 409) |
| **R2 ревьюера** (pollers.leave) | TestLongPollSlotReleasedEarly | повторена: FAIL (429 после раннего wake) |

Замечания протокола: первая версия TestConsecutiveCommitsAnswerOwnCut не
ловила мутацию композиции (единственный преемник со сном ~1 мс попадал в окно
лишь в ~2% прогонов); тест усилен четырьмя «молотящими» преемниками без
сна — по замеру попадание 21/60 итераций, вероятность промаха всех ~1e-11,
на исправленном коде тест детерминированно зелёный (~0,25 с). Мутации квоты
проверены дважды: полным удалением проверки и хирургическим «квота без
исключения для повтора» — обе уронили тест на разных утверждениях.

Повторные проверки исправлений: go test -count=1 ./..., go test -race
-count=1 ./..., CGO_ENABLED=0 go test -count=1 ./..., go vet ./...,
staticcheck ./..., gofmt — PASS. Обе мутации ревьюера R1/R2 повторены на
новых тестах и подтвердили провал. Коммиты локальные; push не выполнялся.

За S4 остаются: `/v1/login`, `/v1/devices`, выдача токенов, боевой
push-отзыв long-poll из отзыва устройства, лимит попыток входа,
обновление `last_seen_at`. Per-token rps/соединения теперь enforced;
OpenAPI/фикстуры/прогон против контейнера — S6.
