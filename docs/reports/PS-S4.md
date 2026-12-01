# PS-S4: пароль, устройства и исправления ревью

Дата: 2026-12-01. Реализация S4: `6019897`; исправления выполнены по
[PS-S4-review.md](PS-S4-review.md), коммит ревью `df1cef3`.
Пароль + mDNS, без кодов подключения, поверх S1–S3.

## Текущее поведение

- Env `PLASMA_SYNC_PASSWORD` заменяет сохранённый bcrypt cost 12 при каждом
  старте. Иначе `POST /v1/setup {password}` устанавливает его атомарно один раз:
  201, затем 409. Длина 1–72 **байта**, включая UTF-8.
- Setup требует `Content-Type: application/json` (charset допустим);
  text/plain, отсутствие типа, чужой Origin и cross-site дают **403** до
  установки пароля и расходования bcrypt. Origin сверяется с Host и схемой;
  браузерный Host разрешён для частного IP/localhost либо точного
  `PLASMA_SYNC_PUBLIC_URL`, в том числе за TLS-прокси. Это также отклоняет
  rebinding на произвольный домен с совпадающими Origin/Host.
  Небраузерным клиентам разрешено отсутствие Origin.
- `POST /v1/login {password,deviceName}` → 201 `{token,deviceId,serverId}`.
  Токен: 32 байта crypto/rand, base64url без padding, префикс pss_; в БД
  только SHA-256 полного wire-токена. deviceId относится к доступу, а не к ядру.
- `GET /v1/devices` → **массив** с
  id/name/createdAt/lastSeenAt/revokedAt/**current**; current=true только для
  вызывающего device grant. PATCH {name} и DELETE требуют bearer-токен.
  Имена — непустые UTF-8 строки ≤256 байт, токены/хеши списком не выдаются.
- Авторизация использует индексированный поиск SHA-256. Проверка устройства,
  регистрация отмены и durable revoke сериализованы одним мьютексом.
  Отзыв отменяет открытый long-poll с 401 revoked. Отмена storage-операции
  авторизованного запроса также отображается в 401 revoked, а не в 500;
  wake/timer в long-poll проверяют отзыв перед ответом.
- Основной limiter по IP: 1 запрос/с, неудачи дают backoff 1…32 с.
  Успех сбрасывает неудачи; 15 минут неактивности также сбрасывают их.
  IPv6 группируется по /64. Глобальный token bucket — 10/с с burst 10,
  **без глобального счётчика неудач**: один атакующий IP не замораживает вход
  остальным. До 4096 бакетов, при заполнении LRU-вытеснение, отклонённые
  глобальным smoothing запросы новых бакетов не создают. 429 + Retry-After.
- Без TRUST_PROXY используется RemoteAddr. При TRUST_PROXY=true — крайний
  **правый** IP всех строк XFF, включая несколько заголовков. Некорректный
  последний адрес откатывается к RemoteAddr. Модель: один доверенный прокси,
  прямой доступ к серверному порту закрыт; произвольная цепочка доверенных
  CIDR не заявляется.
- mDNS больше не использует wildcard responder из zeroconf.
  Новый DNS-SD responder принимает IPv4/IPv6 ancillary ifIndex и проверяет
  его **перед каждым ответом**, включая unicast. Source должен быть частным.
  Интерфейсы up/multicast без loopback, с RFC1918 IPv4, IPv6 ULA или
  IPv6 link-local. Глобальные IPv6 и публичные IPv4 фильтруются из записей,
  но не исключают интерфейс с частными адресами (исправление Б1).
  A/AAAA ответа — только адреса входящего интерфейса. Иные интерфейсы не
  получают ни serverId, ни внутренних адресов. TXT: protocol=1 и serverId.
  Переключатель PLASMA_SYNC_MDNS=false сохранён; ошибка mDNS не останавливает HTTP.
- Административный Unix socket остаётся в data-dir с правами 0600.
  Listen/Dial на Linux используют короткий путь через открытый FD каталога:
  /proc/self/fd/<fd>/admin.sock. Абсолютный data-dir длиннее sun_path
  больше не ломает запуск и push-отзыв CLI. FD жив до закрытия listener;
  flock и очистка stale socket сохранены.
- Логирование больше не редактирует подстроки в зависимости от значения
  env-пароля. Фиксированные сообщения и явно публичные поля
  method/route/addr/version сохраняются. Произвольные сообщения, ошибки и
  вложенные объекты сохраняют диагностический текст: заменяются только
  конкретные значения секретных env и runtime-токены pss_. Секретные атрибуты
  заменяются целиком. Постоянное сообщение о старте не зависит от пароля
  plasma/sync/listening/a (исправление Б2).
- Смена пароля через env или `password set` **сохраняет device grants**.
  Пароль разрешает будущий login, устройства отзываются явно через devices.
  Для компрометации всех разрешений нужно отозвать все устройства.
  При следующем старте env снова перекрывает значение CLI; документировано
  в README. CLI list/revoke и первичный детерминированный commit-тест сохранены.

## Находка → тест → проверенная мутация (f841e29, до Б1/Б2)

Все мутации запускались по одной в отдельных временных копиях; рабочие файлы
не мутировались. **Все 16 мутаций дали FAIL нужного утверждения, не ошибку
компиляции**. Первые 12 закрывают находки, последние 4 — выжившие мутации ревьюера.

| Находка | Regression-тест | Мутация и результат |
| --- | --- | --- |
| CSRF setup | TestSetupCSRF | Удалить CSRF gate → чужой text/plain ставит пароль с 201, FAIL |
| Публичный интерфейс с link-local | TestInterfaceIngressIsolation | Не исключать public global unicast → pub0 включён через fe80, FAIL |
| Wildcard unicast на публичном интерфейсе | TestInterfaceIngressIsolation | Игнорировать входящий ifIndex → public/unknown ingress раскрывает записи, FAIL |
| Источник DNS вне частной сети | TestInterfaceIngressIsolation | Удалить фильтр source → ответ на 8.8.8.8, FAIL |
| Переполнение IP-бакетов | TestAdmissionFloodDoesNotLockOtherIPs | Удалить LRU eviction → размер >4096, FAIL |
| Глобальная блокировка входа одним IP | TestAdmissionFloodDoesNotLockOtherIPs | Блокировать другой IP при наличии первого → legitimate denied, FAIL |
| serverId в login | TestLoginResponseContract | Убрать serverId → отсутствует identity сервера, FAIL |
| current в devices и массив §3.2 | TestLoginResponseContract | current=false для всех → нет текущего устройства, FAIL |
| XFF prefix spoof | TestLoginLimiterIPGlobalExponentialAndProxy; TestXFFRightmostAcrossHeaderLines | Брать values[0] → префикс атакующего принят, FAIL |
| 500 при отмене grant | TestRevokedDataRouteReturns401; TestRevocationMapsStorageCancellationTo401 | Удалить mapping отмены в internal → data route 500 вместо 401, FAIL |
| Длинный data-dir | TestLongDataDirectorySupportsAdminSocket | Bind напрямую по полному пути → invalid argument, FAIL |
| Словарный oracle в логах | TestDictionaryPasswordDoesNotChangeLogShape | Вернуть password-dependent изменение фиксированного msg → разная форма логов, FAIL |
| Перебор токенов через == | TestTokenUsesIndexedDigestLookup | Перебирать Devices и сравнивать string(hash)==string(sum) → spy фиксирует enumeration вместо lookup, FAIL |
| Гонка Authorize/Revoke | TestAuthorizeRevokeRegistrationIsSerialized | Перенести mutex после чтения БД → TryLock на точной границе чтения проходит, FAIL |
| Login не вызывает logins.result | TestLoginRouteRecordsFailures | Удалить вызов result → HTTP 401 не увеличивает backoff, FAIL |
| Env-пароль только first=true | TestEnvPasswordOverridesOnRestart | Писать env только один раз → процесс после рестарта не принимает новый пароль, FAIL |

Тест поиска токена проверяет **стратегию доступа**, а не шумный замер времени:
один индексированный lookup без enumeration/early-exit сравнения.
Тест гонки управляет паузой repository spy на чтении устройства; затем
проверяет удержание mutex, выполняет параллельный revoke и проверяет отмену
выданного контекста. Он не зависит от вероятности попадания планировщика в окно.
Тест result вызывает именно HTTP login handler с неверным паролем трижды и
проверяет рост счётчика и deadline; изолированный тест limiter больше не является
единственным доказательством. Процессный тест действительно запускает сервер
дважды с разными env, проверяет новый/старый пароль и сохранение прежнего токена.

mDNS-тест использует **эквивалент netns с фейковыми интерфейсами на границе
ingress**, а не старую заглушку RegisterProxy: private1/private2/public+link-local,
unicast/multicast metadata и public/private sources проходят через тот же reply,
который вызывается receive-loop перед socket.write. Проверяются реальные
DNS-пакеты: отсутствие любого ответа на public/unknown ingress и отсутствие
чужих A/AAAA в разрешённом ответе. ifIndex извлекается x/net PacketConn с
явно включённым ancillary control message, исходящий write сохраняет тот же
ifIndex. Сетевая namespace и физический ТВ не использовались.

## Проверки

Go 1.27.4: /tmp/plasma-toolchain/go/bin/go; staticcheck:
 /tmp/plasma-toolchain/bin/staticcheck с Go в PATH.

| Команда | Результат |
| --- | --- |
| go test ./... -race | PASS, все 6 пакетов |
| go vet ./... | PASS |
| staticcheck ./... | PASS |
| gofmt -l cmd internal, git diff --check | PASS |
| docker build -t plasma-sync:ps-s4-review-fix . | PASS, linux/amd64, без push |

Удалены zeroconf/backoff, DNS parser обновлён до miekg/dns v1.1.73;
x/net v0.57.0, x/crypto v0.54.0, версии закреплены в go.mod/go.sum.
README синхронизирован с изменениями контракта, лимитов, Origin/Host, XFF,
mDNS, socket и логов. Исходные проверки S1–S4, включая детерминированный commit
interleaving, продолжают проходить.

Локальный коммит создан, push и публикация не выполнялись.
Вне проверки: физический LAN/TV, arm64 runtime, внешняя TLS-конфигурация.
Docker bridge по-прежнему требует host networking или reflector для LAN mDNS.


## Повторное ревью bc6e432: Б1 и Б2

Решение задания уточняет политику Б1: подходящим считается интерфейс с RFC1918
IPv4 **или** ULA/link-local IPv6. Поэтому смешанный домашний интерфейс не
исключается из-за GUA или публичного IPv4; в объявления попадают только частные
адреса. Интерфейс только с публичными адресами молчит. Входные проверки ifIndex
и источника сохранены; link-local IPv6 сам по себе теперь допускает интерфейс
по прямому решению задания. Это заменяет прежнюю политику полного исключения.

Для Б2 восстановлены читаемые тексты ошибок и произвольных сообщений.
Секретные значения PASSWORD/TOKEN/SECRET из env экранируются для regexp и
маскируются в один проход; токены pss_ распознаются даже без регистрации в env.
Вложенные структуры очищаются после JSON-декодирования, ошибки — через Error().
Фиксированные события и публичные метаданные остаются независимыми от пароля,
чтобы не вернуть dictionary oracle сообщения о старте.

| Находка | Тест | Проверенная мутация → результат |
| --- | --- | --- |
| Б1: RFC1918 + GUA выключают mDNS | TestDualStackLANAdvertisesOnlyPrivateAddresses | Вернуть полное исключение при global unicast → FAIL: LAN disabled |
| Б1: адреса GUA/public IPv4 в записях | тот же | Удалить фильтр частных адресов → FAIL: лишние публичные адреса |
| Б2: ошибка целиком скрыта | TestStartupAndCLIErrorsRemainReadable | Заменить Error() на целый REDACTED → FAIL: actionable diagnostic hidden |
| Б2: env-пароль попадает в ошибку | тот же | Убрать сбор секретных env → FAIL: credential leaked |
| Б2: runtime-токен попадает в ошибку | тот же | Выключить распознавание pss_ → FAIL: credential leaked |

Все пять мутаций запускались отдельно во временных копиях, каждая дала провал
нужного утверждения, без ошибок компиляции. Дополнительно процессный
TestStartupDiagnosticsExposeCauseWithoutCredentials запускает настоящий main:
занятый TCP-порт даёт читаемое address already in use, недоступный DATA_DIR —
permission denied, а пароль и runtime-токен, специально включённые в путь,
не выводятся. Проверка прав каталога пропускается для root, который обходит
эти права; unit-тест диагностики от UID не зависит.

Финальные go test ./... -race, go vet ./... и staticcheck ./... — PASS.
README обновлён. Локальный коммит без push; Docker build в этой доработке
не запускался (не требовался заданием).
