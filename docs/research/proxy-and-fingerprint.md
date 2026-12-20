# Исследование архитектуры AliasMode: Прокси, GeoIP, Отпечатки, WebRTC и Расширения

> **Назначение документа:** практическое инженерное руководство для проектирования и реализации сетевого и антидетект-ядра **AntiDebrowser** на чистом Rust (`tokio` / `hyper` / `reqwest` / `rustls`) исключительно под Chromium (без Firefox/Camoufox и без облачной инфраструктуры AliasMode).
>
> **Источники исследования (strictly read-only):** `/Volumes/YurySSD/Мои приложения/AliasMode/upstream/` и `/Volumes/YurySSD/Мои приложения/AliasMode/chromium-upstream/`.

---

## Содержание

1. [Главный архитектурный вывод: на чём реально держится AliasMode](#1-главный-архитектурный-вывод-на-чём-реально-держится-aliasmode)
2. [Модуль 1: Парсинг, нормализация и маскирование прокси](#2-модуль-1-парсинг-нормализация-и-маскирование-прокси)
3. [Модуль 2: Локальный прокси-мост (Loopback Proxy Relay)](#3-модуль-2-локальный-прокси-мост-loopback-proxy-relay)
4. [Модуль 3: Проверка прокси, диагностика ошибок и GeoIP](#4-модуль-3-проверка-прокси-диагностика-ошибок-и-geoip)
5. [Модуль 4: Отпечатки (Fingerprint), аттестация и перенос в Chromium](#5-модуль-4-отпечатки-fingerprint-аттестация-и-перенос-в-chromium)
6. [Модуль 5: Защита от утечек WebRTC и скрытие автоматизации](#6-модуль-5-защита-от-утечек-webrtc-и-скрытие-автоматизации)
7. [Модуль 6: Управление расширениями (ZIP / CRX2 / CRX3 / Web Store / Встроенные)](#7-модуль-6-управление-расширениями-zip--crx2--crx3--web-store--встроенные)
8. [Честная матрица совместимости: Stock Chromium / CfT vs Patched Chromium](#8-честная-матрица-совместимости-stock-chromium--cft-vs-patched-chromium)
9. [Рекомендуемая архитектура AntiDebrowser на Rust](#9-рекомендуемая-архитектура-antidebrowser-на-rust)

---

## 1. Главный архитектурный вывод: на чём реально держится AliasMode

Ключевое открытие анализа кодовой базы AliasMode: **AliasMode НЕ подменяет отпечаток через JS-инъекции, MV3-расширение или CDP-эмуляцию.**

Вся система антидетекта Chromium в AliasMode опирается на **два кастомно пропатченных бинарника Chromium**:

1. **CloakBrowser** (v145 на macOS / v146 на Win/Linux) — legacy-рантайм.
2. **AliasMode Chromium 155** (`v155.0.8059.85-aliasmode.5`) — форк открытого проекта **Apostate** (GPL-3.0, `chromium-upstream/`), содержащий **~150 C++-патчей** (`patches/0001`..`0173`), которые меняют значения прямо в C++-коде Blink/Chromium/V8/WebRTC/ANGLE/Net.

В частности, все флаги вида `--fingerprint=SEED`, `--fingerprint-platform=*`, `--fingerprint-screen-width/height=*`, `--fingerprint-timezone=*`, `--fingerprint-locale=*`, `--fingerprint-hardware-concurrency=*`, `--fingerprint-storage-quota=*`, `--fingerprint-noise`, `--fingerprint-webrtc-ip=*`, `--aliasmode-window-label=*`, `--aliasmode-keep-alive` — **нестандартные C++-флаги**, которые **стандартный Chromium / Chrome for Testing молча игнорирует**.

При этом в AliasMode есть огромная инженерная ценность на уровне менеджера, которая **полностью переносима на Rust и работает с любым Chromium** (включая стандартный Chrome for Testing):
- локальный loopback proxy relay (HTTP + SOCKS5 RFC 1928/1929 без утечки DNS и без передачи паролей в CLI/расширение);
- честная проверка прокси через тот же relay с детекцией bypass и ротации;
- многоисточниковый GeoIP + офлайн-таблица `Country/Timezone -> BCP-47 Locale`;
- двухслойная защита WebRTC (`--force-webrtc-ip-handling-policy` + запись `Default/Preferences`);
- стелс-сбор отпечатка через сырой CDP WebSocket (без Playwright-атача ко всем вкладкам и без внешнего сетевого трафика);
- контроль размеров окна (`watchWindowFit`), чтобы окно не превышало заявленный экран;
- чистый менеджер расширений с верификацией подписей CRX2/CRX3 и загрузкой из Chrome Web Store.

---

## 2. Модуль 1: Парсинг, нормализация и маскирование прокси

Источники: `upstream/proxy.ts`, `upstream/ip.ts`, `upstream/types.ts`, `upstream/proxy-bulk.ts`, `upstream/proxy-replacements.ts`.

### 2.1. Каноническая модель данных

В AliasMode любая точка входа (UI, импорт, API, БД) обязана прогонять ввод через единый нормализатор. Запуск браузера никогда не угадывает протокол из произвольной строки; битые прокси из старых данных помещаются в карантин (`proxyError`) и блокируют запуск профиля.

| Поле | Тип в TS | Тип в Rust | Инварианты |
|---|---|---|---|
| `type` / `scheme` | `"http" \| "https" \| "socks5"` | `enum ProxyScheme { Http, Https, Socks5 }` | `"socks"` → `Socks5`; пустой fallback → `Http`; всё остальное (включая `socks5h`, `socks4`, `direct`, `pac`) — ошибка валидации |
| `host` | `string` | `String` (валидированный hostname или `IpAddr`) | Сняты внешние `[` `]` у IPv6; запрещены пробелы, `\x00-\x1f`, `\x7f`, `[\[\]\\/@?#%]`; если содержит `:` — обязан быть валидным IPv6 |
| `port` | `string` | `u16` | Строго цифры, диапазон `1..=65535` |
| `user` | `string` | `String` | `trim()`. Если пустой при непустом `pass` → ошибка (`password requires a non-empty username`) |
| `pass` | `string` | `SecretString` (или wrapper с redacted `Debug`) | **Не триммится** (пробелы в пароле сохраняются!) |

### 2.2. Поддерживаемые форматы ввода

| Формат | Пример | Правила разбора |
|---|---|---|
| Стандартный URL | `socks5://user:p%40ss@1.2.3.4:1080` | Определяется по regex `^[a-z][a-z0-9+.-]*://`. Схема в URL **перекрывает** отдельно переданный `type`. Запрещены `pathname` (кроме `/`), `search`, `hash`. `username`/`password` проходят percent-decoding (битый `%zz` → ошибка). |
| Legacy `host:port` | `1.2.3.4:8080` | Разбор по `:`, `user=""`, `pass=""`. |
| Legacy `host:port:user:pass` | `proxy.io:8080:usr:p:a:s:s` | **Критично:** пароль может содержать двоеточия — всё после `user:` склеивается обратно (`parts[port_idx+2..].join(":")`). |
| Bracketed IPv6 legacy | `[2001:db8::1]:1080:user:pass` | Regex `^\[([^\]]+)\]:(\d+)(?::([^:]*)(?::(.*))?)?$`. Скобки допустимы **только** вокруг валидного IPv6. |
| Unbracketed IPv6 legacy | `2001:db8::1:1080:user:pass` | Ищется `portIndex` среди `[parts.len() - 3, parts.len() - 1]`, где `parts[idx]` — цифры, а `parts[0..idx].join(":")` — валидный IPv6. |
| Массовый ввод (bulk) | CSV (`profileId` или `username`, `type,host,port,user,pass`), `oldProxy,newProxy` или построчный список | `proxy-bulk.ts` + `proxy-replacements.ts`. |

### 2.3. Маскирование секретов и идентификация

| Функция в AliasMode | Назначение | Безопасность |
|---|---|---|
| `proxyHostPort(proxy)` | `host:port` (для IPv6: `[host]:port`) | **Единственная форма для UI-списков, логов, API-ответов и отчётов диагностики.** Никогда не включает `user`/`pass`. |
| `proxyIdentityKey(proxy)` | `JSON.stringify([type, normalized_lowercase_host, port, user, pass])` | **Только в памяти** (дедупликация в bulk-проверке, сравнение «изменился ли прокси»). В Rust — `Hash`/`Eq` или SHA-256 от кортежа. |
| `proxyLegacyString(proxy)` | `host:port[:user:pass]` | Только для модального окна редактирования и явного экспорта. |
| `proxyUrl(proxy)` | `scheme://[enc(user):enc(pass)@]host:port` | Только для передачи в локальный клиент (никогда не попадает в CLI Chromium при работе через relay!). |

### 2.4. Канонизация IP (`ip.ts`)

Критична для сравнения `egress_ip == direct_ip` (детекция bypass) и детекции ротации:
- Снимает `[` и `]`.
- Для IPv4 нормализует ведущие нули октетов (`010.0.0.1` → `10.0.0.1`).
- Для IPv6 приводит к RFC 5952 compressed lowercase.
- **Сворачивает IPv4-mapped IPv6:** `::ffff:192.0.2.1` → `192.0.2.1` (в Rust: `Ipv6Addr::to_ipv4_mapped()`).

---

## 3. Модуль 2: Локальный прокси-мост (Loopback Proxy Relay)

Источники: `upstream/proxy-relay.ts`, `upstream/geoip.ts` (`openSocks5Tunnel`), `upstream/launcher.ts`.

### 3.1. Зачем нужен локальный relay (и почему НЕ MV3 `onAuthRequired`)

В коде AliasMode прямо задокументированы три причины отказа от других подходов:
1. **Стандартный Chromium игнорирует `user:pass@` в `--proxy-server`**, показывая диалог авторизации или падая с `407`.
2. **MV3-расширение с `chrome.webRequest.onAuthRequired` ненадёжно:** при залповой загрузке SPA (например, LinkedIn) service worker просыпается/отвечает медленнее сетевых потоков, часть запросов падает с `ERR_INVALID_AUTH_CREDENTIALS`, и сайт сбрасывает сессию через пару секунд.
3. **Секреты не попадают в argv процесса Chromium** (`ps aux`, `chrome://version`, NetLog), а работа не зависит от того, пропатчен ли бинарник Chromium под SOCKS5-авторизацию.

**Схема работы:**
```
Chromium (--proxy-server=http://127.0.0.1:<relay_port>)
    │  (plain HTTP / HTTPS CONNECT, без авторизации)
    ▼
Rust Local Proxy Relay (127.0.0.1:<relay_port>)
    ├── HTTP upstream:   инъекция Proxy-Authorization: Basic <base64>
    ├── HTTPS upstream:  TLS (rustls) -> HTTP CONNECT + Proxy-Authorization  [улучшение для AntiDebrowser!]
    └── SOCKS5 upstream: RFC 1928 + RFC 1929 (ATYP=0x03 domain -> DNS на прокси!)
```

> **Отличие от AliasMode:** AliasMode запрещает авторизованные `https://` прокси (`proxy_https_auth` на preflight), а `needsProxyRelay` включает relay для всех `socks5` и для `http` с непустым `user`. В AntiDebrowser на Rust рекомендуется **пропускать через relay ВСЕ прокси (HTTP, HTTPS, SOCKS5 — с авторизацией и без)**, добавив TLS-обёртку `tokio-rustls` для `https://` upstream. Это даёт единую точку телеметрии, единый kill-switch при остановке профиля и поддержку HTTPS-прокси с паролем.

### 3.2. Детали протокола и тонкие инварианты

#### Привязка и жизненный цикл сокетов
- Слушать строго `127.0.0.1:0` (ephemeral port) при новом запуске, либо `127.0.0.1:<saved_relay_port>` при восстановлении «выжившего» браузера после перезапуска менеджера (`ensureSurvivorRelay`), так как `--proxy-server` в уже запущенном Chromium поменять нельзя.
- **Трекер активных соединений:** закрытие `TcpListener` не закрывает уже установленные `CONNECT`-туннели. В Rust использовать `CancellationToken` (из `tokio-util`) на каждый экземпляр relay + `select!` вокруг `copy_bidirectional`, чтобы `relay.close()` мгновенно обрывал все клиентские и upstream-сокеты.
- **Защита от зависших half-open CONNECT:** если браузер закрыл клиентский сокет *до* того как upstream ответил на `CONNECT` или SOCKS5 handshake, upstream-сокет обязан немедленно закрыться (в Rust это естественно решается отменой задачи при дропе/EOF клиента или `select!`).
- **Лимит заголовка:** `MAX_HEAD = 64 KiB` — если клиент или upstream не прислал `\r\n\r\n` в пределах 64 КБ, сокет немедленно закрывается.

#### Обработка HTTPS (`CONNECT host:port HTTP/1.1`) через HTTP upstream
1. Считать заголовок до `\r\n\r\n`, сохранить `rest` (байты после заголовка, если клиент успел прислать TLS ClientHello заранее).
2. Подключиться к `up.host:up.port` (с таймаутом, `TCP_NODELAY`).
3. Отправить:
   ```http
   CONNECT <target> HTTP/1.1\r\n
   Host: <target>\r\n
   Proxy-Authorization: Basic <base64(user:pass)>\r\n
   \r\n
   ```
4. Прочитать ответ upstream до `\r\n\r\n` (лимит `MAX_HEAD`).
5. Проверить статус (`2xx`):
   - **В AliasMode:** при не-`2xx` сокеты просто уничтожаются (`client.destroy()`), а ошибка пишется в лог.
   - **Улучшение для AntiDebrowser:** записать структурированный статус (`407`, `402`, `403`, `502` и др.) в телеметрию relay, а для check-режима или браузера при `402`/`502`/`504` отдавать честный HTTP-статус ответа (при `407` в браузер НЕ пробрасывать `407`, иначе Chromium покажет нативное окно логина/пароля — лучше отдавать `502 Bad Gateway` или рвать соединение, сохраняя причину `AuthRequired407` в состоянии relay!).
6. При `2xx` отправить клиенту `HTTP/1.1 200 Connection established\r\n\r\n`, дописать `extra` (хвост после `\r\n\r\n` от upstream) в клиента и `rest` в upstream, затем запустить `tokio::io::copy_bidirectional`.

#### Обработка Plain HTTP через HTTP upstream
1. Удалить заголовки `Proxy-Authorization`, `Connection`, `Proxy-Connection` (case-insensitive).
2. Добавить `Proxy-Authorization: Basic ...` (если есть `user`) + `Connection: close` + `Proxy-Connection: close`.
   - **Зачем `Connection: close`?** Чтобы браузер не переиспользовал keep-alive TCP-сокет для второго HTTP-запроса без повторной инъекции заголовка — позволяет не писать полный HTTP/1.1 body/chunked-framing парсер в relay!
3. Переслать пересобранный заголовок + `rest`, затем `copy_bidirectional`.

#### SOCKS5 Handshake (RFC 1928 + RFC 1929) и защита от утечек
Реализован в `geoip.ts:openSocks5Tunnel` и переиспользуется в `proxy-relay.ts`:

1. TCP connect к `up.host:up.port` с `set_nodelay(true)` и таймаутом **10 s**.
2. **Метод аутентификации (КРИТИЧЕСКИЙ ИНВАРИАНТ БЕЗОПАСНОСТИ):**
   - Если `user` непустой → отправить строго `[0x05, 0x01, 0x02]` (**ТОЛЬКО** username/password).
   - Если `user` пустой → отправить `[0x05, 0x01, 0x00]` (NO AUTH).
   - **Никогда не отправлять `[0x05, 0x02, 0x00, 0x02]`!** Если прокси-провайдер использует логин для выбора страны/sticky-сессии, выбор сервером `0x00` молча сбросит геолокацию на дефолтную.
   - Прочитать 2 байта: `greeting[0] == 0x05` и `greeting[1]` должен совпасть с запрошенным методом (`0xFF` → отказ всех методов).
3. **RFC 1929 (если `user` непустой):**
   - Проверить длину UTF-8: `1..=255` для `user`, `0..=255` для `pass`.
   - Отправить `[0x01, user.len() as u8, ...user, pass.len() as u8, ...pass]`.
   - Прочитать 2 байта: `auth[0] == 0x01 && auth[1] == 0x00`, иначе `AuthenticationFailed`.
4. **CONNECT-запрос (КРИТИЧЕСКИЙ ИНВАРИАНТ DNS):**
   - **Всегда** использовать `ATYP = 0x03` (DOMAINNAME), даже если хост — IP-строка (или `ATYP = 0x01`/`0x04` строго для IP-литералов, но **никогда не резолвить домен локально!**):
     `[0x05, 0x01, 0x00, 0x03, domain.len() as u8, ...domain_ascii, (port >> 8) as u8, (port & 0xff) as u8]`
   - Проверить `domain.len() in 1..=255`.
5. **Чтение ответа:**
   - Прочитать 4 байта `[VER, REP, RSV, ATYP]`.
   - `VER == 0x05`, `REP == 0x00`. При `REP != 0x00` — диагностировать точный RFC 1928 код (`0x01` general failure, `0x02` ruleset denied, `0x03` network unreachable, `0x04` host unreachable, `0x05` connection refused, `0x06` TTL expired, `0x07` command not supported, `0x08` addr type not supported).
   - По `ATYP` дочитать `BND.ADDR + BND.PORT`: `0x01` → `4+2=6` байт, `0x04` → `16+2=18` байт, `0x03` → 1 байт `len`, затем `len+2` байт.
   - **Fail-fast на EOF:** если прокси просто закрыл TCP-соединение на любом шаге без ответа, немедленно возвращать ошибку (не ждать таймаут 10 s).
6. **Plain HTTP поверх SOCKS5:**
   - В request line `GET http://example.com:8080/path?q=1 HTTP/1.1` извлечь `destination = (host, port)` (или из заголовка `Host`, если форма уже origin-form) и переписать request target в origin-form: `GET /path?q=1 HTTP/1.1`.
   - Удалить `Proxy-Authorization`, `Connection`, `Proxy-Connection`, добавить `Connection: close`.
   - Открыть SOCKS5-туннель к `destination`, записать пересобранный запрос + `rest`, затем `copy_bidirectional`.

---

## 4. Модуль 3: Проверка прокси, диагностика ошибок и GeoIP

Источники: `upstream/proxy-check.ts`, `upstream/egress.ts`, `upstream/geoip.ts`, `upstream/profile-locale.ts`, `upstream/proxy-bulk.ts`.

### 4.1. Архитектура проверки прокси (`proxy-check.ts`)

1. Проверка идёт **через тот же локальный relay**, который использует браузер (`http://127.0.0.1:<relay_port>`). Это гарантирует отсутствие расхождений между «тест зелёный» и «браузер не открывает сайты».
2. Параллельно запускаются:
   - 1 прямой запрос (`fetchDirectEgress`) для получения реального IP хоста (`baseline`);
   - `ATTEMPT_COUNT = 3` независимых попытки через прокси (для выявления нестабильности и ротации IP).
3. При массовой проверке (`checkProfileProxies`):
   - профили группируются по `proxyIdentityKey` (один и тот же прокси на 20 профилях проверяется 1 раз);
   - прямой IP запрашивается 1 раз на всю пачку;
   - пул воркеров ограничен **4 параллельными проверками**.

### 4.2. Классификация результатов и честная диагностика ошибок

Логика статусов в AliasMode (`classifyProxyAttempts`):
- Если **хоть одна** проксированная попытка вернула `sameIp(info.ip, direct.ip)` → **`failed` (`proxy_bypassed`)** — критическая защита от утечки реального IP!
- Если есть успешные попытки и все неуспешные были `check_unavailable` (упал сам внешний IP-сервис) → **`working`**, флаг `rotating = unique_ips.len() > 1`.
- Если есть успешные + сетевые сбои → **`unstable` (`intermittent`)**.
- Если все попытки упали:
  - при объективной ошибке прокси (`authentication_failed`, `dns_failed`, `unreachable`, `payment_required`, `tls_error`) → **`failed`**;
  - если сервис проверки ответил 5xx/невалидным телом → **`unavailable` (`check_unavailable`)**;
  - если прямой интернет работает (`direct.is_some()`), а прокси не ответил → **`failed`** (`timeout` / `connection_failed`);
  - если и прямой интернет недоступен (`direct.is_none()`) → **`unavailable` (`check_unavailable`)** (не обвиняем прокси, когда нет интернета на хосте!).

#### Расширенная таблица диагностики ошибок для AntiDebrowser (Rust)

В AliasMode `proxy-check.ts` определяет причину через regex по строковым логам relay и **не различает** `402 Payment Required`, `403 Forbidden`, TLS-ошибки и коды ответов SOCKS5. В Rust relay должен возвращать **типизированный enum** `ProxyFailureReason`:

| Код причины | HTTP / SOCKS5 / OS-сигнал | Что значит для пользователя |
|---|---|---|
| `AuthenticationFailed` | HTTP `407 Proxy Authentication Required`, SOCKS5 auth status `!= 0` или отказ метода `0x02` | Неверный логин/пароль прокси или отключена авторизация по логину |
| `PaymentRequired` | HTTP `402 Payment Required` (в т.ч. на `CONNECT` от прокси!) | Закончился трафик/баланс или истекла подписка у прокси-провайдера |
| `ForbiddenByProxy` | HTTP `403 Forbidden` от прокси-сервера / SOCKS5 `REP=0x02` (not allowed by ruleset) | IP клиента не в whitelist прокси или целевой домен заблокирован прокси |
| `Timeout` | `tokio::time::error::Elapsed` на connect / handshake / read (10 s / 15 s) | Прокси не отвечает или слишком медленный |
| `DnsFailed` | `EAI_NONAME` / `EAI_AGAIN` при резолве хоста прокси, либо SOCKS5 `REP=0x04` на домен | Домен прокси не существует или прокси не может отрезолвить цель |
| `ConnectionRefused` | `ErrorKind::ConnectionRefused` / SOCKS5 `REP=0x05` | Порт прокси закрыт |
| `NetworkUnreachable` | `EHOSTUNREACH` / `ENETUNREACH` / SOCKS5 `REP=0x03` | Сервер прокси недостижим по сети |
| `TlsError` | Ошибка `rustls` (неверный сертификат, ALPN, handshake EOF) для HTTPS-прокси или MITM-прокси | Проблема TLS при подключении к прокси или подмена сертификата |
| `ProxyBypassed` | `same_ip(proxy_exit_ip, direct_host_ip)` | Трафик пошёл мимо прокси (утечка реального IP!) |
| `Intermittent` | 1–2 из 3 попыток успешны, остальные упали с сетевой ошибкой | Прокси нестабилен (высокий процент потерь) |
| `CheckUnavailable` | Прямой egress недоступен или все IP-чек сервисы вернули 5xx/429 | Сервис проверки недоступен или нет интернета (статус прокси неизвестен) |
| `ConnectionFailed` | Прочие EOF / `ECONNRESET` / `SOCKS5 REP=0x01` | Обрыв соединения прокси |

### 4.3. Egress-провайдеры и GeoIP (выходной IP, страна, часовой пояс, язык)

#### Проверка выходного IP (`egress.ts`)
Последовательный fallback (таймаут 15 s на эндпоинт, переопределяется через env):
1. `https://ipinfo.io/json` — отдаёт `ip`, `country`, `region`, `city`, `org`.
2. `https://api64.ipify.org?format=json` — dual-stack (работает для IPv6-only прокси).

Парсер принимает как JSON (поля `ip` или `query`, плюс опциональные `country`, `region`, `city`, `org`), так и plain-text IP.

#### Определение геолокации / часового пояса (`geoip.ts`)
Важная архитектурная тонкость AliasMode:
- Большинство сайтов проверки IP (и антифрод-систем) используют базу **MaxMind GeoLite2**, и для части IP `ip-api.com` возвращает другой IANA-пояс.
- Поэтому `lookupExitLocation` запускает **параллельную гонку с приоритетом MaxMind** через тот же локальный relay:
  1. **Primary (MaxMind GeoLite2 City, HTTPS, без ключа, таймаут 4 s):**
     `https://get.geojs.io/v1/ip/geo.json` → поля `timezone`, `country_code`, `ip`.
  2. **Secondary (параллельно, таймаут 10 s):**
     `http://ip-api.com/json/?fields=status,timezone,countryCode,query` → проверяет `status == "success"`, поля `timezone`, `countryCode`, `query`.
  3. **Выбор:** `maxMind.or(ipApi)` — если GeoJS ответил за 4 s, выигрывает он; если повис — используется уже готовый ответ `ip-api.com` без лишнего ожидания.
  4. **IPv6-only fallback (таймаут 10 s):**
     `https://v6.ipinfo.io/json` → поля `timezone`, `country`, `ip` (так как `ip-api.com` — только IPv4).
  5. *(Дополнительный fallback из `chromium-upstream` Apostate)*: `http://ipwho.is/` и `http://ifconfig.co/json` на случай rate-limit (у `ip-api.com` лимит 45 req/min на IP).

#### Кэширование и тайминги на запуске профиля
- Кэш `HashMap<ProxyIdentityKey, (Instant, SharedFuture<Option<ExitLocation>>)>` с TTL **60 секунд** (`EXIT_REUSE_MS = 60_000`) — спасает от rate-limit, когда несколько профилей на одном прокси открываются одновременно.
- Неудачные ответы (`None`) **не кэшируются** (немедленно удаляются из map).
- При запуске профиля ожидание ограничено `wait_ms = 5_000` (5 s), но фоновый запрос дорабатывает и заполняет кэш для следующего запуска.
- Если `profile.timezoneManual == true` (пользователь вручную задал таймзону), GeoIP **не перезаписывает** её при запуске.

#### Автоопределение языка (`profile-locale.ts`)
- Встроенные офлайн-таблицы (скомпилированные в бинарник Rust через `phf` или `match`):
  - `COUNTRY_LOCALES`: ~250 ISO-3166-1 alpha-2 кодов → BCP-47 (`US -> en-US`, `DE -> de-DE`, `RU -> ru-RU`, `KZ -> ru-KZ`, `IN -> hi-IN` / `en-IN` и т. д., источник: CLDR `likelySubtags`).
  - `TIMEZONE_COUNTRIES`: ~550 IANA-зон + legacy `Link`-алиасов (`Europe/Kiev`, `Asia/Calcutta`, `US/Eastern` и т. д., источник: IANA `tzdata`) → ISO-код страны.
- Логика: `locale_for_country(country).or_else(|| locale_for_timezone(tz)).unwrap_or("en-US")`.
- Полезная валидация для UI: `locale_timezone_mismatch(locale, timezone)` предупреждает оператора, если регион локали не совпадает со страной таймзоны.

---

## 5. Модуль 4: Отпечатки (Fingerprint), аттестация и перенос в Chromium

Источники: `upstream/fingerprint.ts`, `upstream/fingerprint-attestation.ts`, `upstream/fingerprint-capture.ts`, `upstream/diagnose.ts`, `upstream/window-fit.ts`, `upstream/playwright-worker.mjs`, `chromium-upstream/docs/`.

### 5.1. Инвариант неизменности личности профиля

Все параметры личности профиля генерируются **один раз при создании** и читаются без изменений при каждом запуске (принцип AdsPower/AliasMode — никогда не перегенерировать seed/screen/hardware при запуске):
- **`fingerprintSeed` (`u32`):** детерминированный **FNV-1a 32-bit** от `profileId` (`0x811c9dc5`, при `0` заменяется на `1`).
- **PRNG (`seedFraction`):** **Mulberry32** от `seed ^ domain_salt` (например, `0x9e3779b9` для CPU cores) — один и тот же seed даёт воспроизводимый, но независимый выбор для разных поверхностей.
- **CPU cores:** взвешенный набор реалистичных десктопов `[8, 8, 8, 12, 12, 12, 16, 16, 20, 24]`. В Apostate/Chromium 155 обязательно `cores <= host_cores` (иначе сайт вычисляет обман по параллельному бенчмарку Web Workers!).
- **Screen:** десктопный набор `[1920x1080, 1536x864, 1366x768, 1440x900, 1600x900, 2560x1440]`, при создании отфильтровываются экраны меньше текущего монитора хоста (`hostScreenFloor`).
- **Platform OS:** `windows | macos | linux` фиксируется явно при создании (по умолчанию = ОС хоста), а не выводится динамически — чтобы перенос профиля на другую ОС не менял `platform`. Мобильные UA отклоняются (десктопный Chromium не может правдоподобно эмулировать мобильный).
- **UA vs UA-CH правило:** **НЕльзя** насильно форсировать старую версию Chrome в `--user-agent`, не меняя одновременно `navigator.userAgentData` (Client Hints) и реальный движок — рассинхрон UA и UA-CH является мгновенным триггером антифрода!

### 5.2. Как AliasMode передаёт отпечаток в Chromium

1. **Через нестандартные C++-флаги** (работают **ТОЛЬКО** в CloakBrowser / AliasMode Chromium 155 / Apostate):
   - `--fingerprint=<seed>`
   - `--fingerprint-platform=windows|macos|linux`
   - `--fingerprint-screen-width=<w>` / `--fingerprint-screen-height=<h>`
   - `--fingerprint-timezone=<IANA>`
   - `--fingerprint-locale=<BCP-47>`
   - `--fingerprint-hardware-concurrency=<cores>`
   - `--fingerprint-storage-quota=<100000..500000>` (для CloakBrowser: дефолт ~500 MB палится Google как режим инкогнито!)
   - `--fingerprint-noise` (включает детерминированный per-seed шум для Canvas/WebGL/Audio/Font metrics)
   - `--fingerprint-webrtc-ip=<exit_ip>`
   - *(В Apostate также есть `--apostate-profile=<base64_json>` для полной спецификации машины и `--fingerprint-explain` для отладки композиции).*
2. **Окружение процесса (env):**
   - `GOOGLE_API_KEY=no` (убирает 56px жёлтую плашку «Google API keys are missing», которая ломает `outerHeight - innerHeight` на первой вкладке! **Важно:** НЕ задавать `GOOGLE_DEFAULT_CLIENT_ID`/`SECRET` в профилях с Google-логинами — это включает DICE tokenless reconciler, который разлогинивает Google-аккаунты).
   - `TZ=<IANA>` (работает в стандартном Chromium на macOS/Linux — см. раздел 8!).
   - `LANG`, `LC_ALL`, `LANGUAGE`, `LC_MESSAGES` (устанавливаются из локали профиля).
   - `FONTCONFIG_FILE` (на Linux — подмена набора доступных шрифтов под целевую ОС).
3. **Размер окна и `watchWindowFit` (`window-fit.ts`):**
   - Окно запускается размером `65% × 90%` от экрана профиля (минимум `800×480`, не больше самого экрана).
   - Фоновый watcher по **браузерному** CDP WebSocket (без атача к страницам!) раз в 2 s вызывает `Browser.getWindowBounds` и при превышении заявленного `availWidth × availHeight` (например, юзер нажал Maximize на большом 4K-мониторе) мягко ресайзит окно через `Browser.setWindowBounds`, чтобы `innerHeight > screen.height` никогда не сработал.

### 5.3. Стелс-захват и аттестация отпечатка (`fingerprint-capture.ts`, `fingerprint-attestation.ts`, `playwright-worker.mjs`)

Отличный паттерн, который стоит перенести в Rust **один в один** (через `tokio-tungstenite` поверх CDP):

1. **Никакого Playwright `connectOverCDP` на старте:** Playwright автоматически шлёт `Runtime.enable` и `Page.enable` во все открытые вкладки (что вызывает фокус-эмуляцию, автоплей медиа и палит `developer_tools`).
2. **Изолированная фоновая вкладка без выхода в сеть (`chromiumFingerprint`):**
   - Открыть сырой WebSocket к `ws://127.0.0.1:<debug_port>/devtools/browser/...`.
   - `Target.createTarget({ url: "about:blank", background: true })` → `Target.attachToTarget({ targetId, flatten: true })`.
   - Включить `Fetch.enable({ patterns: [{ urlPattern: "*" }] })` и `Page.enable`.
   - Перейти на фиктивный HTTPS-адрес `https://fingerprint.antidebrowser.invalid/?probe=1`.
   - В обработчике `Fetch.requestPaused` вернуть `Fetch.fulfillRequest(200, "text/html", "<!doctype html><title>Probe</title>")` для этого URL и `Fetch.failRequest("Aborted")` для любых других. **Результат:** реальный Secure Context (работают `crypto.subtle` и `navigator.userAgentData`), **ноль байт внешнего трафика**, аккаунтные вкладки не затронуты.
   - Выполнить `Runtime.evaluate(probe_js, awaitPromise=true, returnByValue=true)`.
   - Закрыть цель `Target.closeTarget` и закрыть WebSocket.
3. **Собираемые поля (`ObservedFingerprint`, 23 поля):**
   - `ua`, `chrome`, `platform`, `language`, `languages`, `timezone`, `hardwareConcurrency`, `deviceMemory`, `webglVendor`, `webglRenderer`, `canvas` (SHA-256 от `toDataURL()` 240×60 с текстом+emoji), `audio` (SHA-256 суммы первых 1000 сэмплов `OfflineAudioContext(1, 5000, 44100)` triangle 10kHz + `DynamicsCompressor`), `screen`, `availableScreen`, `colorDepth`, `devicePixelRatio`, `uaChPlatform`, `uaChPlatformVersion`, `uaChBrands`, `uaChFullVersionList`, `webrtc`, `capturedAt`, `errors`.
4. **Аттестация (сравнение `fpExpected` vs `fpObserved`):**
   - В вердикт (`match` / `mismatch`) входят **только 9 стабильных полей (`VERDICT_FIELDS`)**: `canvas`, `audio`, `webglVendor`, `webglRenderer`, `hardwareConcurrency`, `deviceMemory`, `languages`, `screen`, `platform`.
   - `ua`, `chrome`, `webrtc`, `capturedAt` **намеренно исключены**, чтобы плановое обновление версии Chromium не помечало все профили как «сломанные».
   - **Нефатальность:** ошибка захвата никогда не должна ронять запуск браузера.

---

## 6. Модуль 5: Защита от утечек WebRTC и скрытие автоматизации

Источники: `upstream/launcher.ts`, `upstream/diagnose.ts`, `chromium-upstream/docs/guides/webrtc.mdx`, `chromium-upstream/docs/concepts/detection.mdx`, патчи `0003`, `0073`, `0074`, `0086`, `0087`, `0118`, `0164`, `0169`.

### 6.1. Защита от утечек WebRTC (4 уровня)

| Уровень | Механизм | Работает в Stock Chromium / CfT? | Что делает и ограничения |
|---|---|---|---|
| **1. CLI-флаг** | `--force-webrtc-ip-handling-policy=disable_non_proxied_udp` (с прокси)<br>`--force-webrtc-ip-handling-policy=default_public_interface_only` (без прокси / VPN) | **ДА (нативно)** | Полностью запрещает UDP-сокеты в обход прокси. Реальный IP хоста гарантированно не утекает. **Нюанс:** за HTTP-прокси (где нет UDP) страница получает **0 кандидатов**, что некоторые чекеры (например, Pixelscan) помечают как «аномалию WebRTC». |
| **2. Profile Preferences** | Атомарная запись перед запуском в `<userDataDir>/Default/Preferences`:<br>`{"webrtc": {"ip_handling_policy": "disable_non_proxied_udp"}}` | **ДА (нативно)** | Двойная страховка (floor в состоянии профиля). Перед записью обязательно прогонять `repairCorruptPrefs` (если `Preferences` битый после force-kill — сбросить в `"{}"`, не удаляя сам файл, иначе Chromium сочтёт профиль новым и сбросит session cookies!) и удалять `SingletonLock`, `SingletonSocket`, `SingletonCookie`. |
| **3. MV3 Extension API** | `chrome.privacy.network.webRTCIPHandlingPolicy.set({ value: "disable_non_proxied_udp" })` | **ДА (нативно)** | Дополнительный контроль в рантайме без перезапуска браузера (требует permission `"privacy"`). |
| **4. C++ патчи (Apostate)** | `--fingerprint-webrtc-ip=<exit_ip>` + патчи `0073`, `0074`, `0086`, `0164`, `0169` | **НЕТ (только patched Chromium)** | Две возможности:<br>a) За SOCKS5 с `UDP ASSOCIATE` — реальный UDP-трафик WebRTC и QUIC идёт через SOCKS5.<br>b) За HTTP-прокси / `disable_non_proxied_udp` — `SyntheticUdpSocket` локально отвечает на STUN Binding Request синтетическим `XOR-MAPPED-ADDRESS = <exit_ip>` с задержкой, равной реальному TLS handshake RTT текущей страницы через прокси (чтобы обойти тайминг-чек WHOX!). Ни один UDP-пакет не покидает машину. |

### 6.2. Скрытие автоматизации (Automation & CDP Hygiene)

#### Критическая находка из C++ патча `0003-content-no-automation-controlled-from-switches.patch`

В стандартном Chromium (`content/child/runtime_features.cc`) флаг `navigator.webdriver = true` (`EnableAutomationControlled`) включается ровно четырьмя ключами запуска:
1. `--enable-automation`
2. `--headless` (в т.ч. `--headless=new`)
3. `--remote-debugging-pipe`
4. `--remote-debugging-port=0` (**только когда порт равен `0`!**)

> **Практический вывод для AntiDebrowser:** при запуске **стандартного** Chromium / Chrome for Testing в headed-режиме с **конкретным ненулевым портом** `--remote-debugging-port=9223` (выделенным менеджером) и **БЕЗ** `--enable-automation` переменная `navigator.webdriver` уже равна `false`! Тем не менее, всегда стоит дополнительно передавать `--disable-blink-features=AutomationControlled` (страхует headless-режим и будущие изменения Chromium).

#### Полный список обязательных и запрещённых флагов запуска Chromium

**Обязательные / полезные флаги (работают в Stock Chromium / CfT):**

| Флаг / Env | Зачем нужен |
|---|---|
| `--user-data-dir=<abs_path>` | Изолированное хранилище профиля (cookies, IndexedDB, LocalStorage, cache). |
| `--remote-debugging-port=<non_zero_port>` + `--remote-debugging-address=127.0.0.1` | CDP только на loopback и НЕ `=0` (чтобы не включать `AutomationControlled`). |
| `--disable-blink-features=AutomationControlled` | Страховка от `navigator.webdriver = true` в Stock Chromium. |
| `--proxy-server=http://127.0.0.1:<relay_port>` | Трафик через локальный Rust-мост без паролей в argv. |
| `--force-webrtc-ip-handling-policy=...` | Защита от WebRTC IP leak (`disable_non_proxied_udp` с прокси). |
| `--no-first-run`, `--no-default-browser-check` | Без приветственных окон. |
| `--disable-background-mode`, `--disable-renderer-backgrounding` | Корректный выход при закрытии окна и нормальный приоритет рендерера без ломки таймеров. |
| `--disk-cache-size=20971520` | Лимит кэша 20 МБ на профиль (иначе на сотнях профилей съедает >100 ГБ диска). |
| `--window-size=<w>,<h>` + `--window-position=0,0` | Реалистичное окно (65%×90% от экрана профиля, не больше `screen`). |
| `--use-mock-keychain` (macOS) / `--password-store=basic` (Linux) | Исключает зависания на системных диалогах Keychain / GNOME Keyring при запуске разных бинарников. |
| `--disable-features=DeviceBoundSessions,EnableBoundSessionCredentials` | Отключает привязку сессионных cookies Google к аппаратному TPM (DBSC), сохраняя переносимость профилей. |
| `--restore-last-session` | Восстановление вкладок и session cookies (только если на диске реально есть `Default/Sessions` и нет краш-маркера). |
| `GOOGLE_API_KEY=no` (env) | Убирает 56px инфобар «Google API keys are missing» (для unbranded Chromium / CfT). |
| `TZ=<IANA>` (env) | Системная таймзона процесса (macOS/Linux; на Windows требуется CDP/патч). |

**Флаги, которые НЕЛЬЗЯ передавать (палят антифрод):**
- `--enable-automation` — включает `navigator.webdriver` и инфобар.
- `--no-sandbox` — показывает 56px инфобар «unsupported flag» (меняет `outerHeight - innerHeight` на 56px!).
- `--disable-background-timer-throttling` / `--disable-window-occlusion` — фоновая вкладка начинает тикать `setTimeout(10ms)` ~98 раз/с вместо 1 раза/с, что легко детектируется JS!
- `--disable-component-update` — отключает Widevine CDM (если нужна DRM/полная совместимость с реальным Chrome).
- Произвольный `--user-agent=...` с другой версией Chrome — ломает согласованность с `Sec-CH-UA` и JS API.

**CDP-гигиена (из патча `0087` и `playwright-worker.mjs`):**
- Не держать постоянно подключённую сессию `Runtime.enable` на аккаунтных вкладках (в stock Chromium это включает 200-фреймовый захват стека на каждый `throw`/`console.log`, замедляя их в ~11×, и триггерит геттеры на `Error.prototype.stack` — FingerprintJS Pro ставит флаг `developer_tools`).
- Если нужно прочитать DOM/storage в живой вкладке — делать это через `Page.createIsolatedWorld` и немедленно отключаться (`detach`), либо использовать драйвер без `Runtime.enable` (подход Patchright).
- **Предупреждение о порте CDP:** в stock Chromium `--remote-debugging-port` отвечает на `fetch("http://127.0.0.1:<port>/json/version", { mode: "no-cors" })` с локальных/приватных страниц (в Apostate это закрыто патчем `0087`, который рвёт TCP-соединение при наличии заголовков `Origin` / `Sec-Fetch-Site`). Поэтому открывать `--remote-debugging-port` стоит только когда автоматизация/контроль реально нужны, либо использовать `--remote-debugging-pipe` (для драйвера) / случайный непредсказуемый порт из высокого диапазона.

---

## 7. Модуль 6: Управление расширениями (ZIP / CRX2 / CRX3 / Web Store / Встроенные)

Источники: `upstream/extensions.ts`, `upstream/unzip.ts`, `upstream/autofill-extension.ts`, `upstream/launcher.ts`.

### 7.1. Хранение и форматы установки

- Глобальный каталог расширений на диске: `<data_root>/extensions/<ext_id>/` (распакованные файлы).
- Реестр в SQLite: `(id, name, load_dir, extension_id, source, created_at)`, а в профиле хранится список `extensions: Vec<String>`.
- **3 источника установки:**
  1. **`.zip`-архив:** извлечение с защитой от Zip Slip (отклонять абсолютные пути, `C:\`, `..`). Функция `findManifestDir` поддерживает и плоский архив (`manifest.json` в корне), и архив с одной обёрточной папкой (ровно 1 подкаталог с `manifest.json`; если >1 — ошибка неоднозначности).
  2. **`.crx`-архив (CRX2 и CRX3):**
     - Магические байты `Cr24` (`0x43 0x72 0x32 0x34`), `u32 LE` версия (`2` или `3`).
     - **CRX2:** `[4B magic][4B ver=2][4B pubkey_len][4B sig_len][pubkey][sig][ZIP]`. Проверка подписи RSA-SHA1 по ZIP.
     - **CRX3:** `[4B magic][4B ver=3][4B header_len][protobuf CrxFileHeader][ZIP]`.
       - Из protobuf извлекаются `signed_header_data` (field 10000 → field 1 `crx_id` = 16 байт) и `sha256_with_rsa` / `sha256_with_ecdsa` proofs (fields 2 / 3 → field 1 `public_key` SPKI DER, field 2 `signature`).
       - Проверяется, что `SHA256(public_key)[0..16] == crx_id`.
       - Верифицируется подпись SHA-256 по конкатенации: `b"CRX3 SignedData\0" || (signed_data.len() as u32).to_le_bytes() || signed_data || zip_bytes`.
     - **Вычисление стабильного Extension ID:** первые 16 байт `SHA256(public_key)` переводятся в 32 символа алфавита `a..p` (`('a' + (byte >> 4))`, `('a' + (byte & 0xf))`).
     - **Инъекция `key` в `manifest.json`:** `manifest["key"] = base64(public_key)` — критически важно! Без этого распакованное расширение при `--load-extension` получит случайный ID от пути к папке, а сайты/storage/OAuth-редиректы сломаются.
  3. **Chrome Web Store по URL или 32-символьному ID (`^[a-p]{32}$`):**
     - Поддержка `https://chromewebstore.google.com/detail/<slug>/<id>` (и без slug) и legacy `https://chrome.google.com/webstore/detail/...`.
     - Скачивание CRX:
       `https://clients2.google.com/service/update2/crx?response=redirect&prodversion=9999.0.0.0&acceptformat=crx2,crx3&x=id=<ID>&uc`
     - Обязательная проверка, что криптографически подтверждённый `extensionId` из CRX совпадает с запрошенным `<ID>`.
- **Локализация имени:** если `manifest.name` имеет вид `__MSG_<key>__`, читать `_locales/<default_locale>/messages.json` (с валидацией `default_locale` против path traversal).

### 7.2. Подключение встроенных и пользовательских расширений при запуске

```text
--load-extension=/abs/path/builtin_ext,/abs/path/user_ext_1,/abs/path/user_ext_2
--disable-extensions-except=/abs/path/builtin_ext,/abs/path/user_ext_1,/abs/path/user_ext_2
```

- **Абсолютные пути обязательны**, иначе `--load-extension` ломается при другом `cwd`.
- Встроенные расширения (например, антидетект-расширение или autofill) генерируются/обновляются в подпапке профиля `<userDataDir>/_antidebrowser_ext/` и идут **первыми** в списке.
- Передача параметров из Rust в встроенное расширение (паттерн `autofill-extension.ts`): файл `config.json` / `bind.json` прямо внутри папки расширения (читается через `chrome.runtime.getURL("config.json")`), плюс локальный HTTP/IPC bridge с Bearer-токеном — без content scripts там, где они не нужны.
- **Важный нюанс Chromium 137+:**
  - Брендированный **Google Chrome** начиная с версии 137 **отключил** флаг `--load-extension`!
  - **Chrome for Testing (CfT)** и unbranded **Chromium** (включая Apostate / AliasMode Chromium) **сохраняют полную поддержку `--load-extension`**.
  - Вывод для AntiDebrowser: **всегда использовать Chrome for Testing или unbranded/patched Chromium**, никогда не полагаться на системный `/Applications/Google Chrome.app` для загрузки расширений!

---

## 8. Честная матрица совместимости: Stock Chromium / CfT vs Patched Chromium

Ниже — честный разбор каждой поверхности антидетекта: что реально работает в **стандартном Chromium / Chrome for Testing (CfT)**, где есть потолок JS/MV3/CDP-подмен, а что требует **C++-патчей (уровня Apostate / AliasMode Chromium 155)**.

| Поверхность | Stock Chromium / CfT (флаги + Prefs + Rust relay) | Stock Chromium / CfT + MV3-расширение (`world: MAIN`, `document_start`) + CDP | Patched Chromium (Apostate / AliasMode 155) | Честная оценка / Риски детекции |
|---|---|---|---|---|
| **Прокси HTTP / HTTPS / SOCKS5 с авторизацией** | **100% работает** через Rust Loopback Relay | Не требуется | Нативно или через Relay | **Relay лучше даже для patched Chromium**: не светит пароли в `ps`, работает одинаково на всех версиях, 0 утечек DNS. |
| **Защита от утечки WebRTC IP** | **100% нет утечки** (`--force-webrtc-ip-handling-policy=disable_non_proxied_udp` + `Preferences`) | Можно подменять SDP/ICE в JS, но легко детектится (`toString`, прототипы, Workers) | **100% + синтетический STUN с реальным RTT** (`--fingerprint-webrtc-ip`) + UDP через SOCKS5 | В Stock CfT реальный IP не утекает, но сайты вроде Pixelscan видят «0 кандидатов» за HTTP-прокси. Синтетический `srflx` без палева возможен только в C++. |
| **Скрытие `navigator.webdriver`** | **Работает** (ненулевой `--remote-debugging-port`, без `--enable-automation`, + `--disable-blink-features=AutomationControlled`) | Не требуется | Полностью убрано в C++ (`patch 0003`) | В Stock CfT отлично работает в headed-режиме; в headless остаётся `HeadlessChrome` в UA (нужен CDP/override). |
| **Timezone (`Intl`, `Date`)** | **macOS/Linux:** `TZ=<IANA>` (работает на 100% включая Workers!)<br>**Windows:** `TZ` Chromium игнорирует! | CDP `Emulation.setTimezoneOverride` (работает только пока открыта CDP-сессия / на таргете; **теряется** при отсоединении CDP или новых popup/SW!) | `--fingerprint-timezone=<IANA>` нативно в ICU (`patch 0011`) | На macOS/Linux `TZ` закрывает задачу на 100% нативно. На Windows в Stock CfT без C++ патча надёжная подмена во всех вкладках и воркерах затруднительна (MV3 JS-патч `Date`/`Intl` ломается в Workers и детектится). |
| **Locale & `Accept-Language`** | `--lang=<tag>` + `Preferences` (`intl.accept_languages`) | `Emulation.setLocaleOverride` / `declarativeNetRequest` для `Accept-Language` | `--fingerprint-locale` в C++ (`patch 0013/0111`) | В Stock CfT `--lang` + `Preferences` (`intl.accept_languages`) работает хорошо на уровне HTTP-заголовков и `navigator.languages`, но на macOS UI-локаль может частично наследовать ОС. |
| **User-Agent + Client Hints (`Sec-CH-UA-*`, `navigator.userAgentData`)** | Только реальная ОС/версия хоста | CDP `Emulation.setUserAgentOverride` (с `userAgentMetadata`) или MV3 `declarativeNetRequest` + JS. **Проблема:** Service Workers, новые вкладки до attach, расхождение с поведением ОС (`new URL("c:/a")`, `navigator.share`) | Полная согласованность C++ (HTTP headers + JS + Workers + OS quirks) | **Критично:** в Stock CfT лучше **не подменять ОС** (оставлять реальную ОС хоста: macOS на Mac, Windows на Win), иначе антифрод (FingerprintJS Pro / Cloudflare / CreepJS) быстро поймает несоответствие. |
| **Screen & Window geometry** | Реальный монитор хоста + `watchWindowFit` | MV3 `Object.defineProperty(Screen.prototype, ...)` — **ломается** в `matchMedia`, CSS, iframes, детектится по property descriptors | Нативно в `display::Screen` (`patch 0010/0016/0033`) | В Stock CfT нативно можно безопасно задавать `--window-size`, но `screen.width/height` останутся реальными. JS-подмена `screen` — средний риск детекта. |
| **Hardware (`hardwareConcurrency`, `deviceMemory`, `performance.memory`)** | Реальное железо хоста | MV3 JS-переопределение (легко расходится с Web Worker / SharedWorker / `Device-Memory` header / V8 heap limit) | Нативно в C++ (`patch 0006/0085/0087`) | В Stock CfT подмена через MV3 не распространяется на Dedicated/Shared/Service Workers без перехвата `new Worker` (что само по себе заметно). |
| **Canvas / WebGL / Audio noise** | Одинаковый для всех профилей на одном ПК | MV3 `world: "MAIN"` перехват `toDataURL`, `getImageData`, `readPixels`, `getChannelData` с seeded PRNG | Нативно в Blink C++ (`patch 0120/0165/0167/0168/0171`), консистентно между `putImageData`, `toBlob`, `OffscreenCanvas`, WebGL, Workers | **Главная слабость MV3-подмены:** `OffscreenCanvas` в Worker, `ImageBitmap`, cross-origin `iframe`, детект `toString()` / prototype tampering, рассинхрон `getImageData` vs `toBlob`. Тем не менее для **базовой развязки** профилей на Stock CfT аккуратный MV3-шум на `document_start` работает против большинства обычных сайтов (но палится на FingerprintJS Pro / CreepJS). |
| **WebGL Vendor / Renderer + Limits / Extensions + WebGPU** | Реальный GPU хоста | MV3 подмена `getParameter(37445/37446)` — **опасно**, если не совпадает с `getSupportedExtensions()` / лимитами / WebGPU adapter! | Замеренные реальные GPU-якоря (`patch 0007/0026/0028/0068`) | В Stock CfT **не подменять** GPU-строку на чужое семейство — несоответствие лимитов WebGL/WebGPU сразу даёт высокий fraud score. |
| **Шрифты (Fonts)** | Шрифты хоста (на Linux можно изолировать через `FONTCONFIG_FILE`) | Невозможно чисто скрыть системные шрифты через JS без искажения метрик | Allowlist в C++ (`patch 0090/0143..0156`) | Даже у Apostate фильтр шрифтов триггерит `iphey.com`. В Stock CfT при совпадении ОС хоста и профиля шрифты абсолютно естественны! |
| **TLS / JA3 / JA4 / HTTP2** | **100% настоящий Chrome** | Не требуется | **100% настоящий Chrome** | Нативный сетевой стек Chromium гарантирует легитимный TLS-отпечаток. |
| **CDP-следы (`Runtime.enable`, port probe)** | **Уязвимо**, если держать Playwright/CDP постоянно подключённым | Минимизируется: не подключаться к аккаунтным вкладкам, использовать изолированный мир и сразу `detach` | Закрыто в C++ (`patch 0087`) | Для обычной ручной работы в браузере (без постоянного CDP-атача к вкладкам) Stock CfT **не имеет CDP-следов**. |
| **Расширения (`--load-extension`)** | **100% работает в Chrome for Testing** (сломано в брендированном Google Chrome 137+) | Работает в CfT | Работает | Обязательно использовать **Chrome for Testing** (или patched Chromium), не системный Chrome. |

---

## 9. Рекомендуемая архитектура AntiDebrowser на Rust

Чтобы AntiDebrowser был **одновременно простым в сборке с первого дня** и **не упирался в потолок стандартного Chromium** на сложных антифродах (FingerprintJS Pro, Cloudflare, X, Google, TikTok), оптимальна **двухуровневая (pluggable runtime) архитектура**.

### 9.1. Модули Rust-крейта / ядра

```text
crates/
├── proxy/
│   ├── spec.rs          # ProxySpec, ProxyScheme (Http/Https/Socks5), парсер URL + legacy + IPv6, SecretString
│   ├── ip.rs            # canonical_ip(), same_ip(), IPv4-mapped IPv6 folding
│   ├── socks5.rs        # RFC 1928/1929 клиент: strict auth (no downgrade!), ATYP=0x03 (remote DNS), fail-fast EOF
│   ├── relay.rs         # Loopback HTTP proxy relay (tokio + rustls для HTTPS upstream + CancellationToken + structured error telemetry)
│   ├── check.rs         # 3-попыточный чекер через relay + direct baseline + детекция bypass/rotating/402/407/TLS/DNS
│   └── geoip.rs         # Параллельная гонка GeoJS (MaxMind, 4s) vs ip-api.com (10s) + v6.ipinfo.io + 60s кэш
├── locale/
│   └── tables.rs        # Офлайн таблицы ISO-country -> BCP-47 и IANA-tz -> ISO-country + mismatch check
├── fingerprint/
│   ├── identity.rs      # FNV-1a seed, Mulberry32, детерминированный профиль (screen, cores, platformOs)
│   ├── attestation.rs   # ObservedFingerprint (23 поля), 9 VERDICT_FIELDS, compare_attestation()
│   ├── capture.rs       # Сырой CDP WebSocket (tokio-tungstenite) -> background target -> Fetch.fulfillRequest -> probe
│   └── window_fit.rs    # Browser-level CDP watcher (Browser.getWindowBounds / setWindowBounds)
├── extensions/
│   ├── crx.rs           # Парсер ZIP/CRX2/CRX3 + криптоверификация (sha2/rsa/ecdsa/x509) + manifest.key + Zip Slip guard
│   ├── webstore.rs      # Загрузка из Chrome Web Store + сверка ID
│   └── stealth_ext.rs   # Генерация встроенного MV3-расширения для Stock CfT режима
└── launcher/
    ├── args.rs          # Сборка argv для двух бэкендов: StockCfT и PatchedChromium (Apostate/AliasMode CLI)
    ├── prefs.rs         # Атомарная правка Default/Preferences (WebRTC, accept_languages), repairCorruptPrefs, очистка Singleton*
    └── webrtc.rs        # Политики WebRTC (disable_non_proxied_udp / default_public_interface_only)
```

### 9.2. Рекомендуемые Rust-крейты

| Задача | Рекомендуемые крейты | Почему именно они |
|---|---|---|
| Async runtime + TCP relay | `tokio`, `tokio-util` (`CancellationToken`) | Нулевой оверхед на `copy_bidirectional`, мгновенная отмена всех туннелей при закрытии профиля |
| TLS для HTTPS-прокси и HTTP-клиента | `reqwest` (rustls-tls), `tokio-rustls`, `webpki-roots` | Никакой зависимости от системного OpenSSL, честная диагностика TLS-ошибок |
| Секреты | `secrecy` (`SecretString`) | Гарантия, что пароль прокси случайно не попадёт в `tracing`/`Debug`-логи |
| URL & IP | `url`, `std::net::IpAddr` | RFC-совместимый парсинг IPv6 и percent-decoding |
| Raw CDP | `tokio-tungstenite`, `serde_json` | Лёгкий клиент без Node/Playwright, не шлёт `Runtime.enable` на аккаунтные вкладки |
| CRX / ZIP | `zip`, `sha2`, `rsa`, `p256`, `der`/`spki`, `base64` | Нативная верификация CRX2/CRX3 без внешних утилит |
| Таблицы GeoIP→Locale | `phf` (compile-time perfect hash map) | Нулевое время старта, 0 аллокаций |

### 9.3. Стратегия работы с браузерными движками (как закрыть разрыв с патчами)

Вместо того чтобы пытаться «дожать» стандартный Chromium хрупкими JS-костылями до уровня C++-патчей (что неизбежно палится на FingerprintJS Pro / CreepJS), в AntiDebrowser стоит разделить **2 режима движка** с единым интерфейсом `BrowserRuntime`:

1. **Режим A — `Stock Chrome for Testing` (готов сразу, минимальный порог входа):**
   - **Надёжно закрывает (нативно):**
     - Прокси HTTP/HTTPS/SOCKS5 без утечек DNS и секретов (наш Rust Relay).
     - WebRTC без утечки реального IP (`--force-webrtc-ip-handling-policy=disable_non_proxied_udp` + `Default/Preferences` + `chrome.privacy` в MV3).
     - Скрытие автоматизации (ненулевой `--remote-debugging-port`, без `--enable-automation`, `--disable-blink-features=AutomationControlled`, `GOOGLE_API_KEY=no`, DBSC off, чистая CDP-гигиена).
     - Таймзона на macOS/Linux (`TZ=<IANA>`) и язык (`--lang` + `Preferences.intl.accept_languages`).
     - Изоляция профилей, cookies, расширений (`--load-extension` в CfT работает), `watchWindowFit`.
   - **Опциональное встроенное MV3-расширение (`Stealth Guard`, включаемое переключателем в настройках профиля):**
     - `chrome.privacy.network.webRTCIPHandlingPolicy` для усиления WebRTC.
     - Опциональный детерминированный per-seed шум Canvas/Audio/WebGL ClientRects в `world: "MAIN"` + `run_at: "document_start"` (с честной пометкой в UI: *«Помогает развязать профили на базовых сайтах, но может детектироваться строгими системами вроде FingerprintJS Pro»*).
     - **Честное ограничение режима A:** НЕ подменять ОС (`platform`), GPU vendor/renderer и WebGPU — лучше совпадать с реальной ОС/GPU хоста, чем давать противоречивый отпечаток!

2. **Режим B — `Patched Chromium (Apostate / AliasMode Chromium 155)` (подключаемый runtime с полным C++-антидетектом):**
   - Поскольку **Apostate** (`github.com/heretic-tech/apostate`) и **AliasMode Chromium 155** (`github.com/aliasmode/aliasmode-chromium`) — **открытые (GPL-3.0) сборки с готовыми релизами** под macOS arm64, Windows x64 и Linux x64, AntiDebrowser может поддерживать их **как подключаемый движок** (скачивание по SHA-256 по запросу пользователя, как в `aliasmode-chromium.ts`!).
   - В этом режиме Rust-лаунчер автоматически передаёт нативные флаги `--fingerprint`, `--fingerprint-platform`, `--fingerprint-screen-*`, `--fingerprint-timezone`, `--fingerprint-locale`, `--fingerprint-hardware-concurrency`, `--fingerprint-noise`, `--fingerprint-webrtc-ip`, `--aliasmode-window-label` и **отключает** JS-подмены из встроенного MV3-расширения, чтобы не оставлять следов в JS-мире.
   - При этом **наш Rust Loopback Proxy Relay остаётся активным в обоих режимах** — это даёт единую архитектуру прокси, поддержку HTTPS-прокси с авторизацией, 402/407-телеметрию и отсутствие паролей в командной строке процесса.
