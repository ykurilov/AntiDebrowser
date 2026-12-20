# Архитектурное исследование AliasMode (Chromium + macOS Shell) для AntiDebrowser на Rust

Документ подготовлен на основе read-only анализа исходного кода и диагностических отчётов в `/Volumes/YurySSD/Мои приложения/AliasMode/`.
Цель: дать практическую инженерную спецификацию для создания десктопного антидетект-браузера **AntiDebrowser** на чистом Rust (Tauri v2, только Chromium, без Firefox и без облачной синхронизации AliasMode).

---

## 1. Общая архитектура: что упростить в AntiDebrowser по сравнению с AliasMode

В AliasMode архитектура двухслойная:
1. **Оболочка Tauri v2 (Rust)** — окно, single-instance, macOS Dock/Quit lifecycle, диалоги, `agent-runtime.json`.
2. **Sidecar-процесс (скомпилированный Bun)** — SQLite (`bun:sqlite`), `Launcher`, HTTP/UI сервер, loopback proxy relay, CDP-клиенты, MCP-хост.

Для **AntiDebrowser на Rust** sidecar на Bun/Node **не нужен**. Всё ядро переносится внутрь одного Rust-приложения (workspace с библиотечным крейтом ядра + Tauri v2 бинарник + при необходимости тонкий CLI/MCP-клиент `antidebrowser-mcp`):
- Нет проблем совместимости версий Bun (в AliasMode Bun 1.3.14 ломал WebSocket handshake, пришлось жестко пинить Bun 1.2.21).
- Нет сложной супервизии child-процесса по stdin/stdout JSON-протоколу (`sidecar.rs`).
- Прямой доступ к macOS kernel API (`proc_pidpath`, `sysctl kern.procargs2`) без FFI-костылей и без спавна `ps`.
- Нативный `tokio` TCP proxy relay, `tokio-tungstenite` CDP-клиент, `rusqlite` (bundled SQLite + WAL), `reqwest` для скачивания рантаймов.

---

## 2. Запуск и жизненный цикл Chromium (`launcher.ts`, `fingerprint.ts`, `proxy-relay.ts`)

### 2.1. Базовая модель изоляции
- **Один процесс Chromium на один профиль** (как в AdsPower и AliasMode).
- У каждого профиля:
  - свой **абсолютный** `--user-data-dir=<data_root>/profiles/<profile_id>`;
  - свой уникальный локальный порт отладки `--remote-debugging-port=<port>` (диапазон `9333..=9999`, только `127.0.0.1`);
  - при наличии авторизованного HTTP или любого SOCKS5 прокси — свой локальный loopback HTTP-ретранслятор (`127.0.0.1:<relay_port>`).

**Критично про пути и ID профилей (`profile-id.ts`, `launcher.ts:1111`):**
- `profile_id` допускает только `^[A-Za-z0-9][A-Za-z0-9_-]*$`, длина `1..=128`, запрет Windows device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`).
- `--user-data-dir` **всегда** передавать как канонический абсолютный путь и проверять containment (путь строго внутри `profiles_root`), иначе относительный путь Chromium разрешит относительно CWD бинарника браузера и раздуёт папку рантайма.

### 2.2. Полный набор флагов запуска Chromium

Ниже — все проверенные флаги из `launcher.ts:1459-1570` и `fingerprint.ts:212-254`, разделённые на базовые (стандартный Chromium) и флаги патченного ядра (AliasMode Chromium / CloakBrowser).

#### А. Базовые флаги Chromium (обязательны для любого Chromium)

| Флаг | Назначение и нюансы |
|---|---|
| `--remote-debugging-port=<port>` | Выделенный порт из `9333..=9999` после `TcpListener::bind("127.0.0.1:<port>")` проверки и сверки с `live_reserved`. |
| `--remote-debugging-address=127.0.0.1` | Строго loopback, никогда не слушать `0.0.0.0`. |
| `--user-data-dir=<abs_path>` | Изолированное хранилище профиля (cookies, IndexedDB, LocalStorage, Preferences, Sessions). |
| `--window-size=<W>,<H>` | Размер OS-окна: `width = min(screenW, max(800, round(screenW * 0.65)))`, `height = min(screenH, max(480, round(screenH * 0.90)))`. Не влияет на spoofed `screen.*`, позволяет ставить окна рядом. |
| `--window-position=0,0` | Предсказуемое начальное положение окна. |
| `--no-first-run` | Подавляет мастер первого запуска. |
| `--no-default-browser-check` | Подавляет плашку «сделать браузером по умолчанию». |
| `--disable-background-mode` | Позволяет Chromium завершаться при закрытии последнего окна (когда не нужен keep-alive). |
| `--disable-renderer-backgrounding` | Держит renderer в нормальном приоритете процесса для CDP-команд, **не отключая** timer throttling и window occlusion (отключение throttling/occlusion палится сайтами: скрытая вкладка начинает тикать 10ms таймерами ~98 раз/сек и врать про `visibilityState`). |
| `--disk-cache-size=20971520` | Потолок HTTP-кэша 20 МБ на профиль. Без него Chromium берёт долю от свободного диска и профили раздуваются на десятки/сотни ГБ. Cookies и site data этот флаг не трогает. |
| `--use-mock-keychain` *(macOS)* | **Критично на macOS!** Разные по подписи сборки Chromium делят один элемент macOS Keychain (`Chromium Safe Storage`), из-за чего macOS выкидывает диалог пароля Keychain и ломает расшифровку cookies. Флаг держит ключ шифрования cookies вне системного Keychain. |
| `--force-webrtc-ip-handling-policy=<policy>` | С прокси: `disable_non_proxied_udp` (дополнительно пишется в `Default/Preferences` -> `webrtc.ip_handling_policy`). Без прокси (прямой выход / системный VPN): `default_public_interface_only`. |
| `--proxy-server=<url>` | Для HTTP с логином/паролем и **всех** SOCKS5 — `http://127.0.0.1:<relay_port>`. Для HTTP без авторизации — напрямую `http://host:port`. |
| `--headless=new` | Передавать **только** если нужен headless. Для оконного режима флаг **полностью опускать**: в Chromium даже `--headless=false` включает headless! |
| `--restore-last-session` | Передавать, только если в `user-data-dir` уже есть артефакты прошлой сессии (`Default/Sessions`, `Default/Current Session`, `Default/Current Tabs`, `Default/Last Session`, `Default/Last Tabs`). |
| `--disable-features=DeviceBoundSessions,EnableBoundSessionCredentials` | **Критично для Chromium 155+ и Google-сессий!** Отключает DBSC (привязку Google-сессий к TPM/устройству), иначе cookies не могут обновляться после переноса/восстановления и Google выкидывает аккаунт. **Важно:** Chromium читает только **последний** флаг `--disable-features=...` в `argv`, поэтому любые дополнительные фичи нужно объединять в один список через запятую. |
| `--load-extension=<dir1,dir2>` и `--disable-extensions-except=<dir1,dir2>` | Подгрузка распакованных расширений профиля. |
| `--remote-allow-origins=*` | Нужен, если внешние CDP WebSocket-клиенты подключаются с нестандартным `Origin` (в AliasMode входит в allowlist forwarded args). |

#### Б. Переменные окружения запуска Chromium (**КРИТИЧНО ДЛЯ GOOGLE**)

```rust
// ПРАВИЛЬНО:
cmd.env("GOOGLE_API_KEY", "no");
// КАТЕГОРИЧЕСКИ ЗАПРЕЩЕНО передавать:
// GOOGLE_DEFAULT_CLIENT_ID
// GOOGLE_DEFAULT_CLIENT_SECRET
// (и лучше явно cmd.env_remove(...) на случай, если они есть в окружении хоста!)
```

**Почему это критично (см. раздел 7.1):**
- Без `GOOGLE_API_KEY=no` сборки Chromium без Google API ключей показывают жёлтую плашку «Google API keys are missing» (съедает 56 px высоты окна).
- `GOOGLE_API_KEY=no` убирает эту плашку (проверяется только `HasAPIKeyConfigured()`).
- Передача `GOOGLE_DEFAULT_CLIENT_ID=no` и `GOOGLE_DEFAULT_CLIENT_SECRET=no` заставляет Chromium считать OAuth настроенным и включает **DICE Account Reconcilor**, который при перезапуске **молча шлёт `GET accounts.google.com/Logout` и убивает вход в Google**.

#### В. Флаги патченного антидетект-ядра (AliasMode Chromium 155 / CloakBrowser)

Если AntiDebrowser использует патченный Chromium (AliasMode Chromium 155 или собственную сборку на его патчах):

| Флаг | Назначение |
|---|---|
| `--fingerprint=<seed>` | Детерминированный 32-битный seed (`FNV-1a` от `profile_id`, никогда не 0). Фиксируется один раз при создании профиля, никогда не меняется при запуске. |
| `--fingerprint-screen-width=<W>` / `--fingerprint-screen-height=<H>` | Подменённое разрешение `screen.width` / `screen.height`. |
| `--fingerprint-platform=windows\|macos\|linux` | Явно зафиксированная ОС персоны. Если не передать — движок наследует ОС хоста, что ломает консистентность при переносе. |
| `--fingerprint-timezone=<IANA>` | Например `Asia/Singapore`. При старте с прокси может синхронизироваться с GeoIP выходного IP прокси (если не выставлен `timezone_manual`). |
| `--fingerprint-locale=<BCP-47>` | Например `en-US` / `ru-RU`. |
| `--fingerprint-hardware-concurrency=<cores>` | Количество логических ядер `navigator.hardwareConcurrency`. В Chromium 155 обязательно ограничивать сверху реальным числом ядер хоста (`min(profile_cores, host_cores)`), иначе движок отказывается стартовать. |
| `--fingerprint-noise` | **Обязательно для Chromium 155:** без этого флага все профили на одном Mac рисуют одинаковый Canvas/WebGL, позволяя сайтам их связать. Шум детерминированный от `seed`. |
| `--fingerprint-webrtc-ip=<exit_ip>` | Показывает сайту выходной IP прокси как публичный ICE-кандидат WebRTC за HTTP-прокси (без отправки реальных UDP-пакетов). |
| `--aliasmode-window-label=<label>` | Добавляет имя профиля в нативный заголовок окна **без инъекции JS в `document.title`**. (Инъекция JS в `document.title` видна страницам и в AliasMode на macOS специально отключена.) |
| `--aliasmode-keep-alive` | Удерживает живой BrowserContext после закрытия последнего окна (актуально для чтения cookies / фоновых операций). |

**Чего НЕ передавать:**
- **Не передавать `--user-agent`**, если используется патченный движок: движок сам генерирует согласованные `User-Agent` и `Sec-CH-UA` (Client Hints) под реальную версию ядра. Переопределение только UA ломает согласованность с UA-CH и версией JS/CSS API и является прямым маркером антидетекта.
- **Allowlist для внешних флагов:** никогда не делать denylist для пользовательских/агентских флагов — у Chromium слишком много алиасов, способных перебить прокси или `--user-data-dir`. Принимать только строгий allowlist (`AUTOMATION_RUNTIME_LAUNCH_ARGS` + маркеры владения `--<client>-launcher-pid=<pid>`).

### 2.3. Локальный Proxy Relay (`proxy-relay.ts`)
- Chromium **игнорирует** `user:pass@` в `--proxy-server`.
- MV3-расширение с `chrome.webRequest.onAuthRequired` **ненадёжно**: service worker не успевает отвечать при всплеске запросов (SPA вроде LinkedIn получают `ERR_INVALID_AUTH_CREDENTIALS` и роняют сессию).
- **Правильное решение для Rust:** встроенный `tokio` loopback HTTP-прокси (`127.0.0.1:<port>`, порт сохраняется в таблице `launches.relay_port`, чтобы после рестарта самого AntiDebrowser можно было поднять ретранслятор на **том же самом порту** для выживших браузеров!).
  - Для HTTP upstream с авторизацией: парсит заголовок (лимит `MAX_HEAD = 64 KiB`), на `CONNECT` инжектит `Proxy-Authorization: Basic ...`, после `2xx` переходит в `tokio::io::copy_bidirectional`. Для обычного HTTP инжектит `Proxy-Authorization`, добавляет `Connection: close` / `Proxy-Connection: close`.
  - Для SOCKS5 upstream (с авторизацией или без): сам выполняет RFC 1928/1929 handshake и пробрасывает `CONNECT` и plain HTTP поверх SOCKS5-туннеля.
  - При закрытии ретранслятора нужно принудительно отменять (`CancellationToken` / abort tasks) все активные сокеты, а не ждать их естественного закрытия.
  - Учётные данные прокси никогда не попадают в командную строку Chromium (не видны в `ps`).

### 2.4. Предстартовая очистка и защита от «заклинившего» профиля (`launcher.ts:2140-2175, 4226-4390`)

Перед каждым свежим запуском (только после того, как доказано, что ни один живой процесс не держит `user_data_dir`!):

1. **Зачистка утёкших процессов-держателей (`reapForeignProfileDirHolders`):**
   - Сканировать **все** процессы системы по точному аргументу `--user-data-dir=<abs_path>` (на **любом** debug port, не только на записанном в БД!).
   - Если найден процесс-сирота — убить его и дождаться исчезновения. Иначе новый Chromium увидит живой singleton, молча передаст ему аргументы и завершится, а менеджер 3 минуты будет ждать мёртвый debug port.
2. **Дождаться завершения фоновой очистки кэша (`cache_clears`):** чтобы не было гонки между `rm -rf` после прошлого закрытия и новым стартом.
3. **Починка битых `Default/Preferences` и `Default/Secure Preferences` (`repairCorruptPrefs`):**
   - Если файл существует, но пуст, невалидный JSON или не JSON-объект — **атомарно перезаписать его на `"{}"`**, но **НЕ удалять файл**!
   - Почему не удалять: отсутствие `Default/Preferences` заставляет Chromium считать профиль новым и **сбросить session cookies**, даже с `--restore-last-session`.
   - Cookies (`Default/Network/Cookies`) и `Local State` при этом не трогаются.
4. **Очистка stale lock-файлов и флага краша (`clearStaleProfileState`):**
   - Удалить из корня `user_data_dir`: `SingletonLock`, `SingletonSocket`, `SingletonCookie`. (На macOS после `SIGKILL` или краша остаётся висячий symlink `SingletonLock`, из-за которого следующий старт тормозит или падает.)
   - В `Default/Preferences` (но **НЕ** в `Secure Preferences`, там HMAC-подписи!): если `profile.exit_type` существует и `!= "Normal"`, выставить `profile.exit_type = "Normal"` и `profile.exited_cleanly = true`, записать атомарно (`temp` -> `sync_all` -> `rename`). Это убирает модальный баннер «Chrome didn't shut down correctly / Restore pages?».
   - **Важно:** в локальном режиме (без облака) **НЕ сбрасывать** `Local Storage` / `IndexedDB` / `Sessions` после нечистого выхода — в них лежат локальные логины (например, Telegram Web).
5. **Фиксация WebRTC-политики в `Default/Preferences`:**
   - Если у профиля есть прокси — записать `prefs.webrtc.ip_handling_policy = "disable_non_proxied_udp"` атомарно до старта.

### 2.5. Протокол запуска, CDP-готовность и проверка владения процессами

1. **Сериализация по `profile_id`:** пер-профильный async mutex / state machine (`Starting`, `Stopping`), чтобы два параллельных `start` склеились (coalesce) или второй ждал окончания `stop`, но **никогда** два процесса не стартовали на одном `user-data-dir`.
2. **Provisional запись в таблицу `launches` ДО `Command::spawn()`:** с `pid = 0`, `debug_port`, `started_at`, `binary_path`, `user_data_dir`, `binary_sha256`, `persona_digest`, `persona_json`, `headless`. Если само приложение упадёт между `spawn()` и записью PID, при перезапуске оно сможет найти и усыновить/закрыть процесс по точному кортежу `(binary_path, debug_port, user_data_dir)`.
3. **Ожидание CDP (`waitForCdp`):**
   - Опрос `http://127.0.0.1:<port>/json/version` каждые 250 мс с таймаутом **800 мс** на один HTTP-запрос (чтобы зависший порт не блокировал event loop) и общим бюджетом до 60–180 с (с немедленным прерыванием, если дочерний процесс уже завершился — `child.try_wait()`!).
   - Проверять не просто HTTP 200, а наличие валидного поля `webSocketDebuggerUrl` вида `ws://...`.
4. **Проверка живости и точная идентификация процессов на macOS:**
   - **Никогда не убивать и не доверять только сохранённому PID** после рестарта приложения — ОС переиспользует PID.
   - В `launcher.ts` для Chromium на macOS используется `ps -axww -o pid= -o args=`, но у `ps` есть слабое место: склеенная строка без границ аргументов (пробелы в путях). При этом в том же `launcher.ts:5004-5090` уже показан правильный нативный путь через ядро macOS:
     - `proc_listpids` + `proc_pidpath(pid, buf, 4096)` из `libproc` — точный путь к исполняемому файлу;
     - `sysctl` с MIB `[CTL_KERN, KERN_PROCARGS2, pid]` — точный массив `argc` + нуль-терминированных `argv[0..argc]` (после `exec_path\0...` идут аргументы, затем `envp`, поэтому читать строго `argc` элементов!).
   - В Rust это реализуется в ~80 строк через `libc` без спавна подпроцессов, работает за миллисекунды и на 100% устойчиво к пробелам в путях (например `/Volumes/YurySSD/Мои приложения/...` или `~/Library/Application Support/...`).
   - Точный матч владельца: `canonical(exe) == expected_binary` **И** точный элемент `argv` `--remote-debugging-port=<port>` **И** точный элемент `argv` `--user-data-dir=<abs_path>`.
   - Если скан ОС не удался (`Err`/`None`) — это **не** доказательство смерти процесса! Владение и резервация порта сохраняются (quarantine), чтобы не допустить двойной запуск.

### 2.6. Корректное завершение процессов Chromium (`doStop`, `defaultBrowserClose`)

**Порядок остановки критичен для сохранности Google-сессий и cookies:**
1. **Graceful shutdown по CDP (`Browser.close`):**
   - Подключиться к browser-level WebSocket (`ws://127.0.0.1:<port>/devtools/browser/<id>`).
   - Отправить `{"id": 1, "method": "Browser.close"}`.
   - Почему `Browser.close`, а не `SIGTERM` или закрытие окна: `beforeunload` на страницах может заблокировать закрытие окна, а `SIGKILL` обрывает незаписанный SQLite-кэш cookies. `Browser.close` игнорирует `beforeunload`, сбрасывает Cookies/Sessions на диск и сам закрывает дерево процессов.
   - Опрашивать `http://127.0.0.1:<port>/json/version` каждые 150 мс в пределах `graceful_stop_ms` (4000–6000 мс):
     - `ConnectionRefused` / `ConnectionReset` → порт закрыт;
     - `Timeout` → порт перегружен, **не** считать мёртвым, продолжать ждать до дедлайна!
2. **Подтверждение по ОС:** после закрытия порта проверить точным сканом процессов (`proc_pidpath` + `KERN_PROCARGS2`), что процессов этого запуска нет.
3. **Force-kill fallback:** только если после `graceful_stop_ms` процессы ещё живы — послать `SIGKILL` **только** точно подтверждённым PID этого запуска (проверив, что поколение `started_at:debug_port` не сменилось!) и снова подтвердить исчезновение в пределах `teardown_timeout_ms` (4000 мс).
4. **Очистка ресурсов (`forgetLaunch`):** сначала удалить строку из `launches` в SQLite, затем остановить `window_fit`, закрыть proxy relay, освободить порт из `live_reserved`, запустить асинхронную очистку перестраиваемых кэшей.

### 2.7. Пост-стоп очистка кэшей (защита диска от разрастания)
После подтверждённой остановки профиля асинхронно удаляются **только перестраиваемые кэши** (никогда не трогать `Default/Network`, `Default/Cookies`, `Default/Local Storage`, `Default/IndexedDB`, `Default/Preferences`, `Local State`):
- Всегда после стопа (`POST_STOP_CACHE_DIRS`):
  - `Default/GPUCache`
  - `Default/Service Worker` (у `CacheStorage` нет лимита в Chromium; X.com раздувал по 75 МБ на профиль; удалять всю папку `Service Worker` целиком, чтобы база регистраций не ссылалась на удалённый кэш)
  - `Default/DawnCache`, `Default/DawnGraphiteCache`, `Default/DawnWebGPUCache`
  - `GrShaderCache`, `ShaderCache`, `GraphiteDawnCache`
  - `component_crx_cache`
- При превышении квоты `SITE_CACHE_CAP_BYTES` (`trimSiteCaches`): `Default/Code Cache`, затем `Default/Cache`.
- Пока очистка идёт, хранить `JoinHandle`/barriers в `cache_clears[profile_id]`: новый `start` или `purge` ждёт её завершения.

### 2.8. Управление окнами: `bringToFront` и `window-fit.ts`
- **Вывод окна на передний план (`raiseWindow`, `launcher.ts:4584`):**
  - Через browser-level WS: `Target.getTargets` -> первый `type == "page"` -> `Browser.getWindowForTarget`.
  - Если не `"normal"` — `Browser.setWindowBounds(windowState: "normal")`.
  - На macOS/Windows фоновому приложению ОС может не дать фокус простым `activate`, поэтому используется цикл `windowState: "minimized"` -> пауза 120 мс -> `windowState: "normal"` + `Target.activateTarget`. (Использовать **только** по явному клику пользователя «Показать окно» в UI, никогда автоматически в MCP-командах!)
- **Контроль размера окна (`window-fit.ts`):**
  - Если у профиля заявлен экран `1366×768`, а пользователь развернул окно на 5K iMac/MacBook дисплее, сайт мгновенно увидит `window.innerHeight > screen.height`.
  - `watchWindowFit` держит browser-level CDP WebSocket (не цепляясь ни к одной странице — невидимо для сайтов!) и раз в 2 секунды проверяет `Browser.getWindowBounds`.
  - Если окно в `maximized` превышает заявленную `availWidth × availHeight` — переводит в `normal` и задаёт `availWidth × availHeight` (запоминая прошлый размер для повторного нажатия maximize).
  - Если пользователь перетаскивает/растягивает окно в `normal` — ждёт 4 стабильных тика (`SETTLE_READS = 4`, чтобы не драться с мышкой) и ужимает в рамки.
  - `minimized` и `fullscreen` не трогает. Если WM отказал в ресайзе — запоминает `giveUp` и не уходит в бесконечный цикл.

---

## 3. Рантайм Chromium на macOS: поиск, скачивание, проверка и обновления (`aliasmode-chromium.ts`, `browser-install.ts`)

### 3.1. Как это устроено в AliasMode
1. **Не вшивать Chromium в `.app`:**
   - Рантаймы хранятся в `<app_data_dir>/runtimes/chromium-<version>-<release>/Chromium.app/Contents/MacOS/Chromium`.
   - При обновлении самого `.app` скачанный Chromium (~160 МБ архив) не теряется и не перекачивается.
   - Каждая версия/релиз лежит в своей папке → живые профили на старом рантайме продолжают работать, пока не закроются. `pruneBrowserRuntimes` при старте удаляет старые папки, кроме тех, чей бинарник числится в `launches`.
2. **Двухуровневое SHA-256 пиннование:**
   - Проверяется SHA-256 скачанного архива (`archiveSha256`) до распаковки.
   - Проверяется SHA-256 исполняемого файла (`executableSha256`) после распаковки и перед каждым запуском (с кэшированием по кортежу `(expected_sha, realpath, dev, ino, size, mtime)` + обязательная повторная проверка перед `spawn` от TOCTOU).
3. **Скачивание и Gatekeeper на macOS:**
   - AliasMode качает через `curl --fail --location --continue-at - --connect-timeout 30 --speed-limit 1024 --speed-time 60` в стабильный файл `.<dir>.<sha16>.part` (докачка работает между попытками и перезапусками приложения; ретраи до 5 раз, причём попытки, которые добавили хотя бы 1 байт, не расходуют лимит ошибок).
   - **Важнейший нюанс macOS:** `curl` (как и Rust `reqwest`, пишущий файл через `std::fs::File`) **не ставит extended attribute `com.apple.quarantine`**, поэтому ad-hoc подписанный `Chromium.app` не блокируется Gatekeeper! (Если же пользователь скачал архив браузером и подложил вручную — может потребоваться проверка/предупреждение или снятие quarantine при явном импорте.)
4. **Распаковка на macOS:**
   - **Использовать системный `ditto -x -k <zip> <dest>`** (для `.zip`) или `tar -xzf` / `tar --zstd -xf`!
   - Почему не крейт `zip` на Rust: `Chromium.app` содержит сложную иерархию symlink'ов внутри `Chromium Framework.framework/Versions/Current` и code-signature ресурсы; `ditto` гарантированно сохраняет symlink'и, права исполнения и структуру macOS bundle.
   - Распаковка идёт во временную папку `.<dir>-<pid>-<ts>/extracted`, после проверки `executableSha256` выполняется атомарный `rename` в финальную директорию.
   - Дедупликация параллельных загрузок: таблица `installing: HashMap<String, SharedFuture>` — если два профиля стартуют одновременно, скачивание идёт один раз.
5. **Обновление рантайма:**
   - Новая версия меняет `dir`, `url`, `archiveSha256`, `executableSha256`, `size`.
   - При старте приложения (или по кнопке «Обновить движок») новая версия качается в фоне (`prefetchBrowserRuntimes`) в новую папку; старые папки удаляются при следующем старте, когда ни один живой запуск их не использует.
6. **Компоненты (Widevine и др.):**
   - На Windows/Linux AliasMode дедуплицирует ~85 МБ автозагружаемых компонентов (`shareChromiumComponents`), но на macOS это **отключено** (`chromiumComponentsDir` возвращает `null`), потому что системная папка компонентов находится внутри подписанного `Chromium.app` и её изменение сломает подпись.

### 3.2. Выбор бинарника Chromium для AntiDebrowser (macOS)

| Вариант движка | Плюсы | Минусы / риски |
|---|---|---|
| **1. AliasMode Chromium 155 / CloakBrowser (патченные сборки с GitHub Releases)** | Готовые C++ патчи: `--fingerprint=*`, `--fingerprint-noise`, `--fingerprint-webrtc-ip`, `--aliasmode-window-label`, `--aliasmode-keep-alive`, нет `navigator.webdriver`. Есть готовый `macos-arm64.zip` (~159 МБ). | Зависимость от чужих релизов (если нужен свой контроль, придётся собирать из их открытых патчей). |
| **2. Chrome for Testing (CfT)** | Официальные сборки Google, стабильный JSON-манифест версий (`last-known-good-versions-with-downloads.json`), быстрые обновления. | **Нет антидетект-патчей в C++** (одинаковый Canvas/WebGL, нет `--fingerprint-*`, видны следы автоматизации/CfT-баннер). Для антидетекта слабоват без патчей. |
| **3. Своя сборка патченного Chromium + поддержка кастомного пути** | Полный контроль, можно включить защиту от DICE в коде. | Долгая сборка (часы, мощный CI). |

**Рекомендация для AntiDebrowser:**
Спроектировать модуль `runtime::ChromiumRuntime` с **абстракцией провайдера/манифеста** (`RuntimeSpec` с `url`, `archive_sha256`, `executable_sha256`, `capabilities: { fingerprint_flags, native_window_label, webrtc_ip, keep_alive }`):
- По умолчанию скачивать проверенную патченную сборку (например, `aliasmode-chromium` или собственный форк на базе его открытых патчей) в `<app_data_dir>/runtimes/` с пиннованием SHA-256 и `ditto`.
- Плюс поддержать fallback / ручное указание пути к любому установленному Chromium/CfT в настройках (с проверкой capabilities, чтобы не передавать неподдерживаемые флаги).

---

## 4. Постоянный режим профилей (`keepOpen`) (`persistent-profiles.ts`, `agent-control.ts`)

Этот режим решает ключевую боль при работе ИИ-агентов (MCP/Playwright): «Профиль для агентов» должен жить постоянно в оконном режиме, не закрываться при обрыве MCP-сессии и не конфликтовать с запросами `headless: true`.

### 4.1. Хранение
В AliasMode `keepOpen` пришлось выносить в отдельный локальный файл `persistent-profiles.json` (`mode 0600`, атомарная запись `temp` + `rename`) **только из-за Cloud sync**, чтобы облако не затирало флаг и не отвергало неизвестное поле.
В **AntiDebrowser** облака нет → хранить прямо в таблице `profiles` (`keep_open INTEGER NOT NULL DEFAULT 0`), без отдельного JSON-файла.

### 4.2. Обязательный контракт поведения `keepOpen`
1. **Автозапуск при старте приложения (`autoStartPersistentProfiles`):**
   - Выбрать все не-удалённые профили с `keep_open = 1`.
   - Запускать их в **оконном режиме** (`headless = false`).
   - Пропускать уже запущенные (survivors после рестарта AntiDebrowser).
   - Ошибка запуска одного профиля логируется, но не ломает старт остальных и не роняет приложение.
   - Иметь флаг отмены (`CancellationToken`), если пользователь закрыл приложение во время автозапуска.
2. **Запросы от автоматизации / MCP (`openProfile`):**
   - Если у профиля `keep_open = true`, принудительно выставлять `headless = false`.
   - Если профиль уже работает в оконном режиме, а агент запросил `headless: true` — **НЕ бросать `mode_conflict`**, а спокойно прицепиться к уже открытому оконному браузеру и вернуть `{ already_open: true, headless: false, keep_open: true, owned_by_connection: false }`.
3. **Владение соединением (`ownedByConnection`):**
   - `owned_by_connection = !already_open && !keep_open`.
   - Агентская сессия **никогда** не владеет `keepOpen`-профилем.
4. **Закрытие из автоматизации (`closeProfile`) и обрыв клиента (EOF / WS close):**
   - Вызов `browser_close` для `keepOpen`-профиля просто очищает локальные ссылки соединения и возвращает `{ closed: false, kept_open: true, keep_open: true }`. Процесс Chromium не трогается.
   - При закрытии/падении MCP-клиента закрываются только профили из `owned_by_connection`, поэтому `keepOpen`-профили продолжают работать.
5. **Ручная остановка и выход из приложения:**
   - Кнопка «Стоп» в UI и штатный выход из AntiDebrowser (`Cmd+Q` / закрытие окна с подтверждением) **закрывают** `keepOpen`-профили штатным graceful-способом (`Browser.close`).
   - При удалении профиля в корзину/насовсем `keep_open` снимается.

---

## 5. Локальное хранение, метаданные, корзина, клонирование, заметки и защита данных (`store.ts`, `trash.ts`, `types.ts`)

### 5.1. Схема SQLite (WAL) и важные паттерны из `store.ts`
- Всегда включать:
  ```sql
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;
  PRAGMA busy_timeout = 5000;
  ```
- **Разделение `profiles` и `launches`:**
  - `profiles` — постоянная идентичность (прокси, seed, экран, ОС, локаль, таймзона, cookies, теги, заметки, группа, `keep_open`, `trashed_at`, `created_at`, `last_open_at`).
  - `launches` — живое состояние процесса (`profile_id`, `pid`, `debug_port`, `ws`, `started_at`, `relay_port`, `binary_path`, `user_data_dir`, `binary_sha256`, `persona_digest`, `persona_json`, `headless`).
- **Инвариант неизменности персоны запущенного браузера:**
  - При редактировании профиля во время его работы изменения сохраняются в `profiles`, но запущенный браузер хранит свою стартовую персону в `launches.persona_json` + `launches.persona_digest`. Изменения применяются при следующем перезапуске (в UI можно показывать бейдж «Нужен перезапуск»).
- **Карантин битого прокси (`proxy_error`):**
  - Если сохранённый прокси повреждён или невалиден — **никогда** не сбрасывать его молча в `NULL` (прямой IP)! Помечать `proxy_error` и отказывать в запуске (`preflight/proxy_invalid`), пока пользователь не исправит или явно не очистит прокси.
- **Стабильный серийный номер (`serial`):**
  - В SQLite используется `rowid` (благодаря `INSERT ... ON CONFLICT(id) DO UPDATE`, а **не** `INSERT OR REPLACE`, который меняет `rowid`!) + опциональное поле `custom_no`.
- **Иерархия папок (`groups`):**
  - Отдельная таблица `groups (name PRIMARY KEY, parent_name, label, extension_defaults_json)` — позволяет существовать пустым папкам, вложенным папкам (`parent_name`) и автоматическому наследованию расширений при переносе профиля в группу.
  - Удаление группы не удаляет профили, а переводит их в `group = ''` (ungrouped); группу с подпапками удалять запрещено.
- **Наблюдаемый и ожидаемый фингерпринт (`fp_observed_json`, `fp_expected_json`, `fp_verdict_json`):**
  - Вердикт (`match`/`mismatch`) вычисляется только системой после реального замера на пустой вкладке до навигации на целевые сайты (считывание Canvas/WebGL на живой вкладке x.com — палевный паттерн).

### 5.2. Корзина (`trash.ts` + `store.ts:528-556`)
- **Soft-delete:** `trashed_at INTEGER NOT NULL DEFAULT 0`.
  - Профиль в корзине невидим в обычных списках (`WHERE trashed_at = 0`), но его `user_data_dir` на диске **не трогается**.
  - Редактирование/перезапись профиля в корзине запрещены до восстановления.
  - Перед отправкой в корзину профиль должен быть остановлен (проверка `!profile_deletion_blocked`).
- **Восстановление (`restore`):** `UPDATE profiles SET trashed_at = 0 WHERE id = ?` + повторная регистрация его `group` в таблице `groups` (на случай, если папку уже успели удалить).
- **Окончательное удаление (`purge`):**
  1. Дождаться завершения `cache_cleanup_settled(id)`.
  2. Проверить `!profile_deletion_blocked(id)` (нет активного `start`/`stop`, нет `proc`, нет записи в `launches`, нет активного `cache_clear`).
  3. Удалить `user_data_dir` (строго после проверки, что путь внутри `profiles_root`).
  4. Удалить строку из `profiles` (и `launches`).

### 5.3. Заметки, теги и клонирование (чего нет в AliasMode, но нужно в AntiDebrowser)
Анализ `store.ts` показал: в AliasMode есть `tags_json`, `group`, `custom_no` и учётные данные (`username`, `password`, `email`, `email_password`, `twofa`), но **нет** поля заметок и **нет** клонирования профилей. В AntiDebrowser рекомендуется заложить их сразу в схему:
- **Заметки:** колонка `notes TEXT NOT NULL DEFAULT ''` в `profiles` (индексировать для быстрого поиска вместе с `name`, `tags_json`, `group`).
- **Теги:** `tags_json TEXT NOT NULL DEFAULT '[]'` (или нормализованная таблица `profile_tags` для быстрой фильтрации).
- **Клонирование профиля (безопасная реализация на Rust):**
  - Поддержать 2 режима:
    1. **Клон настроек (по умолчанию, безопасно даже для работающего профиля):** копирует метаданные (группа, теги, заметки, прокси, экран, ОС, расширения, `keep_open = false`), но генерирует **новый `id`** и **новый `fingerprint_seed`** (чтобы не плодить профили-близнецы с одинаковым Canvas/WebGL!).
    2. **Клон с данными сессии (cookies/storage):** разрешать **только для остановленного профиля** (`!profile_deletion_blocked`), после завершения `cache_clears`. Копировать `user_data_dir` (на APFS macOS через `clonefile` / copy-on-write — мгновенно!), **исключая**: `SingletonLock`, `SingletonSocket`, `SingletonCookie`, все директории кэшей (`POST_STOP_CACHE_DIRS`, `SITE_CACHE_DIRS`), и генерируя новый `id` + новый `fingerprint_seed`.

### 5.4. Сводка механизмов защиты от потери данных
1. **Атомарная запись всех конфигов и JSON-файлов (`Preferences`, `agent-runtime.json`):** запись в `.tmp` в той же директории → `file.sync_all()` → `fs::rename()`.
2. **SQLite WAL + явные транзакции** на все составные операции.
3. **Никогда не удалять `Default/Preferences`** при порче — заменять на `"{}"`.
4. **Блокировка удаления профиля (`profileDeletionBlocked`)** при любом незавершённом жизненном цикле или очистке кэша.
5. **Graceful `Browser.close` перед `SIGKILL`** при остановке профиля и выходе из приложения.
6. **Не сбрасывать локальные cookies/LocalStorage** при нечистом выходе.

---

## 6. Оболочка macOS на Tauri v2 (`src-tauri/src/`, `LOCAL-BUILD.md`)

### 6.1. Одноэкземплярность, фоновый старт и Dock Reopen (`lib.rs`)
- **`tauri-plugin-single-instance`:**
  - При повторном запуске бинарника с `--background` — ничего не делать (оставить окно скрытым).
  - При обычном повторном запуске — вызвать `reveal_main_window(app)`.
- **macOS `RunEvent::Reopen` (КРИТИЧНО, см. `dock-20261124/`):**
  ```rust
  #[cfg(target_os = "macos")]
  tauri::RunEvent::Reopen { .. } => reveal_main_window(app),
  ```
  LaunchServices шлёт `Reopen` при клике по иконке в Dock или открытии из Finder/Spotlight. Плагин `single-instance` эти клики **не видит**.
- **`reveal_main_window(app)`:**
  - Атомарно выставляет `RevealRequested(true)` (закрывает гонку, если пользователь кликнул Dock, пока webview ещё не закончил `on_page_load` при `--background` старте!).
  - Вызывает `window.unminimize()`, `window.show()`, `window.set_focus()`.
- **Фоновый старт (`--background`):**
  - `WebviewWindowBuilder::new(...).visible(!background)`.
  - После `build()`: если `RevealRequested` успел стать `true` — показать и сфокусировать; иначе если `background` — `window.hide()`.

### 6.2. Закрытие окна vs `Cmd+Q` / Dock Quit (`shutdown.rs`, `lib.rs`)
На macOS два разных пути выхода, и оба нужно обработать:
1. **Закрытие окна (крестик / `Cmd+W`) → `WindowEvent::CloseRequested`:**
   - Вызвать `api.prevent_close()`.
   - Защита от двойного срабатывания через `AtomicBool::swap(true, AcqRel)`.
   - Если есть активные браузеры — показать нативный диалог (`tauri-plugin-dialog`): предупредить о числе активных сессий, спросить подтверждение (или, как удобная опция на macOS, если работают `keepOpen`-профили — предлагать «Свернуть в фон» vs «Закрыть все профили и выйти»).
   - При подтверждении: скрыть окно (`window.hide()`), асинхронно закрыть все запущенные профили через `Browser.close` (graceful), дождаться подтверждения, затем `app.exit(0)`. Если очистка не подтвердилась — показать ошибку и `app.exit(1)`.
2. **`Cmd+Q` / Dock Quit → `RunEvent::Exit`:**
   - **Обходит `WindowEvent::CloseRequested`!**
   - Поэтому в `app.run_return(|app, event| ...)` на `RunEvent::Exit` обязательно синхронно (`tauri::async_runtime::block_on`) выполнить graceful-закрытие всех запущенных Chromium-профилей и удалить свой `runtime-descriptor.json` (проверив, что `generation` совпадает с текущим процессом!).
   - Использование `app.run_return(...)` вместо `app.run(...)` позволяет корректно вернуть ненулевой `std::process::exit(code)` при ошибках инициализации.

### 6.3. Безопасность WKWebView на macOS (`lib.rs:714-735`)
- **Важный нюанс macOS WKWebView:** при клике по внешней ссылке `on_navigation` вызывается **до** `on_new_window`, и возврат `false` обрывает клик до `on_new_window`.
- Поэтому для разрешённых внешних ссылок на macOS нужно открывать их в системном браузере прямо внутри `on_navigation` (и возвращать `false`), а `on_new_window` всегда возвращать `NewWindowResponse::Deny`.
- Все остальные URL, кроме локального origin (`tauri://localhost` или `http://127.0.0.1:<port>`), запрещать.

### 6.4. Discovery-файл для MCP/CLI (`runtime_descriptor.rs`)
- Файл `<app_data_dir>/agent-runtime.json` (атомарная запись, права `0600`):
  - `protocol`, `appVersion`, `generation` (64-hex random), `nonce` (64-hex auth token для локального API), `port`, `pid`, `startedAt` (время старта процесса — на macOS защита от PID recycling), `readiness`.
- При выходе удалять файл **только если** в нём записан наш собственный `generation` (чтобы медленно закрывающийся старый экземпляр не стёр файл нового).

### 6.5. Конфигурация, сборка и установка `.app` на macOS (`tauri.macos.conf.json`, `LOCAL-BUILD.md`)
- `tauri.macos.conf.json`:
  ```json
  {
    "bundle": {
      "targets": ["app", "dmg"],
      "icon": ["icons/icon.icns", "icons/icon.png"],
      "macOS": {
        "signingIdentity": "-",
        "hardenedRuntime": false
      }
    }
  }
  ```
- Ad-hoc подпись (`signingIdentity: "-"`) позволяет собирать и ставить локально без Apple Developer сертификата, при этом `codesign --verify --deep --strict /Applications/AntiDebrowser.app` проходит.
- **Подводный камень с symlink'ами:** никогда не запускать собранный `.app` через путь, содержащий symlink (в `focus-20261123/REPORT.md` Tauri не смог определить `resource_dir()` при запуске через symlink `target`).
- **Атомарная установка поверх старой версии:**
  1. Штатно закрыть все профили и приложение.
  2. Скопировать новый `.app` рядом в `/Applications/.AntiDebrowser.app.staging`.
  3. Поменять местами с `/Applications/AntiDebrowser.app` через `renamex_np(..., RENAME_SWAP)` (атомарно, без окна отсутствующего `.app`).
  4. Проверить `codesign --verify --deep --strict /Applications/AntiDebrowser.app`.
  5. Сохранять неизменный `identifier` (например `com.antidebrowser.desktop`), чтобы `app_data_dir()` всегда указывал на `~/Library/Application Support/com.antidebrowser.desktop/`.

---

## 7. Критические уроки из `diagnostics/` (подводные камни macOS)

### 7.1. Потеря Google-сессий (`GOOGLE-SESSION-FIX.md`, `audit-chromium.md`)
- **Симптом:** пользователь логинится в Google, в первой сессии всё работает, а после перезапуска профиля (или через 12 часов) пропадают cookies `.google.com` и `accounts.google.com` (при этом страновые `.google.ae` и другие сайты выживают). В истории переходов на `/Logout` нет.
- **Причина:** передача `GOOGLE_DEFAULT_CLIENT_ID=no` и `GOOGLE_DEFAULT_CLIENT_SECRET=no` в env. `ApiKeyCache::HasOAuthClientConfigured()` проверяет только `!= "dummytoken"` → `"no"` считается валидным OAuth-клиентом → включается **DICE** (`AccountConsistencyMethod::kDice`) → токенов для клиента `no` нет → при старте `AccountReconcilor` делает фоновый `GET accounts.google.com/Logout?source=ChromiumAccountReconcilorDice`. В первой сессии спасала только 12-часовая in-memory блокировка после `no_authorization_code`, которая сбрасывается при перезапуске.
- **Решение для AntiDebrowser:**
  1. В окружение Chromium передавать **только** `GOOGLE_API_KEY=no`. Явно удалять `GOOGLE_DEFAULT_CLIENT_ID` и `GOOGLE_DEFAULT_CLIENT_SECRET` (`env_remove`).
  2. Передавать `--disable-features=DeviceBoundSessions,EnableBoundSessionCredentials` (отключение DBSC / TPM-привязки).
  3. Как дополнительная страховка (defense-in-depth): в `Default/Preferences` при создании/подготовке закрытого профиля можно записывать `"signin": { "allowed_on_next_startup": false }` (не защищено HMAC в Chromium, отключает браузерный sign-in, но полностью сохраняет обычный веб-вход в Google).
  4. Автотест приёмки: через CDP `Browser.getHistograms` проверять `Signin.SigninAllowed == 0`.

### 7.2. Фоновая нагрузка CPU/GPU и перехват фокуса при работе MCP/Playwright (`focus-20261123/`)
- **Симптом:** на Mac Юрия свернутый/фоновый профиль с открытым MCP потреблял **253,64% CPU** (из них **133,50% GPU-helper** и **115,44% Renderer**).
- **Причина:** Playwright при подключении по CDP включает `Emulation.setFocusEmulationEnabled(true)` для **каждой** вкладки. В Chromium это вызывает `IncrementCapturerCount(stay_hidden=false)`, заставляя все скрытые и свёрнутые вкладки рендерить кадры вхолостую на полную катушку.
- **Почему нельзя просто отключить focus emulation навсегда:** на скрытом документе Chromium не тикает `requestAnimationFrame` (виснут проверки стабильности элементов), а полностью скрытый виджет не доставляет обычные мышиные клики.
- **Проверенное решение для AntiDebrowser (MCP / встроенная автоматизация):**
  1. Глобально отключить постоянный `Emulation.setFocusEmulationEnabled(true)` при подключении к вкладкам.
  2. Включать эмуляцию фокуса **точечно, только на время конкретного действия ввода** (`click`, `fill`, `type`, `press`) для одной целевой вкладки через RAII-guard с **счётчиком вложенности** (чтобы внутренние шаги клика/ввода не сбрасывали внешнюю операцию раньше времени), с гарантированным выключением в `Drop`/`finally` даже при ошибке!
  3. **Никогда** не вызывать `Page.bringToFront` / `Target.activateTarget` при автоматизации — окно и активная вкладка пользователя не переключаются.
- **Зафиксированный эффект на Mac Юрия:** CPU Chromium упал с **253,64% до 2,04%**, GPU-helper с **133,50% до 0,020%**, 0 кадров в фоне, 0 показов окна, 0 смен активного приложения и 0 переключений Spaces за 1174 замера AppKit/CoreGraphics.
- **Бонусный урок (`main-mac/INSTALL-REPORT.md`):** после `--restore-last-session` одна зависшая внешняя вкладка (в отчёте `prodamus.ru`) может вешать CDP/Playwright attach ко всему профилю; при подключении к целевым вкладкам нужно выставлять жёсткие per-target таймауты и не блокировать весь attach из-за одной подвисшей вкладки.

### 7.3. Окно не открывалось по клику в Dock (`dock-20261124/`)
- **Причина:** `--background` скрывает окно при старте; `tauri-plugin-single-instance` реагирует на повторный запуск бинарника, но **не** на macOS `applicationShouldHandleReopen` (клик по иконке в Dock / Finder).
- **Решение:** обрабатывать `tauri::RunEvent::Reopen` + общий `reveal_main_window` с флагом `RevealRequested` (работает и после `--background`, и после `Cmd+H`, сохраняя тот же PID).

### 7.4. Persistent-профили (`persistent-20261216/`)
- Проверен рабочий цикл на macOS: фоновый запуск `open -g -a /Applications/<App>.app --args --background` → автозапуск `keepOpen`-профиля в оконном режиме → MCP `open(headless: true)` цепляется без `mode_conflict` → `browser_close` и закрытие stdio MCP оставляют процесс Chromium живым.

---

## 8. Рекомендуемая архитектура AntiDebrowser на чистом Rust

### 8.1. Структура Cargo Workspace / модулей

```text
AntiDebrowser/
├── Cargo.toml                  # workspace
├── crates/
│   ├── core/                   # Чистое ядро без Tauri (легко тестировать cargo test!)
│   │   ├── models.rs           # Profile, LaunchInfo, ProxySpec, Group, Extension, TrashView
│   │   ├── profile_id.rs       # Валидация ID + path containment
│   │   ├── fingerprint.rs      # FNV-1a seed, derive_fingerprint_flags, screen/window math
│   │   ├── store.rs            # rusqlite (WAL, FK, busy_timeout, миграции, soft-delete trash, clone, notes/tags)
│   │   ├── runtime.rs          # Поиск, докачка (reqwest), SHA-256 пиннование, ditto распаковка, prune
│   │   ├── proxy_relay.rs      # tokio loopback HTTP/CONNECT + SOCKS5 (RFC 1928/1929) relay с CancellationToken
│   │   ├── cdp.rs              # tokio-tungstenite: /json/version, Browser.close, raiseWindow, window_fit, histograms
│   │   ├── process_macos.rs    # Нативные proc_pidpath + sysctl(KERN_PROCARGS2) + exact owner/dir-holder scan
│   │   ├── prefs.rs            # Атомарная починка Preferences, Singleton* cleanup, exit_type, WebRTC, signin pref
│   │   ├── launcher.rs         # State machine (per-profile lock, start/stop/reconcile/auto-start keepOpen/cache trim)
│   │   └── local_api.rs        # axum loopback HTTP/WS API для MCP/CLI (с проверкой Bearer nonce)
│   └── mcp/                    # Опциональный тонкий бинарник antidebrowser-mcp (stdio -> local_api + scoped focus emulation)
├── src-tauri/                  # Тонкая macOS-оболочка Tauri v2
│   ├── src/
│   │   ├── main.rs
│   │   ├── lib.rs              # Single-instance, --background, RunEvent::Reopen, RunEvent::Exit, WKWebView guard
│   │   ├── commands.rs         # Tauri IPC команды напрямую в crates/core (без HTTP-прослойки для UI!)
│   │   ├── shutdown.rs         # CloseRequested диалог + graceful stop всех браузеров
│   │   └── runtime_desc.rs     # Атомарный agent-runtime.json с generation guard
│   ├── tauri.conf.json
│   └── tauri.macos.conf.json   # app + dmg, signingIdentity: "-", hardenedRuntime: false
└── ui/                         # Фронтенд дашборда (React/Vite -> собирается в frontendDist)
```

### 8.2. Ключевые отличия и улучшения для Rust-реализации

1. **Прямые Tauri Commands вместо loopback HTTP для UI:**
   - В AliasMode UI ходил в `http://127.0.0.1:<port>/ui/api/...` только потому, что логика жила в Bun sidecar. В AntiDebrowser UI может общаться с Rust-ядром через нативные `#[tauri::command]` + Tauri Events (мгновенные обновления статусов профилей без поллинга!), а локальный `axum` HTTP/WS сервер держать только для внешнего MCP/CLI.
2. **Нативный скан процессов macOS без `ps`:**
   - Вместо парсинга `ps -axww` использовать `libc::proc_listallpids` + `libproc::proc_pidpath` + `libc::sysctl([CTL_KERN, KERN_PROCARGS2, pid])`. Это даёт **точный массив `Vec<String>` аргументов** и точный путь к бинарнику за ~1–2 мс, без багов на путях с пробелами и кириллицей.
3. **Надёжный `tokio` Proxy Relay:**
   - Один `ProxyRelayHandle` на запущенный профиль с `CancellationToken`: при `stop()` мгновенно обрывает все висячие туннели.
   - При перезапуске AntiDebrowser и усыновлении выжившего браузера (`reconcile_survivors`) поднимает relay на том же `launches.relay_port`.
4. **Структура данных в `~/Library/Application Support/com.antidebrowser.desktop/`:**
   ```text
   com.antidebrowser.desktop/
   ├── antidebrowser.sqlite     # WAL: profiles (+notes, tags, keep_open, trashed_at), launches, groups, extensions
   ├── agent-runtime.json       # 0600, атомарный дескриптор для MCP/CLI
   ├── runtimes/                # chromium-<ver>-<rel>/Chromium.app/... (переживает обновления .app)
   ├── profiles/
   │   └── <profile_id>/        # изолированный --user-data-dir
   ├── extensions/              # распакованные расширения
   └── logs/                    # ротируемые логи (tracing-appender)
   ```
5. **Обязательный чек-лист автотестов ядра (на iMac):**
   - Проверка `env` запуска Chromium: присутствует `GOOGLE_API_KEY=no`, **отсутствуют** `GOOGLE_DEFAULT_CLIENT_ID` и `GOOGLE_DEFAULT_CLIENT_SECRET`, присутствует `--disable-features=DeviceBoundSessions,EnableBoundSessionCredentials`, `--use-mock-keychain`, `--disk-cache-size`.
   - Живой тест на реальном Chromium: `Browser.getHistograms` → `Signin.SigninAllowed == 0`.
   - Тест восстановления после `SIGKILL`: удаление `Singleton*`, сброс `exit_type="Crashed"` -> `"Normal"`, починка битого `Preferences` в `"{}"` с сохранением cookies.
   - Тест `keepOpen`: автозапуск windowed, `open(headless=true)` без `mode_conflict`, `close` от агента не убивает PID, ручной `stop` убивает корректно.
   - Тест `Dock Reopen` и `--background` на собранном `.app` (не через symlink).
   - Тест `Trash`: софт-удаление сохраняет `user_data_dir`, `restore` возвращает в список и восстанавливает папку, `purge` блокируется пока профиль открыт и удаляет `user_data_dir` после закрытия.
   - Тест `window-fit`: окно не превышает заявленный `availWidth × availHeight` профиля.
