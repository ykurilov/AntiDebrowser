# Архитектура AntiDebrowser

**AntiDebrowser** — локальный десктопный антидетект-браузер для macOS на чистом Rust с тонкой оболочкой Tauri v2 и поддержкой **строго только Chromium** (без Firefox/Camoufox и без облачной синхронизации).

---

## 1. Выбор стека и обоснование

| Слой | Технология | Расположение | Роль |
|---|---|---|---|
| **Ядро** | Чистый Rust (библиотечный крейт, без Bun/Node sidecar) | `crates/core` | БД SQLite, прокси-мост, GeoIP, отпечатки, процесс-менеджер macOS, CDP, расширения, рантаймы, лаунчер |
| **Десктопная оболочка** | Tauri v2 (`WKWebView` на macOS) | `src-tauri` | Окно приложения, lifecycle macOS, нативные диалоги, прямые IPC-команды в `crates/core` |
| **Интерфейс** | React 19 + TypeScript + Vite + Tailwind CSS v4 (`pnpm`) | `ui/` | Дашборд профилей, группы, прокси, расширения, корзина, настройки |

### Почему чистое Rust-ядро (без Bun/Node sidecar)
- Нет второй среды исполнения, проблем совместимости версий Bun/Node и супервизии sidecar-процесса по stdin/stdout.
- Прямой вызов системных API macOS (`proc_listallpids`, `proc_pidpath`, `sysctl(KERN_PROCARGS2)`) через `libc` без спавна `ps` и без багов с пробелами/кириллицей в путях.
- Нативный асинхронный сетевой стек (`tokio`, `tokio-rustls`, `tokio-tungstenite`, `reqwest`) и встроенный SQLite (`rusqlite` + `bundled`) в одном бинарнике.
- Вся бизнес-логика в `crates/core` не зависит от Tauri и покрывается быстрыми тестами `cargo test`.

### Почему Tauri v2 + WKWebView на macOS
- **Лёгкость:** итоговый `.app` весит ~15 МБ (без вшитого Electron/Chromium); сам движок Chromium хранится отдельно в `~/Library/Application Support/com.antidebrowser.desktop/runtimes/` и переживает обновления приложения.
- **Нативный macOS UX:** `titleBarStyle: "Overlay"` с `hiddenTitle: true` даёт встроенные системные traffic lights и цельную верхнюю панель в духе Apple HIG.
- **Полный контроль macOS lifecycle:**
  - `tauri-plugin-single-instance` не даёт открыть второй экземпляр и поднимает окно при повторном запуске;
  - `tauri::RunEvent::Reopen` корректно открывает окно по клику в Dock и из Finder/Spotlight (чего `single-instance` не ловит);
  - `WindowEvent::CloseRequested` и `RunEvent::Exit` (для `Cmd+Q` / Dock Quit, который обходит `CloseRequested`) гарантируют graceful-остановку всех живых профилей через CDP `Browser.close` перед выходом.
- **Прямой IPC для UI:** интерфейс вызывает `#[tauri::command]` и получает Tauri Events напрямую из `crates/core`, без промежуточного локального HTTP-сервера.
- **Светлая и тёмная темы Apple HIG:** `WKWebView` мгновенно реагирует на `prefers-color-scheme` и нативно рендерит системные шрифты macOS.

---

## 2. Строго Chromium: двухрежимная стратегия рантайма

AntiDebrowser поддерживает **только движки семейства Chromium**. Никаких абстракций под Gecko/Firefox в моделях, БД, флагах и UI нет.

Интерфейс `runtime::ChromiumRuntime` (описание `RuntimeSpec`: пути, SHA-256 архива и бинарника, матрица `RuntimeCapabilities`) поддерживает два честных режима:

### Режим A — `StockChromium` (Chrome for Testing / unbranded Chromium)
Готов сразу, без ожидания сторонних патчей; системный Google Chrome 137+ **не используется** (в нём отключён `--load-extension`).
- **Нативно и надёжно работает:**
  - прокси HTTP/HTTPS/SOCKS5 через наш Rust loopback relay (без утечки DNS и паролей);
  - защита WebRTC (`--force-webrtc-ip-handling-policy` + `Default/Preferences` + MV3 `chrome.privacy`);
  - скрытие `navigator.webdriver` (выделенный ненулевой `--remote-debugging-port`, без `--enable-automation`, `--disable-blink-features=AutomationControlled`);
  - часовой пояс на macOS (`TZ=<IANA>`) и язык (`--lang` + `Preferences.intl.accept_languages`);
  - изоляция профилей, расширений (`--load-extension`), контроль окна (`window_fit`).
- **Опциональное встроенное MV3-расширение (`Stealth Guard`):**
  - усиливает WebRTC через `chrome.privacy.network.webRTCIPHandlingPolicy`;
  - по явному переключателю профиля включает детерминированный per-seed шум Canvas/Audio/WebGL в `world: "MAIN"` на `document_start` (с честной пометкой в UI, что JS-подмена помогает развязать профили на обычных сайтах, но может определяться строгими антифродами);
  - **честное ограничение:** в режиме `StockChromium` ОС (`platform`) и GPU vendor/renderer не подменяются, чтобы не создавать противоречивый отпечаток.

### Режим B — `PatchedChromium` (Apostate / AliasMode Chromium 155, GPL-3.0)
Подключаемый движок с C++-патчами в Blink/V8/WebRTC/ANGLE (скачивается по SHA-256 с проверкой архива и бинарника, распаковка на macOS через системный `ditto -x -k` для сохранения symlink'ов и подписи bundle).
- Лаунчер передаёт нативные C++-флаги: `--fingerprint=<seed>`, `--fingerprint-platform`, `--fingerprint-screen-width/height`, `--fingerprint-timezone`, `--fingerprint-locale`, `--fingerprint-hardware-concurrency` (ограничено сверху реальным числом ядер хоста), `--fingerprint-noise`, `--fingerprint-webrtc-ip`, `--aliasmode-window-label`, `--aliasmode-keep-alive`.
- Встроенные JS-подмены отпечатка автоматически отключаются, чтобы не оставлять следов в JS-мире.
- В обоих режимах **не передаётся** ручной `--user-agent` (чтобы не ломать согласованность с `Sec-CH-UA`), и **всегда работает** наш Rust Loopback Proxy Relay.

---

## 3. Карта модулей `crates/core`

```text
crates/core/src/
├── lib.rs             # Публичный фасад ядра и реэкспорт базовых типов
├── models.rs          # Profile, ProxySpec, LaunchInfo, Group, Extension, RuntimeSpec, Fingerprint, Trash
├── profile_id.rs      # Валидация ID (^[A-Za-z0-9][A-Za-z0-9_-]*$, 1..=128, запрет device names) + path containment
├── locale.rs          # Офлайн-таблицы ISO-country -> BCP-47 и IANA-tz -> ISO-country + проверка mismatch
├── fingerprint.rs     # FNV-1a 32-bit seed, Mulberry32 PRNG, генерация/аттестация 23 полей (9 verdict fields)
├── proxy.rs           # Парсер URL/legacy/IPv6, канонизация IP, tokio+rustls loopback relay (HTTP/HTTPS/SOCKS5),
│                      # 3-попыточный чекер + детекция bypass/402/407/TLS/DNS, GeoIP гонка + 60s кэш
├── store.rs           # SQLite (WAL, FK, busy_timeout), миграции, CRUD профилей/групп/расширений, trash, clone
├── prefs.rs           # Атомарная правка Default/Preferences, repairCorruptPrefs (в "{}"), очистка Singleton*
├── process_macos.rs   # Нативный скан процессов macOS (proc_listallpids, proc_pidpath, sysctl KERN_PROCARGS2)
├── cdp.rs             # Сырой CDP-клиент (tokio-tungstenite): /json/version, Browser.close, raiseWindow,
│                      # window_fit watcher, изолированный захват отпечатка без внешнего трафика, histograms
├── runtime.rs         # Реестр Chromium-рантаймов, докачка (reqwest), двухуровневый SHA-256, ditto, prune
├── extensions.rs      # Установка ZIP / CRX2 / CRX3 (криптоверификация + manifest.key), Chrome Web Store,
│                      # генерация встроенного MV3-расширения
└── launcher.rs        # State machine запуска/остановки: per-profile lock, provisional launches, keep_open,
                       # reconcile survivors, graceful Browser.close -> SIGKILL fallback, пост-стоп очистка кэшей
```

---

## 4. Хранение данных и схема SQLite (WAL)

Корень данных macOS: `~/Library/Application Support/com.antidebrowser.desktop/`

```text
com.antidebrowser.desktop/
├── antidebrowser.sqlite     # SQLite (WAL)
├── runtimes/                # chromium-<ver>-<rel>/Chromium.app/...
├── profiles/<profile_id>/   # Изолированные --user-data-dir
├── extensions/<ext_id>/     # Распакованные расширения
└── logs/                    # Логи tracing
```

Обязательные прагмы при открытии соединения:
```sql
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
```

### Основные таблицы
- **`groups`**: `name PRIMARY KEY`, `parent_name` (иерархия папок), `label`, `extension_defaults_json`, `created_at`. Удаление папки переводит профили в ungrouped (`group_name = ''`); папку с подпапками удалять запрещено.
- **`profiles`**:
  - идентичность: `id PRIMARY KEY` (стабильный `rowid` через `ON CONFLICT(id) DO UPDATE`), `custom_no`, `name`, `group_name`, `tags_json`, `notes`;
  - прокси: `proxy_json`, `proxy_error` (карантин битого прокси: никогда не сбрасывается молча в прямой IP, блокирует старт до исправления);
  - отпечаток (фиксируется один раз при создании): `fingerprint_seed`, `platform_os`, `screen_width`, `screen_height`, `hardware_concurrency`, `locale`, `timezone`, `timezone_manual`, `stealth_ext_enabled`, `fp_expected_json`, `fp_observed_json`, `fp_verdict_json`;
  - поведение и жизненный цикл: `keep_open INTEGER NOT NULL DEFAULT 0`, `extensions_json`, `trashed_at INTEGER NOT NULL DEFAULT 0` (soft-delete без удаления `user_data_dir`), `created_at`, `updated_at`, `last_open_at`.
- **`launches`**: `profile_id PRIMARY KEY`, `pid`, `debug_port`, `relay_port`, `ws_url`, `started_at`, `binary_path`, `binary_sha256`, `user_data_dir`, `persona_digest`, `persona_json`, `headless`.
  - Provisional-строка пишется **до** `Command::spawn()`; при редактировании работающего профиля `profiles` обновляется сразу, а `launches.persona_json` сохраняет активную персону до перезапуска.
- **`extensions`**: `id PRIMARY KEY`, `name`, `extension_id`, `load_dir`, `source`, `created_at`.
- **`settings`**: `key PRIMARY KEY`, `value_json` (выбранный рантайм, кастомный путь Chromium, тема, политика автозапуска).

### Защита данных и клонирование
- Все JSON-конфиги (`Default/Preferences`) пишутся атомарно (`tmp` → `sync_all` → `rename`).
- Битый `Default/Preferences` атомарно сбрасывается в `"{}"`, но **не удаляется** (иначе Chromium сбрасывает session cookies).
- Клонирование: по умолчанию клон настроек с новым `id` и новым `fingerprint_seed`; клон с данными сессии разрешён только для остановленного профиля (с исключением `Singleton*` и всех кэш-папок).
- Пост-стоп очистка удаляет только перестраиваемые кэши (`GPUCache`, `Service Worker`, `Dawn*`, `ShaderCache`, `component_crx_cache`), никогда не трогая `Network/Cookies`, `Local Storage`, `IndexedDB`, `Preferences`, `Local State`.

---

## 5. Сетевой контур (Rust Proxy Relay, проверка и GeoIP)

```text
Chromium (--proxy-server=http://127.0.0.1:<relay_port>)
   │  plain HTTP / CONNECT (без логинов и паролей в argv)
   ▼
Rust Loopback Relay (tokio + tokio-util::CancellationToken)
   ├── HTTP upstream   -> инъекция Proxy-Authorization + Connection: close (для plain HTTP)
   ├── HTTPS upstream  -> TLS (tokio-rustls + webpki-roots) -> CONNECT + Proxy-Authorization
   └── SOCKS5 upstream -> RFC 1928/1929 (строгий метод 0x02 при наличии user, без downgrade в 0x00;
                          ATYP=0x03 DOMAINNAME — DNS резолвится строго на прокси)
```

- **Пароли прокси** хранятся в `secrecy::SecretString` и никогда не попадают в `argv` Chromium, логи или списки UI (для UI и логов — только `host:port`).
- **Переживание рестарта:** порт моста сохраняется в `launches.relay_port`; при перезапуске AntiDebrowser для выжившего Chromium поднимается relay на том же порту.
- **Мгновенный kill-switch:** при остановке профиля `CancellationToken` немедленно разрывает все активные `copy_bidirectional`-туннели.
- **Честная проверка прокси:** 3 попытки через тот же локальный relay + 1 прямой baseline-запрос (детекция утечки `proxy_bypassed`, ротации IP, нестабильности и типизированных ошибок `AuthenticationFailed(407)`, `PaymentRequired(402)`, `ForbiddenByProxy(403)`, `TlsError`, `DnsFailed`, `Timeout`, `ConnectionRefused`, `NetworkUnreachable`). `407` в браузер не пробрасывается (чтобы не всплывал системный попап авторизации).
- **GeoIP:** параллельная гонка `get.geojs.io` (MaxMind, 4 s) и `ip-api.com` (10 s) + IPv6 fallback `v6.ipinfo.io`, с 60-секундным кэшем на кортеж прокси и автоподбором локали по офлайн-таблицам `locale.rs`.

---

## 6. Защита Google-сессий

На основе реальной диагностики потери cookies Google в Chromium на macOS закладываются жёсткие инварианты:
1. **Переменные окружения:** всегда передавать `GOOGLE_API_KEY=no` (убирает 56px жёлтую плашку «Google API keys are missing») и **явно удалять** (`env_remove`) `GOOGLE_DEFAULT_CLIENT_ID` и `GOOGLE_DEFAULT_CLIENT_SECRET` — их установка даже в `"no"` активирует DICE `AccountReconcilor`, который при перезапуске молча шлёт `accounts.google.com/Logout`.
2. **Отключение DBSC:** `--disable-features=DeviceBoundSessions,EnableBoundSessionCredentials` (все дополнительные фичи объединяются в один флаг `--disable-features=...`, так как Chromium читает только последний).
3. **Изоляция Keychain на macOS:** `--use-mock-keychain`, чтобы разные по подписи сборки Chromium не конфликтовали за системный элемент `Chromium Safe Storage` и не теряли ключ шифрования cookies.
4. **Defense-in-depth:** в `Default/Preferences` при подготовке закрытого профиля выставляется `"signin": { "allowed_on_next_startup": false }` (отключает браузерный sign-in, сохраняя обычный веб-вход в Google; проверяется по CDP-гистограмме `Signin.SigninAllowed == 0`).
5. **Корректный выход:** всегда останавливать профиль через CDP `Browser.close` (сброс cookies/sessions на диск), и только после таймаута `graceful_stop_ms` применять `SIGKILL` к подтверждённым PID.

---

## 7. Защита от утечек WebRTC и CDP-гигиена

- **С прокси:** `--force-webrtc-ip-handling-policy=disable_non_proxied_udp` + атомарная запись `webrtc.ip_handling_policy = "disable_non_proxied_udp"` в `Default/Preferences` + (при включённом MV3-расширении) `chrome.privacy.network.webRTCIPHandlingPolicy.set`. В режиме `PatchedChromium` дополнительно передаётся `--fingerprint-webrtc-ip=<exit_ip>`.
- **Без прокси (прямой выход / VPN):** `--force-webrtc-ip-handling-policy=default_public_interface_only`.
- **CDP-гигиена:**
  - никогда не включать постоянный `Runtime.enable` или `Emulation.setFocusEmulationEnabled(true)` на живых вкладках пользователя;
  - аттестация отпечатка выполняется в изолированной фоновой вкладке (`about:blank` → фиктивный HTTPS через `Fetch.fulfillRequest`, 0 байт внешнего трафика, немедленное закрытие);
  - `window_fit` работает на browser-level WebSocket (`Browser.getWindowBounds` / `setWindowBounds`) без подключения к страницам.

---

## 8. Постоянный режим профилей (`keep_open`)

Флаг `keep_open` хранится в таблице `profiles` (без внешнего JSON-файла) и обеспечивает работу «вечных» профилей (например, для агентов или постоянных аккаунтов):
1. **Автозапуск:** при старте AntiDebrowser все не-удалённые профили с `keep_open = 1` запускаются в оконном режиме (`headless = false`), пропуская уже живые survivors; ошибка одного профиля не блокирует остальные.
2. **Совместимость с автоматизацией:** запрос на открытие `keep_open`-профиля с `headless = true` не вызывает `mode_conflict`, а подключается к открытому оконному экземпляру с `owned_by_connection = false`.
3. **Защита от закрытия клиентом:** закрытие внешней сессии не останавливает процесс `keep_open`-профиля.
4. **Явная остановка:** ручная кнопка «Стоп» в UI и штатный выход из AntiDebrowser (`Cmd+Q` / подтверждённое закрытие) закрывают `keep_open`-профиль штатным `Browser.close`.

---

## 9. Дизайн-система интерфейса (Apple HIG для macOS)

- **Нативное окно:** `1240×800` (минимум `980×640`), `titleBarStyle: "Overlay"`, `hiddenTitle: true`, верхняя перетаскиваемая зона (`data-tauri-drag-region`) с безопасным отступом слева ~78 px под macOS traffic lights.
- **Темы:** полная поддержка светлой и тёмной системных тем macOS (`prefers-color-scheme` + ручной переключатель в настройках) на семантических CSS-токенах (высокий контраст, мягкие системные разделители 1px, без тяжёлых веб-теней и кислотных градиентов).
- **Типографика:** системный стек `-apple-system, BlinkMacSystemFont, "SF Pro Text", "SF Pro Display"` с табличными цифрами (`tabular-nums`) для портов, задержек прокси, серийных номеров и разрешений.
- **Компоновка:** двухколоночная macOS-структура — компактный sidebar (Профили, Группы/папки, Прокси, Расширения, Корзина, Настройки + статус движка Chromium) и основная рабочая область с быстрым поиском, фильтрами и аккуратной таблицей/списком профилей.
- **Ясность статусов:** бейджи состояния процесса (`Запущен` / `Остановлен` / `Нужен перезапуск`), статуса прокси (`OK` / `Ротация` / `Ошибка 402/407/...` / `Утечка`), индикатор `keep_open`, честные бейджи режима движка (`Stock CfT` vs `Patched C++`).
- **Нативные диалоги:** выбор файлов расширений/бинарников и подтверждение закрытия с активными профилями — через `tauri-plugin-dialog`.
