# AntiDebrowser

> **English summary:** AntiDebrowser is a local, standalone antidetect browser for macOS (Apple Silicon) and Windows (x64) built on Chromium with Tauri v2 and Rust. It runs 100% locally with no cloud sync, subscriptions, or telemetry, and ships with a built-in 29-tool MCP server for AI coding agents (Claude Code, Codex, Antigravity). Download installers at [antidebrowser.kurilov.cloud](https://antidebrowser.kurilov.cloud), Russian mirror [antidebrowser.gildiya7.ru](https://antidebrowser.gildiya7.ru), or [GitHub Releases](https://github.com/ykurilov/AntiDebrowser/releases/latest).

**AntiDebrowser** — локальный автономный антидетект-браузер для **macOS** и **Windows** на базе Chromium. Все профили, отпечатки, прокси и пароли хранятся только на вашем компьютере: без облака, подписок, аккаунтов и телеметрии.

- **Сайт загрузки:** [https://antidebrowser.kurilov.cloud](https://antidebrowser.kurilov.cloud)
- **Российское зеркало:** [https://antidebrowser.gildiya7.ru](https://antidebrowser.gildiya7.ru)
- **Последний релиз:** [https://github.com/ykurilov/AntiDebrowser/releases/latest](https://github.com/ykurilov/AntiDebrowser/releases/latest)

## Ключевые возможности

- **Patched Chromium 155 (C++ антидетект):** нативная подмена отпечатков на уровне движка (Canvas, WebGL, Audio, экран, аппаратные параметры, WebRTC, User-Agent и Client Hints).
- **Прокси с авто-GeoIP:** поддержка HTTP, HTTPS и SOCKS5, проверка стабильности и ротации IP, автоматическая синхронизация часового пояса, локали и геолокации под выходной IP.
- **Встроенный MCP-сервер (29 инструментов):** готовая интеграция для ИИ-агентов (**Claude Code**, **Codex**, **Antigravity**) с изолированными фоновыми вкладками без перехвата фокуса окна.
- **Сейф паролей:** хранение учётных данных по профилям и доменам с безопасной подстановкой на странице без передачи паролей в контекст модели.
- **Регулятор человеческого темпа:** режимы `Fast / Normal / Careful` и отдельные правила по доменам для аккуратной автоматизации.
- **Гибкая автоочистка при закрытии:** выборочная очистка истории, вкладок, cookies и хранилища сайтов для каждого профиля.
- **Защита личных профилей:** флаг запрета доступа агентам (`block_agent_access`) полностью изолирует личные профили от MCP-инструментов.

## Установка и первый запуск

Скачайте установщик для вашей системы со страницы [релизов](https://github.com/ykurilov/AntiDebrowser/releases/latest), с сайта [antidebrowser.kurilov.cloud](https://antidebrowser.kurilov.cloud) или с российского зеркала [antidebrowser.gildiya7.ru](https://antidebrowser.gildiya7.ru).

### macOS (Apple Silicon, `.dmg`)

1. Откройте `AntiDebrowser_0.1.0_aarch64.dmg` и перетащите **AntiDebrowser.app** в папку **Applications**.
2. Приложение подписано локальной ad-hoc подписью (без нотаризации Apple), поэтому перед первым запуском снимите карантин в терминале:
   ```bash
   xattr -cr /Applications/AntiDebrowser.app
   ```
3. Запустите **AntiDebrowser** из «Программ».

### Windows (x64, `.exe`)

1. Запустите `AntiDebrowser_0.1.0_x64-setup.exe`.
2. Если появится окно **Windows Defender SmartScreen**, нажмите **«Подробнее»** → **«Выполнить в любом случае»**.
3. Завершите установку по шагам мастера.

## Сборка из исходников

Требования: **Rust** (stable), **Node.js 20+**, **pnpm** и системные зависимости **Tauri v2**.

```bash
# Установка зависимостей интерфейса и сборка фронтенда
pnpm --dir ui install --frozen-lockfile
pnpm --dir ui build

# Сборка десктопного приложения (macOS)
pnpm --dir ui exec tauri build --config src-tauri/tauri.macos.conf.json --bundles app

# Сборка MCP-сервера
cargo build --release -p antidebrowser-mcp
```

На Windows используйте `pnpm --dir ui exec tauri build` для сборки установщика NSIS (`.exe`).

## Автообновление и выпуск новых версий

AntiDebrowser проверяет наличие обновлений автоматически (подписанные пакеты Tauri Updater публикуются на `antidebrowser.kurilov.cloud/downloads/latest.json`, на российском зеркале `antidebrowser.gildiya7.ru/downloads/latest.json` и с резервом в GitHub Releases). Проверить обновления вручную можно в разделе **«Настройки»**.

Выпуск новой версии полностью автоматизирован через GitHub Actions (`.github/workflows/release.yml`):

```bash
# Поднять версию во всех файлах, обновить Cargo.lock, сделать коммит и тег v0.1.1
./scripts/release.sh 0.1.1

# Отправить ветку и тег (или сразу передать --push скрипту выше)
git push origin main v0.1.1
```

После отправки тега `v*` GitHub Actions собирает подписанные пакеты для macOS (Apple Silicon) и Windows (x64), формирует `latest.json` и `SHA256SUMS.txt`, публикует GitHub Release и автоматически обновляет сайт [antidebrowser.kurilov.cloud](https://antidebrowser.kurilov.cloud) и российское зеркало [antidebrowser.gildiya7.ru](https://antidebrowser.gildiya7.ru).

## Лицензия

MIT
