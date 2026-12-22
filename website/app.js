(() => {
  "use strict";

  const I18N = {
    ru: {
      pageTitle: "AntiDebrowser — Локальный антидетект-браузер для людей и ИИ-агентов",
      pageDesc:
        "Автономный open-source антидетект-браузер на базе Patched Chromium 155 с C++ подменой отпечатка, сейфом паролей и 29 MCP-инструментами для Claude Code, Codex и Antigravity.",
      "nav.features": "Возможности",
      "nav.mcp": "ИИ-агенты (MCP)",
      "nav.start": "Первый запуск",
      "hero.titleLine1": "Локальный антидетект-браузер.",
      "hero.titleLine2": "Создан для людей и ИИ-агентов.",
      "hero.subtitle":
        "Автономный браузер на базе Patched Chromium 155 с C++ антидетектом, без облака и подписок — с нативным управлением для Claude Code, Codex и Antigravity.",
      "hero.downloadMac": "Скачать для macOS",
      "hero.downloadWin": "Скачать для Windows",
      "hero.openGithub": "Открыть на GitHub",
      "hero.specMac": "macOS 14+ · Apple Silicon (M1–M4) · DMG",
      "hero.specWin": "Windows 10/11 · 64-bit · Установщик EXE",
      "hero.releases": "GitHub Releases & SHA-256",
      "hero.previewAlt": "Интерфейс AntiDebrowser: список профилей, статусы прокси, отпечатки и теги",
      "features.eyebrow": "Возможности",
      "features.title": "Почему AntiDebrowser",
      "features.lead":
        "Всё нужное для чистой работы с профилями и ИИ-агентами — без облачных серверов и ежемесячных платежей.",
      "features.f1.title": "C++ антидетект (Patched Chromium 155)",
      "features.f1.desc":
        "Подмена отпечатка на уровне движка: Canvas, WebGL, шрифты, WebRTC, локаль и часовой пояс без рассинхрона.",
      "features.f2.title": "100% локально и бесплатно",
      "features.f2.desc":
        "Никаких облаков, аккаунтов и подписок. Все профили, куки и пароли хранятся только на вашем компьютере.",
      "features.f3.title": "29 инструментов MCP для ИИ-агентов",
      "features.f3.desc":
        "Подключение в один клик к Claude Code, Codex и Antigravity. Агенты работают в изолированных фоновых вкладках, не перехватывая фокус.",
      "features.f4.title": "Сейф паролей и приватность",
      "features.f4.desc":
        "Подстановка паролей напрямую в изолированный мир браузера, блокировка доступа ИИ к личным профилям в один тумблер, полная очистка следов при закрытии.",
      "features.f5.title": "Человеческий темп действий",
      "features.f5.desc":
        "Встроенный регулятор пауз (Быстрый / Обычный / Осторожный) с правилами по доменам, чтобы сайты не ругались на слишком быстрые клики агентов.",
      "features.f6.title": "Открытый исходный код",
      "features.f6.desc":
        "Написано на Rust + Tauri v2 + React. Лёгкий вес (~8 МБ установщик Windows), быстрый старт, код открыт на GitHub.",
      "mcp.eyebrow": "ИИ-агенты",
      "mcp.title": "Подключение ИИ-агентов (MCP)",
      "mcp.lead":
        "Без ручного редактирования JSON и танцев с путями. Подключите любимого агента за три коротких шага.",
      "mcp.s1.title": "Откройте «Настройки → MCP»",
      "mcp.s1.desc":
        "В AntiDebrowser уже встроен локальный MCP-сервер с 29 инструментами управления вкладками, формами и профилями.",
      "mcp.s2.title": "Нажмите «Подключить»",
      "mcp.s2.desc":
        "Выберите Claude Code, Codex или Antigravity — приложение само пропишет рабочий конфиг в нужном формате.",
      "mcp.s3.title": "Готово к работе",
      "mcp.s3.desc":
        "Агент видит браузер, открывает изолированные фоновые вкладки в профиле по умолчанию и не мешает вашей работе.",
      "mcp.supported": "Подключение в один клик:",
      "start.eyebrow": "Установка",
      "start.title": "Первый запуск",
      "start.lead":
        "Открытые сборки распространяются без платных сертификатов. Ниже — короткая подсказка для первого открытия.",
      "start.macSub": "Apple Silicon (M1–M4) · macOS 14+",
      "start.winSub": "Windows 10 / 11 · 64-bit",
      "start.yourOs": "Ваша ОС",
      "start.macBody":
        "Откройте <code>.dmg</code> и перетащите <code>AntiDebrowser.app</code> в папку <strong>Программы</strong>. Так как сборка открытая и без платной подписи Apple Developer, при первом запуске выполните в Терминале одну команду:",
      "start.winBody1":
        'Запустите установщик <code data-release-version="windows-filename">AntiDebrowser_{{VERSION}}_x64-setup.exe</code>. Если Windows SmartScreen покажет предупреждение для новой открытой программы, нажмите <strong>«Подробнее» → «Выполнить в любом случае»</strong>.',
      "start.winBody2":
        "При первом старте AntiDebrowser сам предложит скачать движок Patched Chromium 155.",
      "start.copy": "Скопировать",
      "start.copied": "Скопировано",
      "footer.meta": "Открытый исходный код · macOS & Windows",
    },
    en: {
      pageTitle: "AntiDebrowser — Local Antidetect Browser for People & AI Agents",
      pageDesc:
        "Standalone open-source antidetect browser powered by Patched Chromium 155 with native C++ fingerprint spoofing, password vault, and 29 MCP tools for Claude Code, Codex, and Antigravity.",
      "nav.features": "Features",
      "nav.mcp": "AI Agents (MCP)",
      "nav.start": "First Launch",
      "hero.titleLine1": "Local antidetect browser.",
      "hero.titleLine2": "Built for people and AI agents.",
      "hero.subtitle":
        "Standalone browser powered by Patched Chromium 155 with C++ antidetect, zero cloud or subscriptions — with native control for Claude Code, Codex, and Antigravity.",
      "hero.downloadMac": "Download for macOS",
      "hero.downloadWin": "Download for Windows",
      "hero.openGithub": "View on GitHub",
      "hero.specMac": "macOS 14+ · Apple Silicon (M1–M4) · DMG",
      "hero.specWin": "Windows 10/11 · 64-bit · EXE Installer",
      "hero.releases": "GitHub Releases & SHA-256",
      "hero.previewAlt": "AntiDebrowser interface showing isolated profiles, proxy health, fingerprints, and tags",
      "features.eyebrow": "Capabilities",
      "features.title": "Why AntiDebrowser",
      "features.lead":
        "Everything you need for clean multi-profile workflows and AI automation — with no cloud servers or monthly fees.",
      "features.f1.title": "C++ Antidetect (Patched Chromium 155)",
      "features.f1.desc":
        "Engine-level fingerprint spoofing for Canvas, WebGL, fonts, WebRTC, locale, and timezone with zero desync.",
      "features.f2.title": "100% Local & Free",
      "features.f2.desc":
        "No cloud accounts, telemetry, or subscriptions. Every profile, cookie jar, and credential stays strictly on your machine.",
      "features.f3.title": "29 MCP Tools for AI Agents",
      "features.f3.desc":
        "One-click setup for Claude Code, Codex, and Antigravity. Agents operate in isolated background tabs without stealing focus.",
      "features.f4.title": "Password Vault & Privacy",
      "features.f4.desc":
        "Injects credentials directly into the browser isolated world, blocks AI access to personal profiles in one toggle, and cleans traces on close.",
      "features.f5.title": "Human-like Action Pacing",
      "features.f5.desc":
        "Built-in speed governor (Fast / Normal / Careful) with per-domain rules so sites never flag robotic agent clicks.",
      "features.f6.title": "Open Source",
      "features.f6.desc":
        "Built with Rust + Tauri v2 + React. Lightweight (~8 MB Windows installer), instant launch, and fully auditable on GitHub.",
      "mcp.eyebrow": "AI Agents",
      "mcp.title": "Connect AI Agents (MCP)",
      "mcp.lead":
        "No manual JSON editing or path wrangling. Connect your favorite coding agent in three quick steps.",
      "mcp.s1.title": "Open Settings → MCP",
      "mcp.s1.desc":
        "AntiDebrowser ships with a built-in local MCP server exposing 29 tools for tabs, forms, credentials, and profiles.",
      "mcp.s2.title": "Click Connect",
      "mcp.s2.desc":
        "Pick Claude Code, Codex, or Antigravity — the app writes the exact client configuration automatically.",
      "mcp.s3.title": "Ready to go",
      "mcp.s3.desc":
        "Your agent sees the browser, opens isolated background tabs in the default profile, and stays out of your way.",
      "mcp.supported": "One-click integration:",
      "start.eyebrow": "Setup",
      "start.title": "First Launch",
      "start.lead":
        "Open-source builds are distributed without paid code-signing certificates. Here is how to open the app the first time.",
      "start.macSub": "Apple Silicon (M1–M4) · macOS 14+",
      "start.winSub": "Windows 10 / 11 · 64-bit",
      "start.yourOs": "Your OS",
      "start.macBody":
        "Open the <code>.dmg</code> and drag <code>AntiDebrowser.app</code> into <strong>Applications</strong>. Since this open-source build is unsigned, run one command in Terminal before the first launch:",
      "start.winBody1":
        'Run <code data-release-version="windows-filename">AntiDebrowser_{{VERSION}}_x64-setup.exe</code>. If Windows SmartScreen warns about a new open-source app, click <strong>More info → Run anyway</strong>.',
      "start.winBody2":
        "On first start, AntiDebrowser automatically prompts to download the Patched Chromium 155 engine.",
      "start.copy": "Copy",
      "start.copied": "Copied",
      "footer.meta": "Open Source · macOS & Windows",
    },
  };

  const HTML_KEYS = new Set(["start.macBody", "start.winBody1"]);
  let currentLang = document.documentElement.lang === "en" ? "en" : "ru";
  let releaseInfo = null;

  function readFallbackVersion() {
    const el = document.querySelector('[data-release-version="prefixed"]');
    const text = el ? el.textContent.trim() : "";
    const match = text.match(/v?([0-9]+\.[0-9]+\.[0-9]+(?:[-.][0-9A-Za-z.]+)?)/);
    return match ? match[1] : "0.1.0";
  }

  const FALLBACK_VERSION = readFallbackVersion();

  function isSafeDownloadUrl(url) {
    if (typeof url !== "string" || !url.trim()) return false;
    const trimmed = url.trim();
    return trimmed.startsWith("/downloads/") || /^https:\/\//i.test(trimmed);
  }

  function formatSizeMB(bytes, lang) {
    if (typeof bytes !== "number" || !Number.isFinite(bytes) || bytes <= 0) {
      return null;
    }
    const mb = (bytes / (1024 * 1024)).toFixed(1);
    return lang === "en" ? `${mb} MB` : `${mb} МБ`;
  }

  function applyReleaseToDOM() {
    const version = (releaseInfo && releaseInfo.version) || FALLBACK_VERSION;
    const mac = releaseInfo && releaseInfo.installers && releaseInfo.installers.macos_arm64;
    const win = releaseInfo && releaseInfo.installers && releaseInfo.installers.windows_x64;

    const macFilename =
      (mac && typeof mac.filename === "string" && mac.filename.trim()) ||
      `AntiDebrowser_${version}_aarch64.dmg`;
    const winFilename =
      (win && typeof win.filename === "string" && win.filename.trim()) ||
      `AntiDebrowser_${version}_x64-setup.exe`;

    document.querySelectorAll("[data-release-version]").forEach((el) => {
      const mode = el.getAttribute("data-release-version") || "raw";
      if (mode === "prefixed") {
        el.textContent = `v${version}`;
      } else if (mode === "windows-filename") {
        el.textContent = winFilename;
      } else if (mode === "macos-filename") {
        el.textContent = macFilename;
      } else {
        el.textContent = version;
      }
    });

    const btnMac = document.getElementById("btn-macos");
    if (btnMac && mac && isSafeDownloadUrl(mac.url)) {
      btnMac.setAttribute("href", mac.url.trim());
      btnMac.setAttribute("download", macFilename);
    }

    const btnWin = document.getElementById("btn-windows");
    if (btnWin && win && isSafeDownloadUrl(win.url)) {
      btnWin.setAttribute("href", win.url.trim());
      btnWin.setAttribute("download", winFilename);
    }

    const dict = I18N[currentLang] || I18N.ru;
    const specMac = document.getElementById("spec-macos");
    if (specMac) {
      const macSize = mac ? formatSizeMB(mac.size, currentLang) : null;
      specMac.textContent = macSize ? `${dict["hero.specMac"]} · ${macSize}` : dict["hero.specMac"];
    }

    const specWin = document.getElementById("spec-windows");
    if (specWin) {
      const winSize = win ? formatSizeMB(win.size, currentLang) : null;
      specWin.textContent = winSize ? `${dict["hero.specWin"]} · ${winSize}` : dict["hero.specWin"];
    }
  }

  async function loadLatestRelease() {
    if (window.location.protocol === "file:") return;
    try {
      const resp = await fetch("/downloads/latest.json", { cache: "no-store" });
      if (!resp.ok) return;
      const data = await resp.json();
      if (!data || typeof data !== "object") return;
      if (typeof data.version !== "string" || !/^[0-9]+\.[0-9]+\.[0-9]+/.test(data.version.trim())) {
        return;
      }
      releaseInfo = {
        version: data.version.trim(),
        installers: data.installers && typeof data.installers === "object" ? data.installers : {},
      };
      applyReleaseToDOM();
    } catch (_) {
      // Offline or local preview: keep default HTML fallback silently.
    }
  }

  function detectOS() {
    const platform =
      (navigator.userAgentData && navigator.userAgentData.platform) ||
      navigator.platform ||
      navigator.userAgent ||
      "";
    const ua = navigator.userAgent || "";
    if (/win/i.test(platform) || /windows/i.test(ua)) {
      return "windows";
    }
    return "macos";
  }

  function applyOSPriority() {
    const os = detectOS();
    const actions = document.getElementById("download-actions");
    const btnMac = document.getElementById("btn-macos");
    const btnWin = document.getElementById("btn-windows");
    const specMac = document.getElementById("spec-macos");
    const specWin = document.getElementById("spec-windows");
    const cardMac = document.getElementById("card-macos");
    const cardWin = document.getElementById("card-windows");

    if (!actions || !btnMac || !btnWin) return;

    if (os === "windows") {
      btnWin.classList.add("btn-primary");
      btnWin.classList.remove("btn-glass");
      btnMac.classList.add("btn-glass");
      btnMac.classList.remove("btn-primary");
      actions.insertBefore(btnWin, btnMac);

      if (specWin && specMac) {
        specWin.classList.add("is-highlighted");
        specMac.classList.remove("is-highlighted");
      }
      if (cardWin && cardMac) {
        cardWin.classList.add("is-current-os");
        cardMac.classList.remove("is-current-os");
      }
    } else {
      btnMac.classList.add("btn-primary");
      btnMac.classList.remove("btn-glass");
      btnWin.classList.add("btn-glass");
      btnWin.classList.remove("btn-primary");

      if (specMac && specWin) {
        specMac.classList.add("is-highlighted");
        specWin.classList.remove("is-highlighted");
      }
      if (cardMac && cardWin) {
        cardMac.classList.add("is-current-os");
        cardWin.classList.remove("is-current-os");
      }
    }
  }

  function applyLanguage(lang) {
    const dict = I18N[lang] || I18N.ru;
    currentLang = lang === "en" ? "en" : "ru";
    document.documentElement.lang = currentLang;
    document.title = dict.pageTitle;

    const descMeta = document.querySelector('meta[name="description"]');
    if (descMeta) descMeta.setAttribute("content", dict.pageDesc);

    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const key = el.getAttribute("data-i18n");
      if (!key || !(key in dict)) return;
      if (HTML_KEYS.has(key)) {
        el.innerHTML = dict[key].replace(/\{\{VERSION\}\}/g, FALLBACK_VERSION);
      } else {
        el.textContent = dict[key];
      }
    });

    applyReleaseToDOM();

    document.querySelectorAll("[data-i18n-alt]").forEach((el) => {
      const key = el.getAttribute("data-i18n-alt");
      if (key && key in dict) el.setAttribute("alt", dict[key]);
    });

    document.querySelectorAll(".lang-btn").forEach((btn) => {
      const active = btn.getAttribute("data-lang") === currentLang;
      btn.classList.toggle("is-active", active);
      btn.setAttribute("aria-pressed", String(active));
    });

    try {
      localStorage.setItem("adb_lang", currentLang);
    } catch (_) {}
  }

  function initLanguageSwitcher() {
    document.querySelectorAll(".lang-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const nextLang = btn.getAttribute("data-lang");
        if (nextLang) applyLanguage(nextLang);
      });
    });
    applyLanguage(currentLang);
  }

  function initThemeToggle() {
    const toggle = document.getElementById("theme-toggle");
    if (!toggle) return;

    const updateMetaTheme = (theme) => {
      const meta = document.querySelector('meta[name="theme-color"]');
      if (meta) meta.setAttribute("content", theme === "dark" ? "#0c0d10" : "#f5f5f7");
    };

    updateMetaTheme(document.documentElement.getAttribute("data-theme") || "light");

    toggle.addEventListener("click", () => {
      const cur = document.documentElement.getAttribute("data-theme") || "light";
      const next = cur === "dark" ? "light" : "dark";
      document.documentElement.setAttribute("data-theme", next);
      updateMetaTheme(next);
      try {
        localStorage.setItem("adb_theme", next);
      } catch (_) {}
    });
  }

  function initCopyButtons() {
    document.querySelectorAll("[data-copy-target]").forEach((btn) => {
      let timer = null;
      btn.addEventListener("click", async () => {
        const targetId = btn.getAttribute("data-copy-target");
        const targetEl = targetId ? document.getElementById(targetId) : null;
        if (!targetEl) return;

        const text = targetEl.textContent.trim();
        let copied = false;

        try {
          await navigator.clipboard.writeText(text);
          copied = true;
        } catch (_) {
          const ta = document.createElement("textarea");
          ta.value = text;
          ta.style.position = "fixed";
          ta.style.opacity = "0";
          document.body.appendChild(ta);
          ta.select();
          try {
            copied = document.execCommand("copy");
          } catch (_) {}
          document.body.removeChild(ta);
        }

        if (!copied) return;
        const label = btn.querySelector("span");
        const dict = I18N[currentLang] || I18N.ru;
        btn.classList.add("is-copied");
        if (label) label.textContent = dict["start.copied"];

        if (timer) clearTimeout(timer);
        timer = setTimeout(() => {
          btn.classList.remove("is-copied");
          if (label) label.textContent = (I18N[currentLang] || I18N.ru)["start.copy"];
        }, 1800);
      });
    });
  }

  applyOSPriority();
  initLanguageSwitcher();
  initThemeToggle();
  initCopyButtons();
  loadLatestRelease();
})();
