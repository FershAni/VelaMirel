<div align="center">
  <img src="docs/assets/vela-mirel-banner.png" width="100%" alt="Vela Mirel — DPI · WARP AWG · MASQUE · Smart DNS · Telegram Proxy" />
  <br/><br/>

  <p>
    <a href="https://github.com/FershAni/VelaMirel/releases/latest"><img src="https://img.shields.io/github/v/release/FershAni/VelaMirel?style=flat-square&label=Release&labelColor=0A192F&color=5CE1E6" alt="Latest Release" /></a>
    <a href="https://github.com/FershAni/VelaMirel/releases"><img src="https://img.shields.io/github/downloads/FershAni/VelaMirel/total?style=flat-square&label=Downloads&labelColor=0A192F&color=134E5E" alt="Total Downloads" /></a>
    <img src="https://img.shields.io/badge/Android-8.0%2B%20(API%2026%E2%80%9336)-0A192F?style=flat-square&logo=android&logoColor=5CE1E6" alt="Android 8.0+" />
    <img src="https://img.shields.io/badge/Android%20TV-Ready-0A192F?style=flat-square&logo=android&logoColor=5CE1E6" alt="Android TV" />
    <img src="https://img.shields.io/badge/Core-Rust-0A192F?style=flat-square&logo=rust&logoColor=5CE1E6" alt="Rust Core" />
    <img src="https://img.shields.io/badge/ELF-16%20KiB%20Page%20Size-0A192F?style=flat-square&labelColor=0A192F&color=134E5E" alt="16 KiB Page Size" />
    <img src="https://img.shields.io/badge/License-MIT-0A192F?style=flat-square&labelColor=0A192F&color=134E5E" alt="MIT License" />
  </p>

  <p>
    <a href="https://t.me/velamirel_news"><b>Telegram-канал (@velamirel_news)</b></a>
    &nbsp;·&nbsp;
    <a href="https://t.me/velamirel"><b>Сообщество (@velamirel)</b></a>
    &nbsp;·&nbsp;
    <a href="https://pay.cloudtips.ru/p/dbcd455b"><b>Сказать спасибо (CloudTips)</b></a>
  </p>

  <p>
    <sub>
      <a href="#интерфейс">Интерфейс</a> ·
      <a href="#режимы-работы">Режимы</a> ·
      <a href="#основные-возможности">Возможности</a> ·
      <a href="#установка-и-проверка-подлинности">Установка</a> ·
      <a href="#частые-вопросы-faq">FAQ</a> ·
      <a href="#сообщество">Сообщество</a> ·
      <a href="#сторонние-компоненты-и-благодарности">Благодарности</a>
    </sub>
  </p>
</div>

---

> [!NOTE]
> **Vela Mirel — это полностью переписанный с нуля ByeByeDPI+.**
>
> Проект создан тем же автором как прямое продолжение и замена **ByeByeDPI+**: вся архитектура написана заново на чистом **Rust** (`libvelacore.so`) и **Kotlin Jetpack Compose** без старого C-кода. Предыдущая кодовая база сохранена в архивной ветке [`legacy-byebyedpi-plus`](https://github.com/FershAni/VelaMirel/tree/legacy-byebyedpi-plus).

| | ByeByeDPI+ (архив) | **Vela Mirel** |
| :--- | :--- | :--- |
| **Ядро** | C (`ciadpi` + `hev-socks5-tunnel`) | Единое чистое ядро на **Rust** (`libvelacore.so`, `smoltcp` L3/L4) |
| **Режимы** | Локальный DPI-прокси | **DPI** · **Гибрид (DPI + WARP)** · **WARP AWG** · **WARP MASQUE** |
| **WARP / Конфиги** | Нет | Встроенный AWG/MASQUE + импорт своих `.conf` (`I1..I5`, `S1..S4`, `H1..H4`, `PresharedKey`) |
| **Интерфейс** | Классические экраны Android | Единый **Jetpack Compose** UI для смартфонов и Android TV |
| **Пакет** | `io.github.romanvht.byedpi.plus` | `app.velamirel.client` (ставится отдельно, есть импорт старых JSON-бэкапов) |

---

## Релизы

- В разделе **[GitHub Releases](https://github.com/FershAni/VelaMirel/releases)** публикуются **только чистые стабильные версии** (`v1.0.0` и выше) — без тестовых сборок.
- Промежуточные тестовые сборки, новости разработки и обсуждение стратегий выходят в Telegram-канале **[@velamirel_news](https://t.me/velamirel_news)** и группе **[@velamirel](https://t.me/velamirel)**.

---

## Интерфейс

<div align="center">
  <table>
    <tr>
      <td align="center"><img src="docs/assets/screen-home.jpg" width="240" alt="Главная — Vela Mirel" /><br/><sub><b>Главная</b></sub></td>
      <td align="center"><img src="docs/assets/screen-autopilot.jpg" width="240" alt="Автопилот DPI — Vela Mirel" /><br/><sub><b>Автопилот DPI</b></sub></td>
      <td align="center"><img src="docs/assets/screen-settings.jpg" width="240" alt="Настройки — Vela Mirel" /><br/><sub><b>Настройки</b></sub></td>
    </tr>
  </table>
</div>

---

## Режимы работы

| Режим | Как работает | Когда выбирать |
| :--- | :--- | :--- |
| **DPI** | Локальный каскадный TCP/UDP desynchronizer на Rust без внешнего туннеля | Максимальная скорость YouTube и сайтов напрямую |
| **Гибрид** | YouTube и быстрый трафик идут через DPI, заблокированные сервисы и звонки Telegram (VoIP UDP / STUN) — через WARP AWG | Основной повседневный режим на Wi-Fi и LTE |
| **WARP AWG** | Полный туннель WireGuard / AmneziaWG (`vela-awg`) с 3-фазным STUN decoy burst, 120s soft rekey и импортом своих `.conf` | Когда нужен полный туннель или свой конфиг AWG |
| **WARP MASQUE** | Резервный туннель Cloudflare по HTTP/3 и HTTP/2 (`libmasquevpn.so`) | Когда оператор режет UDP WireGuard / AWG |

---

## Основные возможности

- **Автопилот DPI и Студия стратегий** — детерминированный подбор, обучение по подсетям и ISP/ASN, обход 16 KiB троттлинга, AutoTTL по `/24` и `/48`, отдельные ручные слоты для Wi-Fi и мобильной сети, определение региональных белых списков (Рунет).
- **Smart-DNS (DoH / DoT)** — 0-ms синтез, раздельный AI и Game Smart-DNS, кэширование в `FullTunnel` без утечек в DNS провайдера.
- **Встроенный Telegram Прокси** — локальный MTProto WS прокси (`libmirrlyengine.so`) с авто-восстановлением при смене Wi-Fi ↔ 4G/5G.
- **Фильтры и маршрутизация** — 2-сторонний фильтр сайтов («Через WARP» / «Напрямую»), фильтр приложений, авто-режим отдельно для Wi-Fi и мобильной сети, обход локальной сети (RFC1918/LAN).
- **Тест сети** — параллельный замер реального пинга (мс) по каналам `DPI · YouTube`, `WARP AWG · UDP` и `MASQUE · H3/H2`.
- **Android TV и 16 KiB ELF** — навигация с пульта и полная совместимость с 16 KiB page size на 64-битных устройствах (`arm64-v8a`, `x86_64`).

---

## Установка и проверка подлинности

| Файл | Для каких устройств |
| :--- | :--- |
| `app-arm64-v8a-release.apk` | Современные смартфоны и планшеты **(рекомендуется)** |
| `app-armeabi-v7a-release.apk` | ТВ-приставки и 32-битные устройства ARM |
| `app-universal-release.apk` | Универсальный пакет сразу для всех архитектур |

Все официальные сборки подписаны одним релизным сертификатом:

```text
CN=Vela Mirel, O=VelaMirel, C=RU
SHA-256: 8f67e48b05478d3fc64cb3a38cf9953bbb45794c38997ecab810f450bce738fb
```

Проверить подпись можно командой:

```powershell
apksigner verify --print-certs app-arm64-v8a-release.apk
```

---

## Частые вопросы (FAQ)

<details>
<summary><b>Ставится ли Vela Mirel рядом со старым ByeByeDPI+?</b></summary>

Да. У **Vela Mirel** отдельный идентификатор пакета (`app.velamirel.client`), поэтому он устанавливается рядом с прежним **ByeByeDPI+** и не перезаписывает его. Поддерживается импорт JSON-бэкапов настроек из старого приложения.
</details>

<details>
<summary><b>Какой режим лучше выбрать?</b></summary>

Для большинства сетей оптимален **«Гибрид»**: YouTube и быстрые сайты идут напрямую через DPI, а заблокированные ресурсы и голосовые звонки Telegram — через WARP AWG. Если оператор режет UDP для AWG, переключитесь на **«MASQUE»** или **«DPI»**. Проверить реальный пинг всех трёх каналов можно кнопкой **«Тест сети»** на главном экране.
</details>

<details>
<summary><b>Как подключить свой конфиг WARP / AmneziaWG (`.conf`)?</b></summary>

Откройте **Настройки → Свой конфиг WARP / AWG (.conf)** и выберите файл `.conf` или вставьте текст вручную (поддерживаются `PresharedKey`, `S1..S4`, `H1..H4` и `I1..I5`). Если сервер — Cloudflare WARP и нужен максимально быстрый коннект, оставьте включённой опцию **«Резервные эндпоинты Cloudflare»**.
</details>

<details>
<summary><b>Что значит статус «Белые списки (только Рунет)»?</b></summary>

Оператор временно ограничил мобильную сеть белыми списками: российские сайты (например, `ya.ru`) открываются, а зарубежный трафик, DPI и WARP блокируются на уровне сети. Приложение честно сообщает об этом, вместо того чтобы бесконечно крутить переподключения — помогает переход на Wi-Fi или ожидание снятия ограничений.
</details>

---

## Сообщество

- **Telegram-канал (новости и релизы):** [@velamirel_news](https://t.me/velamirel_news)
- **Telegram-группа (чат и стратегии):** [@velamirel](https://t.me/velamirel)
- **Баги и предложения:** [GitHub Issues](https://github.com/FershAni/VelaMirel/issues)
- **Сказать спасибо:** [CloudTips](https://pay.cloudtips.ru/p/dbcd455b) *(добровольные чаевые и благодарность автору)*

---

<details>
<summary><b>Для разработчиков: архитектура и сборка из исходников</b></summary>

<br/>

- **Справочник по стратегиям DPI:** [docs/DPI_STRATEGY_GUIDE.md](docs/DPI_STRATEGY_GUIDE.md)
- **Структура репозитория:**
  - `rust-core/` — Cargo workspace, собирающий `libvelacore.so`:
    - `vela-proto` — кодеки TLS 1.2/1.3 (вкл. PQ-TLS), HTTP, QUIC v1/v2, STUN, DNS.
    - `vela-dpi` — каскадный DPI-движок, AutoTTL, парсер DSL стратегий, SOCKS5.
    - `vela-dns` — DoH/DoT, Smart-DNS, AI/Game split и кэши.
    - `vela-awg` — WireGuard / AmneziaWG + CPS `I1..I5` и 3-фазный каскад.
    - `vela-tun` — `smoltcp` L3/L4 TUN-маршрутизатор (`MSS <= 1140`, IPv6 guard).
    - `vela-autopilot` — канареечные пробы, мутация стратегий и кэш ISP/ASN.
    - `velacore-ffi` — panic-safe JNI-граница (`VelaNative`).
  - `app/` — клиент Android / Android TV на Kotlin + Jetpack Compose.
  - `app/src/main/prebuiltLibs/<abi>/` — неизменяемые пребилд-библиотеки `libmirrlyengine.so` и `libmasquevpn.so`.

### Сборка

Требования: Rust (`rustup` + Android NDK `27.2.12479018`), JDK 21, Android SDK (`build-tools 36.0.0`).

```powershell
# 1. Тесты Rust и строгая проверка без предупреждений
Set-Location "rust-core"
$env:CARGO_BUILD_WARNINGS = "deny"
cargo test --workspace --locked
cargo check --workspace --all-targets --locked
Remove-Item Env:\CARGO_BUILD_WARNINGS -ErrorAction SilentlyContinue

# 2. Юнит-тесты Kotlin, сборка libvelacore.so (4 ABI), Lint и Release APK
$env:JAVA_HOME = '<path-to-jdk-21>'
$env:PATH = "$env:JAVA_HOME\bin;$env:PATH"
Set-Location ".."
.\gradlew.bat testDebugUnitTest testReleaseUnitTest lintVitalRelease assembleRelease --no-daemon

# 3. Проверка 16 KiB ELF, JNI-контракта и подписи APK
powershell -ExecutionPolicy Bypass -File ".\scripts\verify_native_16kb.ps1"
```

### Лицензия

Исходный код Vela Mirel распространяется по лицензии [MIT](LICENSE). Сторонние пребилд-библиотеки в `app/src/main/prebuiltLibs/` остаются под своими лицензиями.

</details>

---

## Сторонние компоненты и благодарности

1. **[MirrlyDev](https://github.com/MirrlyDev) (`Mirrly Engine` & `Mirrly MASQUE`)** — огромная благодарность за готовые нативные бинарные движки:
   - `libmirrlyengine.so` — встроенный локальный Telegram MTProto WS прокси;
   - `libmasquevpn.so` — резервный туннель Cloudflare WARP MASQUE по HTTP/3 и HTTP/2.

   *Обе библиотеки поставляются в `app/src/main/prebuiltLibs/` в неизменном виде на условиях правообладателя и не входят в MIT-лицензию Vela Mirel.*
2. **Совместимость стратегий и сетевые форматы:**
   - **[romanvht/ByeByeDPI](https://github.com/romanvht/ByeByeDPI)** — исходный код не используется; в Студии стратегий поддерживается синтаксис флагов и онлайн-загрузка публичного списка `proxytest_strategies.list`.
   - **[Flowseal/zapret-discord-youtube](https://github.com/Flowseal/zapret-discord-youtube)** и **[AmneziaWG](https://github.com/amnezia-vpn/amneziawg-go)** — совместимые техники DPI-фрагментации и формат конфигов `.conf` (`I1..I5`, `S1..S4`, `H1..H4`).
3. **Open-source библиотеки:**
   - Rust: `smoltcp` (0BSD), `tokio` (MIT), `rustls` / `tokio-rustls` / `ring` / `x25519-dalek` / `webpki-roots` (MIT / Apache-2.0 / ISC / BSD / CDLA-2.0).
   - Android: Jetpack Compose, AndroidX, Material 3, Gson (Apache-2.0).
4. **Примечание:** Vela Mirel — независимый проект и не аффилирован с Cloudflare и Telegram.
