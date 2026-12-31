<p align="center">
  <img src="docs/assets/vela-mirel.png" width="128" alt="Парусник Vela Mirel на закате">
</p>

<h1 align="center">Vela Mirel</h1>
<p align="center">Сетевой клиент для Android и Android TV · Android 7.0+</p>
<p align="center">
  <a href="https://github.com/FershAni/VelaMirel/releases/tag/v1.1.0"><b>Скачать 1.1.0</b></a> ·
  <a href="LICENSE">GPL-3.0-only</a> ·
  <a href="https://t.me/velamirel_news">Новости</a> ·
  <a href="https://t.me/velamirel">Чат</a> ·
  <a href="https://github.com/FershAni/VelaMirel/issues">Сообщить о проблеме</a>
</p>

Выберите приложения и сайты, задайте режим подключения и проверьте его на своей сети. Для разных приложений можно настроить разные маршруты.

> [!WARNING]
> **Xray и гибрид с Xray работают в бета-режиме.** При проверке на Wi-Fi и LTE подтвердить стабильную работу туннеля не удалось. Пинг показывает доступность TCP-порта. После выбора профиля проверьте, открывается ли нужный сайт через туннель.

<p align="center">
  <img src="docs/assets/hybrid.png" width="30%" alt="Главная в ночной теме и выбор режима">
  <img src="docs/assets/servers.png" width="30%" alt="Единый раздел серверов и подписок с демонстрационными профилями">
  <img src="docs/assets/tide_settings_day.png" width="30%" alt="Светлая тема и настройка масштаба интерфейса">
</p>

## Какой APK выбрать

| Устройство | Файл в [релизе 1.1.0](https://github.com/FershAni/VelaMirel/releases/tag/v1.1.0) |
| --- | --- |
| Большинство современных смартфонов | `arm64-v8a` |
| Устройства с 32-битной системой ARM | `armeabi-v7a` |
| Не знаете архитектуру, используете Android TV или x86 | `universal` |

Перед обновлением сохраните резервную копию в настройках. Установите APK поверх официальной версии. Если Android сообщает о несовместимой подписи, проверьте источник файла перед дальнейшими действиями. Удаление приложения сотрёт локальные данные.

<details>
<summary>Проверить файл и подпись</summary>

Сравните SHA-256 своего APK с соответствующей строкой в файле `SHA256SUMS.txt` из релиза. В PowerShell используйте `Get-FileHash .\имя-файла.apk -Algorithm SHA256`. Подпись можно проверить через Android SDK Build Tools командой `apksigner verify --print-certs имя-файла.apk`.

SHA-256 сертификата официальной сборки

```text
8f67e48b05478d3fc64cb3a38cf9953bbb45794c38997ecab810f450bce738fb
```
</details>

## Режимы и настройки

| Задача | Как настроить |
| --- | --- |
| Использовать DPI | Выберите приложения и сайты. Начните с автоподбора. Ручной SNI имеет приоритет. |
| Подключить WARP | Выберите AWG или MASQUE. При смене сети повторите проверку точек. |
| Использовать собственный сервер | В Xray откройте «Серверы». Здесь находятся профили, подписки, избранное и проверка пинга. |
| Совместить DPI и Xray | Задайте правила в «Маршрутах» и проверьте каждое направление отдельно. |
| Настроить Telegram | В настройках откройте «Telegram и Mirrly» и подключите локальный прокси. |
| Изменить размер элементов | В «Настройках» выберите «Масштаб интерфейса». |

В разделе «Серверы» можно выбрать профиль вручную или включить автоподбор. Значение в миллисекундах показывает время TCP-соединения. **OUT** означает, что время ожидания истекло. Поддерживаемые параметры VLESS, VMess, Trojan, Shadowsocks и Hysteria 2 перечислены в [таблице совместимости](docs/ENGINE_COMPATIBILITY.md).

Для сообщения об ошибке укажите версию приложения, Android, режим подключения, тип сети и шаги воспроизведения. Уберите из снимков и журналов адреса личных серверов, ссылки на подписки, QR-коды и ключи.

## Исходники и лицензия

[Сборка и точные версии компонентов](docs/SOURCE_DISTRIBUTION.md) · [Исходники версии 1.1.0](https://github.com/FershAni/VelaMirel/tree/v1.1.0) · [Сторонние лицензии](THIRD_PARTY_LICENSES.txt)

Copyright © 2026 FershAni / Vela Mirel. Этот выпуск распространяется по [GNU GPL версии 3](LICENSE) (`GPL-3.0-only`), без гарантий в пределах, допускаемых законом. Разрешения для ранее полученного кода под MIT сохраняются. У сторонних компонентов действуют [собственные условия и уведомления](THIRD_PARTY_LICENSES.txt). В приложении они доступны без интернета в разделе «Настройки → О программе → Лицензии открытого ПО».

Для каждого APK при распространении предоставляйте соответствующий снимок исходников, включая модули, файлы сборки и точные версии зависимостей. [Порядок подготовки исходников](docs/SOURCE_DISTRIBUTION.md).

При распространении изменённой версии укажите изменения и их дату. Название и логотип Vela Mirel служат для обозначения проекта. Не выдавайте сторонние сборки за официальные. Это правило об идентификации автора не ограничивает права на код по GPL.

## Сторонние компоненты и благодарности

1. **[MirrlyDev](https://github.com/MirrlyDev) (`Mirrly Engine` & `Mirrly MASQUE`)** — огромная благодарность за готовые нативные бинарные движки:
   - `libmirrlyengine.so` — встроенный локальный Telegram MTProto WS прокси.
   - `libmasquevpn.so` — резервный туннель Cloudflare WARP MASQUE по HTTP/3 и HTTP/2.

   [Mirrly Engine 6.1.0](https://github.com/MirrlyDev/mirrlyengine/tree/29f969d91d1a3e4be64a3b5ab366c7edc08f98bc) применяется на условиях GPLv3. Контракт Kotlin использует интерфейс [Mirrly TG Proxy 2.1.4](https://github.com/MirrlyDev/Mirrly-TG-Proxy/tree/e633ee382d0cb8b401abace2393e10ddf96808e1). Для его отдельного модуля MASQUE действует MIT. Благодарим Diniboy1123 и GeorgeXie2333.
2. **Совместимость стратегий и сетевые форматы:**
   - **[romanvht/ByeByeDPI](https://github.com/romanvht/ByeByeDPI)** — исходный код не используется. В Студии стратегий поддерживается синтаксис флагов и онлайн-загрузка публичного списка `proxytest_strategies.list`.
   - **[Flowseal/zapret-discord-youtube](https://github.com/Flowseal/zapret-discord-youtube)** и **[AmneziaWG](https://github.com/amnezia-vpn/amneziawg-go)** — совместимые техники DPI-фрагментации и формат конфигов `.conf` (`I1..I5`, `S1..S4`, `H1..H4`).
3. **Open-source библиотеки:**
   - Rust: `smoltcp` (0BSD), `tokio` (MIT), `rustls` / `tokio-rustls` / `ring` / `x25519-dalek` / `webpki-roots` (MIT / Apache-2.0 / ISC / BSD / CDLA-2.0).
   - Android: Jetpack Compose, AndroidX, Material 3, Gson (Apache-2.0).
4. **Примечание:** Vela Mirel — независимый проект и не аффилирован с Cloudflare и Telegram.


[**Сказать спасибо**](https://pay.cloudtips.ru/p/dbcd455b) — добровольные чаевые и благодарность автору.
