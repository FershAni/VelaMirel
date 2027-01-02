<h1 align="center">
  <img src="docs/assets/vela-mirel-night.png" width="100%" alt="Vela Mirel — парусник на закате">
</h1>

<p align="center">
  <b>Доступ к сайтам и приложениям при блокировках и замедлениях</b><br>
  Android 7.0+ · Android TV · GPL-3.0
</p>

<p align="center">
  <a href="https://github.com/FershAni/VelaMirel/releases/latest"><img src="docs/assets/vela-download.svg" width="248" alt="Скачать APK"></a>
</p>

<p align="center">
  Обычно подходит <code>arm64-v8a</code><br>
  Не уверены — <code>universal</code>
</p>

<p align="center">
  <a href="#install"><img src="docs/assets/vela-nav-apk.svg" width="110" alt="Выбор APK"></a>
  <a href="#modes"><img src="docs/assets/vela-nav-modes.svg" width="110" alt="Режимы"></a>
  <a href="#updates"><img src="docs/assets/vela-nav-updates.svg" width="110" alt="Обновления"></a>
  <a href="https://t.me/velamirel_news"><img src="docs/assets/vela-nav-news.svg" width="110" alt="Новости"></a>
  <a href="https://t.me/velamirel"><img src="docs/assets/vela-nav-chat.svg" width="110" alt="Чат"></a>
  <a href="https://pay.cloudtips.ru/p/dbcd455b"><img src="docs/assets/vela-nav-thanks.svg" width="110" alt="Сказать спасибо"></a>
</p>

**Vela Mirel** помогает, когда видео тормозит, сайт не открывается или мессенджер не подключается. Вы сами выбираете, для каких приложений и сайтов изменить подключение. Для [первого запуска](#start) **подписка не нужна**.

<p align="center">
  <img src="docs/assets/hybrid.png" width="32%" alt="Главная. Выбор режима DPI + Xray и кнопка подключения">
  <img src="docs/assets/servers.png" width="32%" alt="Серверы. Проверка пинга, избранное и подписки">
  <img src="docs/assets/settings.png" width="32%" alt="Настройки. Тёмная тема и выбор масштаба интерфейса">
</p>
<p align="center"><sub>Главная, серверы и настройки · Vela Mirel 1.1.0 · Демонстрационные профили</sub></p>

<a id="start"></a>
## <img src="docs/assets/vela-start.svg" width="36" alt="" align="middle"> Первый запуск

1. **Установите APK.** В [последнем выпуске](https://github.com/FershAni/VelaMirel/releases/latest) откройте список файлов **Assets** и скачайте один APK для своего устройства.
2. **Выберите приложения.** На главной откройте «Режим», выберите **DPI** и укажите нужные приложения и сайты.
3. **Подключитесь.** Нажмите центральную кнопку и разрешите Android создать VPN-соединение. Проверьте, открывается ли нужный сайт.

Если сайт по-прежнему недоступен, нажмите **«Проверить сеть»** и [попробуйте другой режим](#modes). Результат может различаться на Wi-Fi и в мобильной сети.

<a id="install"></a>
### Какой APK выбрать

Ищите обозначение в имени файла. Для большинства современных телефонов и планшетов подойдёт `arm64-v8a`. Если не знаете архитектуру телефона, планшета или Android TV, выберите `universal`.

<details>
<summary>Другие варианты для ARM и x86</summary>

- `armeabi-v7a` для устройств с 32-битной системой ARM.
- `x86_64` для 64-битных систем x86.
- `x86` для 32-битных систем x86.

</details>

<details>
<summary>Как проверить контрольную сумму и подпись APK</summary>

Скачайте `SHA256SUMS.txt` из того же выпуска, что и APK. В PowerShell выполните команду, подставив имя скачанного файла.

```powershell
Get-FileHash .\имя-файла.apk -Algorithm SHA256
```

Сравните результат со строкой своего APK. Если суммы различаются, не устанавливайте файл.

Для проверки подписи через Android SDK Build Tools выполните `apksigner verify --print-certs имя-файла.apk`. Сравните отпечаток сертификата с указанным ниже.

SHA-256 сертификата официальной сборки

```text
8f67e48b05478d3fc64cb3a38cf9953bbb45794c38997ecab810f450bce738fb
```

</details>

<a id="modes"></a>
## <img src="docs/assets/vela-modes.svg" width="36" alt="" align="middle"> Как выбрать режим

**Если у вас нет своего сервера**

- **DPI** — начните с него, если не открывается сайт или тормозит видео. Трафик обрабатывается на устройстве.
- **WARP AWG** — если нужен туннель Cloudflare WARP. Точку подключения можно подобрать отдельно для каждой сети.
- **WARP MASQUE** — если AWG не подключается. Работает через HTTP/3 или HTTP/2.
- **DPI + WARP** — если хотите направить через WARP только часть трафика.

**Если есть свой сервер или подписка**

- **Xray** — добавьте профиль или подписку в разделе «Серверы».
- **DPI + Xray** — выберите, какие соединения пойдут через DPI. Правила задаются в «Маршрутах».

Оба режима с Xray пока в **бета-версии**. Стабильную работу туннеля на Wi-Fi и LTE подтвердить не удалось.

<details>
<summary>Как добавить подписку и проверить сервер Xray</summary>

Откройте **«Серверы → Подписки»**, добавьте источник и проверьте список профилей. На вкладке **«Серверы»** выберите профиль вручную или включите автоподбор.

«Пинг всех» показывает, как быстро ответил TCP-порт. **OUT** означает, что время ожидания истекло. Даже при низком пинге проверьте, открывается ли нужный сайт через туннель.

[Поддерживаемые параметры VLESS, VMess, Trojan, Shadowsocks и Hysteria 2](docs/ENGINE_COMPATIBILITY.md)

</details>

<a id="calls"></a>
### Telegram и звонки

Для локального прокси откройте **«Настройки → Telegram и Mirrly»**. Для звонков рекомендуем **AWG или MASQUE**.

> В режиме **DPI + WARP** после перехода с Wi-Fi на LTE первый исходящий звонок иногда зависает на «Соединение…». Завершите вызов, выберите AWG или MASQUE, дождитесь подключения и позвоните снова.

<a id="updates"></a>
## <img src="docs/assets/vela-updates.svg" width="36" alt="" align="middle"> Обновления

На телефоне или телевизоре откройте **«Настройки → О программе → Проверить обновления»**. Если доступна новая версия, приложение предложит подходящий APK. По умолчанию оно проверяет обновления и при запуске. Установку подтверждаете вы.

Канал обновлений один. Метка в заголовке показывает тип выпуска.

- `MAIN` · **Основное обновление** с новыми возможностями.
- `FIX` · **Исправление** ошибок и небольшие улучшения.
- `HOTFIX` · **Срочное исправление** критической проблемы.

<details>
<summary><strong>Что изменилось в серии 1.1</strong></summary>

- **[1.1.5](https://github.com/FershAni/VelaMirel/releases/tag/v1.1.5)** · Исправили переключение VPN и импорт списков сайтов. В «Автопилоте» видны перерывы в передаче данных YouTube по TCP.
- **[1.1.4](https://github.com/FershAni/VelaMirel/releases/tag/v1.1.4)** · В окне обновления проще читать длинные описания и выбирать APK. Из «Что нового» можно перейти к проверке обновлений.
- **[1.1.3](https://github.com/FershAni/VelaMirel/releases/tag/v1.1.3)** · Исправили одну из причин зависания звонков Telegram. [Ограничение гибрида](#calls) остаётся.
- **[1.1.2](https://github.com/FershAni/VelaMirel/releases/tag/v1.1.2)** · В альбомной ориентации кнопка подключения остаётся на виду при прокрутке модулей. Обновили навигацию на планшетах и Android TV.

</details>

[Все выпуски и подробные списки изменений](https://github.com/FershAni/VelaMirel/releases)

### Как сохранить настройки

Перед обновлением сделайте резервную копию в настройках. Установите APK поверх официальной версии. Если Android сообщает о несовместимой подписи, остановитесь и проверьте источник файла. Удаление приложения сотрёт локальные данные.

**Обновляетесь с 1.1.0?** Универсальный APK превышает лимит загрузки этой версии. Скачайте его вручную со страницы [последнего выпуска](https://github.com/FershAni/VelaMirel/releases/latest).

## <img src="docs/assets/vela-chat.svg" width="36" alt="" align="middle"> Обратная связь

[Сообщить о проблеме](https://github.com/FershAni/VelaMirel/issues) · [Обсудить в группе](https://t.me/velamirel)

Укажите версию приложения, версию Android, режим подключения, тип сети и шаги, которые привели к ошибке. Уберите из снимков и журналов адреса личных серверов, ссылки на подписки, QR-коды и ключи.

## <img src="docs/assets/vela-source.svg" width="36" alt="" align="middle"> Исходники и лицензия

**Как найти код своего APK.** Откройте [выпуск с тем же номером](https://github.com/FershAni/VelaMirel/releases) и найдите раздел «Исходный код и лицензия». Там есть ссылки на исходники и сборку этой версии. Код в `main` может отличаться от кода вашего выпуска.

[Сборка этой ветки](docs/SOURCE_DISTRIBUTION.md) · [Лицензия GNU GPL v3](LICENSE) · [Сторонние лицензии](THIRD_PARTY_LICENSES.txt)

<details>
<summary>Условия использования и распространения</summary>

Copyright © 2026 FershAni / Vela Mirel. Этот выпуск распространяется на условиях `GPL-3.0-only`, без гарантий в пределах, допускаемых законом. Разрешения для ранее полученного кода под MIT сохраняются.

- **При распространении APK** предоставляйте соответствующий снимок исходников, включая модули, файлы сборки и точные версии зависимостей. [Как подготовить исходники](docs/SOURCE_DISTRIBUTION.md).
- **Если вы изменили приложение**, укажите изменения и их дату. Название и логотип Vela Mirel обозначают проект. Не выдавайте сторонние сборки за официальные. Это правило об идентификации автора не ограничивает права на код по GPL.
- **Для сторонних компонентов** действуют [собственные условия и уведомления](THIRD_PARTY_LICENSES.txt). Их можно прочитать без интернета в приложении через «Настройки → О программе → Лицензии открытого ПО».

</details>

## <img src="docs/assets/vela-crew.svg" width="36" alt="" align="middle"> Благодарности

**Спасибо [MirrlyDev](https://github.com/MirrlyDev)** за два движка, которые помогают Vela Mirel подключаться к Telegram и Cloudflare WARP.

- **[Mirrly Engine](https://github.com/MirrlyDev/mirrlyengine/tree/29f969d91d1a3e4be64a3b5ab366c7edc08f98bc)** обеспечивает работу локального прокси Telegram.
- **[Mirrly MASQUE](https://github.com/MirrlyDev/Mirrly-TG-Proxy/tree/e633ee382d0cb8b401abace2393e10ddf96808e1)** подключает WARP через HTTP/3 или HTTP/2. Спасибо Diniboy1123 и GeorgeXie2333 за вклад в этот модуль.

<details>
<summary>Версии движков, совместимость и библиотеки</summary>

**Движки MirrlyDev**

- `libmirrlyengine.so` — Mirrly Engine 6.1.0, локальный Telegram MTProto WS прокси. Лицензия GPLv3.
- `libmasquevpn.so` — модуль MASQUE под MIT. Интерфейс Kotlin взят из Mirrly TG Proxy 2.1.4 под GPLv3.

**Совместимость и сетевые форматы**

- [romanvht/ByeByeDPI](https://github.com/romanvht/ByeByeDPI) — в Студии стратегий поддерживается синтаксис флагов и загрузка публичного списка `proxytest_strategies.list`. Исходный код проекта не используется.
- [Flowseal/zapret-discord-youtube](https://github.com/Flowseal/zapret-discord-youtube) и [AmneziaWG](https://github.com/amnezia-vpn/amneziawg-go) — совместимые техники DPI-фрагментации и формат конфигураций `.conf` (`I1..I5`, `S1..S4`, `H1..H4`).

**Библиотеки с открытым кодом**

- В Rust используются `smoltcp` (0BSD), `tokio` (MIT), `rustls`, `tokio-rustls`, `ring`, `x25519-dalek` и `webpki-roots` (MIT / Apache-2.0 / ISC / BSD / CDLA-2.0).
- В Android используются Jetpack Compose, AndroidX, Material 3 и Gson (Apache-2.0).

</details>

Vela Mirel — независимый проект, не связанный с Cloudflare и Telegram.

<p align="center">
  <a href="https://pay.cloudtips.ru/p/dbcd455b"><img src="docs/assets/vela-thanks.svg" width="100%" alt="Сказать спасибо"></a><br>
  <sub>Добровольные чаевые и благодарность автору через CloudTips</sub>
</p>
