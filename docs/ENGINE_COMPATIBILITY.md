# Совместимость движков и протоколов

Vela Mirel 1.1.0. Xray работает в режиме бета-тестирования. Импортированные профили VLESS, VMess, Trojan, Shadowsocks и Hysteria 2 исполняет Xray-core. Формат исходного файла влияет на разбор. В рабочую конфигурацию попадают только проверенные поля профиля. Выбор сервера ограничен этим набором.

## Что входит в сборку

| Компонент | Версия или ревизия | Контракт и назначение |
|---|---|---|
| `libvelacore.so` | [Rust workspace 0.1.0](../rust-core/Cargo.toml) | Основной Android VPN, DPI, TUN, Smart DNS, AWG, поддержка MASQUE и управление прокси |
| `libmirrlyengine.so` | [6.1.0](https://github.com/MirrlyDev/mirrlyengine/tree/29f969d91d1a3e4be64a3b5ab366c7edc08f98bc) | Telegram и SOCKS5, C ABI через Rust |
| `libmasquevpn.so` | [Mirrly TG Proxy 2.1.4](https://github.com/MirrlyDev/Mirrly-TG-Proxy/tree/e633ee382d0cb8b401abace2393e10ddf96808e1/masquevpn) | MASQUE, JNI и пять обратных вызовов |
| `libvelaxray.so` | [Xray-core cb0b20ee851d](https://github.com/XTLS/Xray-core/tree/cb0b20ee851d7fd68a903756b0c6ae3cd6486349), gVisor 89a5d21be8f0 | VLESS, VMess, Trojan, Shadowsocks и Hysteria 2, TCP/UDP внутри TUN, передача через JNI и Go |

См. [уведомления и версии](../THIRD_PARTY_LICENSES.txt). Начиная с CHG-205 на Android API 24+ Vela использует SoftHandoverReconnect при смене сети. Для предыдущей версии предусмотрен ResetNetworkSockets. При потере сети вызывается SuspendNetworkSockets. Проверка бинарных файлов выполняется отдельно при сборке. Полные версии зависимостей Xray фиксирует [go.mod](../xraylab/native/go.mod). Для выбранной ревизии Xray действует [MPL 2.0](https://github.com/XTLS/Xray-core/blob/cb0b20ee851d/LICENSE).

## Матрица

«Основной» означает штатный VPN или прокси Vela. В столбцах движков показано только подключение к Vela. PARTIAL означает поддержку части настроек.

| Протокол или формат | sing-box | Xray | OpenVPN | Основной | Чем проверять | Статус |
|---|---|---|---|---|---|---|
| VLESS TCP/RAW, TLS или REALITY, включая Vision | — | Да | — | — | `VlessTest`, `TestVlessRealityLoopback`, `TestTUNThroughVlessReality` | PARTIAL |
| VLESS WebSocket + TLS | — | Да | — | — | `VlessTransportTest`, `TestTransportBinding` | PARTIAL |
| VLESS XHTTP + TLS или REALITY | — | Да, ограниченные параметры | — | — | `JsonSubscriptionTest`, `TestTransportBinding` | PARTIAL |
| VLESS gRPC + TLS или REALITY | — | Да, `gun` и `multi` | — | — | `VlessCompatibilityTest`, `TestVlessGRPCRealityLoopback`, `TestGRPCReconnectionRequiresCurrentOwner` | PARTIAL |
| VLESS с `fm` | — | TCP-маски и хранение совместимых `quicParams` | — | — | `FinalMaskTest`, `TestImportedProfileLoopback` | PARTIAL |
| Shadowsocks | — | AEAD и AEAD-2022, TCP/UDP | — | — | `ShadowsocksTest`, `TestImportedProfileLoopback` | PARTIAL |
| Hysteria 2 | — | QUIC, TLS, необязательный Salamander | — | — | `Hysteria2Test`, `TestImportedProfileLoopback` | PARTIAL |
| JSON и BPF sing-box | — | Совместимые выходы VLESS, VMess, Trojan, Shadowsocks и Hysteria 2 | — | — | `SingBoxProfileTest`, `SingBoxOutboundTest`, `ShadowsocksTest`, `Hysteria2Test` | PARTIAL |
| YAML и JSON Clash/Mihomo | — | Совместимые записи пяти протоколов из `proxies` | — | — | `ClashImportTest`, `ShadowsocksTest`, `Hysteria2Test` | PARTIAL |
| VMess AEAD | — | С TLS и без TLS | — | — | `RelayConfigTest`, `TestVMessTrojanHTTPSLoopback` | PARTIAL |
| Trojan | — | С TLS | — | — | `RelayJsonTest`, `TestVMessTrojanHTTPSLoopback` | PARTIAL |
| Hysteria 1, TUIC из подписок | — | — | — | — | Проверка причины отказа импорта | UNSUPPORTED |
| OpenVPN TCP/UDP | — | — | — | Только разбор метаданных в Kotlin | `OpenVpnPreviewTest`, `OpenVpnSafetyTest` | UNSUPPORTED для подключения |
| AWG, WARP MASQUE, DPI и гибрид | — | — | — | Да | LOCK-01..55, повторная проверка устройства | UNTESTED в этом аудите |
| Локальные Telegram-прокси и SOCKS5 | — | — | — | Да | LOCK-02, LOCK-07, LOCK-54 | UNTESTED в этом аудите |

### Shadowsocks

Сервер должен иметь допустимый публичный адрес. Импортёр различает ссылку с хостом «1» и непустой подписью, прочие строки из цифр и числовой токен в JSON. Для таких записей нет попыток преобразовать число в IP или получить адрес из подписи. Корректные имена вроде `1.example` проходят общую проверку. В старых ссылках допускаются однократно экранированные символы Base64 и один внешний слеш. Пустой запрос допускается, настройки непустого запроса проверяются.

[Импортёр Shadowsocks](../xraylab/src/main/java/app/velamirel/xraylab/Shadowsocks.kt) распознаёт `ss` и `shadowsocks`. Поддерживаются [SIP002](https://shadowsocks.org/doc/sip002.html) и старые ссылки с общим блоком Base64. Для Xray JSON допустимы поля одного сервера в `settings` или один элемент в `settings.servers`. В рабочую конфигурацию записывается один сервер. Параметры плагинов, внешний TLS, активное мультиплексирование и UDP поверх TCP не поддерживаются.

- AEAD — `aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305` и `xchacha20-ietf-poly1305`.
- AEAD-2022 — `2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm` и `2022-blake3-chacha20-poly1305`. Проверяются каноническая запись Base64 и длина каждого компонента после декодирования. Для AES-128 требуется 16 байт, для остальных методов 2022 — 32. Несколько компонентов допускаются только у AES.

### Hysteria 2

[Импортёр Hysteria 2](../xraylab/src/main/java/app/velamirel/xraylab/Hysteria2.kt) принимает [схемы URI](https://v2.hysteria.network/docs/developers/URI-Scheme/) `hy2` и `hysteria2`. Нужна непустая авторизация и один порт, по умолчанию 443. При подключении сохраняется имя для проверки сертификата, даже если физическая сеть разрешила его в другой IP. Используется TLS с ALPN `h3`. Поддерживается опциональный Salamander с непустым паролем. В Xray он передаётся как единственная UDP-маска.

В Xray JSON нужны протокол и транспорт `hysteria`, версия 2 в `settings` и `hysteriaSettings`. Отключение проверки сертификата, подмена ALPN, чередование портов, другие алгоритмы маскировки и ненулевые ограничения скорости sing-box приводят к отказу импорта. Для Hysteria 2 из Xray JSON не принимаются пользовательские `quicParams`.

Для обоих протоколов [привязка UDP](../xraylab/native/bridge_android.go) проверяет принадлежность сокета текущему экземпляру Xray и адрес назначения. Ошибка защиты или привязки к физической сети прерывает соединение. [Проверки UDP](../xraylab/native/udp_binding_test.go) охватывают смену сети, закрытие сокетов и отсутствие фиктивного времени TCP для QUIC. [Тесты на локальном стенде](../xraylab/native/profile_loopback_test.go) проверяют передачу через тестовые серверы.

### Условия для VMess и Trojan

В CHG-194 VMess принимает `auto`, `aes-128-gcm` и `chacha20-poly1305` с `alterId=0`. Отсутствие TLS у VMess сохраняет шифрование AEAD самого протокола. Передача с отключённым шифрованием, ненулевой `alterId`, Trojan без TLS и отключение проверки сертификата не поддерживаются. Для каждого выхода импортируется один сервер и одна учётная запись. Ядро получает плоские настройки сервера. Даже при подключении по IP сохраняется имя для проверки сертификата.

### Условия для VLESS

В настройках `fragment` приложение переносит `interval` в `delay` без пересчёта. В [старой схеме](https://raw.githubusercontent.com/XTLS/Xray-core/v25.12.8/infra/conf/freedom.go) задержка задавалась [в миллисекундах](https://raw.githubusercontent.com/XTLS/Xray-core/v25.12.8/proxy/freedom/freedom.go). [Текущий формат Xray](https://xtls.github.io/en/config/transports/finalmask.html#fragment) использует те же единицы. Одновременное указание двух полей исключает запись.

- CHG-180. В ссылках также распознаются длинные имена `network`, `serverName`, `fingerprint`, `publicKey`, `shortId`, `spiderX`, `insecure`. Если два имени обозначают одно поле, запись пропускается. Отключение проверки TLS не принимается. Добавлены списки ссылок JSON, открытые обёртки, ALPN строкой в Xray JSON, совместимые пустые поля и настройка ранней передачи WebSocket через Sec-WebSocket-Protocol в sing-box и Clash/Mihomo. Новые команды импорта не добавляют другие протоколы в ядро.

- CHG-179 принимала только нейтральные `fm` и `streamSettings.finalmask`, например `{}` и `{"tcp":[],"udp":[]}`. В CHG-181 появились раздельные причины отказа. С CHG-182 [проверка масок](../xraylab/src/main/java/app/velamirel/xraylab/FinalMask.kt) сохраняет также поддерживаемые непустые настройки. Ключи объектов упорядочиваются для сравнения профилей, порядок элементов массивов сохраняется.
- Для TCP допустимы `fragment` и `header-custom` по одному разу. В общей цепочке `header-custom` должен идти первым. Для заголовка разрешены фиксированные последовательности и ограниченные случайные поля, суммарно до 512 байт и 1 000 мс задержки. Для `fragment` списки длин и задержек ограничены 64 элементами каждый, пауза между фрагментами — до 1 000 мс. Повторы полей, неизвестные обработчики и непустая UDP-цепочка в профиле VLESS отклоняются.
- При расчётной задержке свыше 8 с на 16 КиБ повторяющаяся фрагментация отклоняется. Если настройка действует только на первую запись (`tlshello`, `1`, `1-1`), её размер заранее неизвестен. Приложение сохраняет параметры и предупреждает о возможной задержке подключения. Тайм-аут контрольного запроса HTTPS составляет 9 с.
- Совместимые `quicParams`, включая явно заданный пустой объект, сохраняются в каталоге и передаются в `streamSettings.finalmask` при построении конфигурации. На TCP параметры QUIC не действуют. Об этом сообщает подпись профиля. Включить глобальную отладку QUIC из подписки нельзя. Действуют общие ограничения на длину ссылки.

- [Общий валидатор](../xraylab/src/main/java/app/velamirel/xraylab/Vless.kt) допускает Vision только для TCP/RAW. Отключение проверки сертификата и явное требование `packetEncoding` отклоняются. Для старого Xray допускается блок `mux` с единственным полем `enabled: false`.
- Для [WebSocket](https://xtls.github.io/en/config/transports/websocket.html) доступны TLS, путь, заголовок Host и ограниченный параметр ранней передачи `ed` от 1 до 4096. В WS и XHTTP поле Host может включать порт. У XHTTP доступны режимы `auto`, `packet-up`, `stream-up` и `stream-one`.
- Для [gRPC](https://xtls.github.io/en/config/transports/grpc.html) нужен явный `serviceName`. В URI и Xray JSON допустим `authority`. Для URI по умолчанию выбран `gun`. В JSON Xray режим задаёт `multiMode`. Для sing-box принимается простое имя `service_name` без косой черты, для Clash — `grpc-service-name`. Поддержка отдельных полей не гарантирует импорт любых параметров этих клиентов.

[Тесты транспорта](../xraylab/native/transport_test.go) проверяют адрес и принадлежность вызова сокета текущему экземпляру. У повторного набора gRPC может отсутствовать экземпляр Xray в контексте. В этом случае [проверка владельца](../xraylab/native/engine.go) требует тот же объект параметров сокета, который создал активный выход. Скопированные параметры, завершённый контекст и чужой владелец отклоняются. [Локальный тест gRPC REALITY](../xraylab/native/loopback_test.go) использует временный сервер. Доступ через Android TUN в сети конкретного оператора требует отдельного измерения.

## Границы интеграции

- **sing-box.** У [релиза 1.14.11](https://github.com/SagerNet/sing-box/releases/tag/v1.14.11) есть Android-клиент. [Лицензия](https://github.com/SagerNet/sing-box/blob/v1.14.11/LICENSE) указывает GPLv3 или более позднюю версию и условие об использовании названия. Проект сохраняет собственную реализацию разбора. В сборке нет `libbox`, его контроллера Android или привязки TUN. Перенос произвольного профиля целиком недоступен.
- **OpenVPN.** [OpenVPN 3](https://github.com/OpenVPN/openvpn3) — клиентская библиотека C++, которую использует OpenVPN Connect для Android. Для проверенной ревизии [release/3.11.9](https://github.com/OpenVPN/openvpn3/tree/268396ca6762d0fbc29f3a5fa619765c3a664fa1) [лицензия](https://github.com/OpenVPN/openvpn3/blob/268396ca6762d0fbc29f3a5fa619765c3a664fa1/LICENSE.md) допускает AGPLv3 или MPL 2.0. В Vela отсутствуют собранное ядро, обработчик авторизации и сертификатов, связка с TUN, маршрутами и защитой сокетов. Файл остаётся на устройстве.
- **Happ.** Это формат ввода в менеджере подписок. Официального локального обработчика защищённых ссылок для стороннего клиента в [документации разработчика](https://docs.happ.info/main/dev-docs) не найдено. Правила импорта разделяют открытые ссылки и защищённые контейнеры.

Для нового исполнителя потребуются сборка на четыре ABI, собственное освобождение ресурсов, защита всех исходящих сокетов, проверка после смены сети и доказательство доступа через TUN. В текущей сборке отсутствует автоматическое переключение между разными ядрами.

## Следующий этап подключения OpenVPN

Ветка для проверки: закреплённая OpenVPN 3 3.11.9, вариант MPL 2.0 из [LICENSE.md](https://raw.githubusercontent.com/OpenVPN/openvpn3/268396ca6762d0fbc29f3a5fa619765c3a664fa1/LICENSE.md), официальный [интерфейс клиента](https://github.com/OpenVPN/openvpn3/blob/268396ca6762d0fbc29f3a5fa619765c3a664fa1/client/ovpncli.hpp). Это кандидат для сборки, не разрешение на распространение. До упаковки подтвердить закреплённые версии, лицензии транзитивных зависимостей, уведомления и требования к исходникам. Не менять лицензию Vela и не копировать код стороннего Android-клиента.

1. Воспроизвести нативную сборку всех заявленных ABI и 16 КиБ. Хранить отличимый артефакт и список лицензий, не изменяя существующие prebuilts.
2. Испытать отдельно стандартный TLS-профиль на управляемом стенде. Проверить разрешение Android, единственного владельца TUN, защиту сокетов и отказ запуска при её сбое. DNS и маршруты проверять на отсутствие случайного прямого выхода. При остановке освобождать все ресурсы.
3. Подтвердить реальный HTTPS через TUN, разрыв, повторное подключение и смену сети. До этого состояния «Подключено» и выбора OpenVPN в общем автоподборе не добавлять. Предпросмотр остаётся доступен.
4. Для распознавания JSON/BPF sing-box движок не нужен. Совместимые профили VLESS, VMess, Trojan, Shadowsocks и Hysteria 2 преобразуются в настройки Xray. Встраивание libbox имеет смысл оценивать отдельно, если понадобится выполнять несовместимые с Xray профили. Перед распространением нужно проверить условия лицензии sing-box и зависимостей. Защищённые ссылки Happ остаются неподдерживаемыми без документированного механизма или предоставленных ключей.
