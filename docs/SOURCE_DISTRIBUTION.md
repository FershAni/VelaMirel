# Исходники Vela Mirel к APK

Vela Mirel 1.1.5 (versionCode 17) распространяется по GNU GPL версии 3 (GPL-3.0-only). Исходники этой сборки закреплены [тегом v1.1.5](https://github.com/FershAni/VelaMirel/tree/v1.1.5). Сохраните [LICENSE](../LICENSE), [уведомления](../THIRD_PARTY_LICENSES.txt) и исходные лицензии зависимостей. Сведения о происхождении приложите к каждому комплекту сборок.

По сравнению с 1.1.4 изменены приложение Android, модуль Xray и ядро Rust. Готовые библиотеки Mirrly и MASQUE не менялись. В [выпуске 1.1.5](https://github.com/FershAni/VelaMirel/releases/tag/v1.1.5) доступны сборки для arm64-v8a, armeabi-v7a, x86, x86_64, универсальный APK и файл SHA256SUMS.txt.

## Состав комплекта

- Для каждого APK зафиксируйте SHA-256, ABI, точный исходный коммит, версию Android SDK, NDK, JDK, Rust и Go. Сохраните результаты проверок архивов. У изменённой рабочей копии хеш базового коммита не определяет содержимое сборки.
- Включите исходники app, xraylab и rust-core, файлы ресурсов, исходники JNI, скрипты, настройки сборки, правила R8, Gradle Wrapper, манифесты и lock-файлы. Учитывайте новые файлы вне индекса Git. Локальные ключи подписи, личные данные и системные пути не распространяются. Приложите исходники входящих в комплект библиотек и сведения о получении зависимостей.
- [Mirrly Engine v6.1.0](https://github.com/MirrlyDev/mirrlyengine/tree/29f969d91d1a3e4be64a3b5ab366c7edc08f98bc) — неизменённые [релизные файлы](https://github.com/MirrlyDev/mirrlyengine/releases/tag/v6.1.0) и исходники соответствующего тега.
- [Mirrly TG Proxy v2.1.4](https://github.com/MirrlyDev/Mirrly-TG-Proxy/tree/e633ee382d0cb8b401abace2393e10ddf96808e1) — мост Android и модуль masquevpn. Для сборки Vela используйте включённые неизменённые файлы. Сборку собственно библиотек сверяйте по документации соответствующих проектов.
- Для Xray смотрите [go.mod](../xraylab/native/go.mod), go.sum и [уведомления Go](../xraylab/src/main/assets/xray-notices.txt). Для ZXing смотрите [лицензию и версию](../xraylab/src/main/assets/zxing-core-notices.txt). Для Rust используйте Cargo.lock каждого исходного проекта.

## Проверочная сборка

В Windows нужны JDK 21, Android SDK 36 с Build Tools 36.0.0, NDK 27.2.12479018, Rust с поддержкой edition 2024 и Go по версии в go.mod. Укажите ANDROID_HOME и JAVA_HOME. Установите нужные платформы Android SDK и добавьте Cargo, Go и Java в PATH. Команды запускаются из каталога, содержащего settings.gradle.kts. Для отдельной тестовой установки используйте штатную отладочную подпись.

```powershell
rustup target add aarch64-linux-android armv7-linux-androideabi i686-linux-android x86_64-linux-android
Push-Location rust-core
cargo test --workspace --locked
Pop-Location
.\gradlew.bat -PvelaTestRelease=true :app:assembleRelease --no-daemon
```

Результат находится в app/build/outputs/apk/release. У тестовой сборки другое имя пакета и подпись. Она не обновляет официальную установку. Для обычной сборки без подписи разработчика не передавайте параметр velaTestRelease и не добавляйте его ключи подписи. Используйте собственную подпись для установки. Не задавайте RUSTFLAGS или CARGO_ENCODED_RUSTFLAGS для Android.

## Перед распространением

Предоставьте получателям удобный бесплатный доступ к полным соответствующим исходникам рядом с загрузкой APK по [разделу 6 GPLv3](../LICENSE), включая точную ревизию, скрипты и необходимые инструкции. Проверьте комплект на чистой машине. Ссылку на меняющуюся ветку нельзя использовать как единственную привязку. Для изменённых версий указывайте изменения и даты. Сохраняйте тексты разрешений, авторство и уведомления. Отдельно сверьте условия компонентов с дополнительными требованиями, в том числе унаследованные уведомления OpenSSL и SSLeay в BoringSSL. Локальная сверка хешей не подтверждает юридическую совместимость и воспроизводимость сторонних бинарников.
