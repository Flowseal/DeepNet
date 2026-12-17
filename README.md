# DeepNet

User-friendly анализатор трафика для Windows 10/11 x64 на Rust с нативным GUI и движком Wireshark 4.6.10. Основной сценарий: выбрать процесс, адрес назначения, отдельное соединение и его пакеты.

<img width="1475" height="912" alt="image" src="https://github.com/user-attachments/assets/da92f93f-16f1-4acf-8d68-608a33a971f7" />

## Запуск

1. Откройте страницу **Releases**. Скачайте `DeepNet-windows-x64.zip` и разархивируйте.
2. Для захвата трафика нужен **Npcap**. Скачайте **Npcap installer** с [официального сайта](https://npcap.com/#download). Запустите установщик и оставьте параметры по умолчанию.
3. Запустите `DeepNet.exe`, выберите активный сетевой адаптер и нажмите **Начать захват**.


**Для просмотра сохранённых пакетов Npcap не нужен.** Нажмите **Открыть файл** и выберите файл `.pcap`, `.pcapng` или `.deepnet`. Файл можно также открыть из PowerShell в папке с `DeepNet.exe`.

```powershell
.\DeepNet.exe .\capture.pcapng
```

## Сборка

Нужны Rust с MSVC target, Visual Studio Build Tools с C++ toolchain и Windows SDK

```powershell
rustup component add rustfmt clippy
.\scripts\prepare-engine.ps1
cargo run --locked -p deepnet-app
```

`prepare-engine.ps1` загружает официальный MSI закреплённой версии, проверяет SHA256 и Authenticode, затем распаковывает его без установки Wireshark или Npcap. Для сборки переносимого пакета выполните команду

```powershell
.\scripts\build-release.ps1 -Archive
```

Скрипт подготовит движок, проверит форматирование, запустит Clippy и тесты, затем соберёт приложение в `dist\DeepNet`. В пакет входят движок, лицензии и исходники DeepNet и Wireshark. Параметр `-Archive` дополнительно создаёт `dist\DeepNet-windows-x64.zip`. Для повторной сборки укажите новую папку через `-Destination`. Для упаковки уже собранного exe доступны `-SkipBuild` и `-SkipChecks`.
