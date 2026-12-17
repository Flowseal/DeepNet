# DeepNet

User-friendly анализатор трафика для Windows 10/11 x64 на Rust с нативным GUI и движком Wireshark 4.6.10. Основной сценарий: выбрать процесс, адрес назначения, отдельное соединение и его пакеты.

## Запуск

Для захвата требуется отдельно установленный [Npcap](https://npcap.com/#download). DeepNet не устанавливает его автоматически. 

Файл pcap, pcapng или `.deepnet` можно открыть из GUI или передать первым аргументом:

```powershell
.\dist\DeepNet\DeepNet.exe .\capture.pcapng
```

## Сборка

Нужны Rust с MSVC target, Visual Studio Build Tools с C++ toolchain и Windows SDK

```powershell
rustup component add rustfmt clippy
.\scripts\prepare-engine.ps1
cargo run --locked -p deepnet-app
```

`prepare-engine.ps1` загружает закрепленный официальный MSI, проверяет SHA256 и Authenticode, затем распаковывает его без установки Wireshark или Npcap. Переносимый пакет создается так:

```powershell
.\scripts\build-release.ps1
```

Скрипт выполняет форматирование в режиме проверки, Clippy, тесты, release-сборку, добавляет движок, лицензии, исходники приложения и проверенный архив исходников Wireshark. Повторный запуск требует нового `-Destination`, чтобы не смешать файлы двух релизов. Для упаковки уже собранного exe доступны `-SkipBuild` и `-SkipChecks`.

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```