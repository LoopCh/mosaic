# Mosaic 0.14.1 · Slint Preview

**Демонстрация интерфейса для Linux и Windows x64. VPN не подключает.**
Для реальной защиты трафика используйте [стабильный Mosaic](https://github.com/LoopCh/mosaic/releases/latest).

Распакуйте архив и запустите `mosaic-slint-preview` или `mosaic-slint-preview.exe`.
Установка и права администратора не нужны. В разделе «Серверы» введите `Warsaw`,
выберите узел и попробуйте кнопки подключения и смены режима. Язык меняется слева внизу.
Для проверки прокрутки запустите с `--stress` (1 000 узлов вместо 12).
Серверы, скорости и задержки вымышлены. Прототип не читает профили, не меняет сеть
и не сохраняет выбор после закрытия.

**Standalone UI demo only. It does not provide VPN protection.** Extract the archive
and run the executable. Click English at the bottom left. All data is simulated.
Use `--stress` to try 1,000 servers. The preview has no engine or profile access.

## Linux memory experiment

Median PSS in MiB across five samples per screen, Xvfb 1180 × 760, synthetic nodes,
no VPN engine. PSS apportions shared pages across processes.

| Screen | Slint 1.19.1, software | Mosaic 0.14.0 HTML in WebKitGTK |
|---|---:|---:|
| Home, 12 nodes | 18.4 | 255.2 |
| List, 12 nodes | 19.7 | 257.2 |
| Home, 1,000 nodes | 18.5 | 229.4 |
| List, 1,000 nodes | 19.7 | 301.4 |

These are exploratory measurements. The WebKit baseline includes a Python/GTK
host, the existing HTML/JS with a simulated snapshot bridge and child processes.
The Slint preview has two simpler screens, a virtualized list and no polling.
Neither run includes the real controller, tray or network traffic. Hardware
acceleration, window size, fonts and other processes affect memory use.
Measure feature-equivalent clients before estimating savings for the full app.

## Source build

From `app/slint-preview` with Rust 1.95 or newer:

```sh
cargo test --locked --release
cargo run --locked --release -- --stress
```

The preview uses a separate Cargo workspace and a `slint-preview-*` prerelease
tag. Stable desktop and Android packages continue to use their existing UI.
