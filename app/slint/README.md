# Mosaic Desktop 0.15.4 · Slint Beta

В 0.15.4 соединения по умолчанию сгруппированы по приложению. Нажмите на
название группы, чтобы увидеть отдельные адреса. Сортировка узлов, вид
адресов и группировка сохраняются при выходе в `slint-ui.json`. При повторном
запуске в течение 30 минут открывается прежняя вкладка.

**Соединения → + → Добавить в черновик → Сохранить.** Можно выбрать
несколько строк или целую группу. Проверьте адреса и маршрут: по умолчанию
для трафика через прокси предлагается «Напрямую». Условие «Домен» охватывает
поддомены; для точного совпадения выберите «Хост». Нажмите на адрес в таблице,
чтобы проверить маршрут по черновику. Изменения действуют после сохранения.

Сервер выбираете вы. Slint не ищет самый быстрый сервер
в фоне и не заменяет недоступный узел другим. Автоподключение при запуске
сохраняется. Старую настройку Smart Connect для Tauri клиент игнорирует.

Нажмите на мозаику или на кнопку под ней,
чтобы подключиться или отключиться. Справа можно выбрать сервер и режим.
Общий график показывает скорость загрузки и отдачи за последние две минуты.
При уходе с неё или сворачивании окна история графиков сбрасывается.
Флаги берутся из названий серверов, без запросов к сервисам геолокации.

**Рабочая бета-версия для Linux и Windows x64.** Использует настоящее ядро Mosaic,
существующие профили и настройки. Если включено автоподключение, оно сработает при запуске.
Изменения профилей, автозапуска, движков и маршрутов видны и в версии Tauri.

1. Перед первым запуском сохраните приватную резервную копию `state.json`
   (`~/.config/mosaic` на Linux или `%APPDATA%\Mosaic` на Windows). Не публикуйте её.
2. Полностью завершите предыдущий Mosaic через меню трея. Закрытие окна может оставить
   его в фоне. Выход завершает VPN и снимает Kill Switch: сначала остановите чувствительный трафик.
3. Распакуйте архив в отдельный каталог. Запустите `mosaic-slint` или `mosaic-slint.exe`.
   Повторный запуск в той же сессии открывает окно уже запущенного клиента.
4. Выберите сервер и режим. «Локальный прокси» требует настройки приложений.
   «Системный прокси» действует только для поддерживающих его приложений. Для TUN
   нужны системные разрешения, описанные ниже.

Для возврата завершите Slint через «Выход» и запустите [стабильный Mosaic](https://github.com/LoopCh/mosaic/releases/latest).
Если меняли автозапуск, проверьте его заново в клиенте, который хотите использовать.

## Что доступно

- Выбор сервера вручную, состояние маршрутов, объём трафика и графики скорости.
- Поиск, выбор сервера и движка, проверка задержек, импорт, подписки, редактирование полей протокола, транспорта и TLS/REALITY. Ключи и пароли скрыты до явного показа.
- Подключение, отключение и смена узла в трее. При смене режима на главной странице активное подключение перезапускается после подтверждения.
- Правила и их порядок, предварительный просмотр маршрута, импорт и экспорт JSON-профилей.
- Диагностика HTTPS через один или два узла, просмотр соединений, журнал и сохранение отчёта.
- Настройки DNS, TUN, Kill Switch, WebRTC, Tailscale на Linux, автозапуска и языка.
- Обновление движков и возврат к комплектным версиям. Движки и геоданные взяты из проверенных по SHA-256 пакетов 0.14.0.

**Ограничения:** меню трея показывает до 40 узлов. Время в журнале указано
в UTC, копирование сводки исключает тексты сообщений. Обновляйте бета-версию вручную.
На Linux нужен системный трей с поддержкой StatusNotifierItem. При отсутствии трея окно остаётся доступным.
В отчёте версия общего ядра может отображаться как 0.14.0. Android по-прежнему использует WebView.

## System requirements and safety

In Connections, use + or a selection to add a draft rule. Review the
destination and scope, then save in Rules. Click a host for a route preview.
Slint uses manual server selection. It ignores the shared Smart Connect
preference. Startup auto-connect and manual latency tests remain available.

This beta uses the **real VPN core and the same profile directory as stable Mosaic**.
Back up `state.json` privately. Quit the old client from its tray first; quitting disconnects
and releases the kill switch. Extract into a separate directory. Auto-connect, scheduled
subscription refresh and changes to settings affect the shared profile. Run only one client.

- Linux: run as a normal user. TUN requires the matching trusted system helper (protocol 5).
  The helper inside the archive has no privileges and is **not** installed automatically.
  See [TUN permissions](https://github.com/LoopCh/mosaic/blob/main/docs/BUILDING.md#tun-permissions).
- Windows: use ordinary user permissions for the portable proxy modes. Elevated TUN requires
  the trusted `Program Files\Mosaic` installation with matching engines and Wintun.
  Do not elevate a portable copy in Downloads. The beta includes no installer.
- Use `--minimized` for tray startup. The tray offers Show, Connect/Disconnect, node selection (up to 40 nodes) and Quit. App updates are manual.
  To switch back, quit Slint and launch the stable client. Recheck autostart if you changed it.

Build from `app/slint` using Rust stable: `cargo test --locked --release` and
`cargo build --locked --release`. Slint uses winit and the software renderer. The separate
Cargo workspace keeps Slint out of the Tauri and Android dependency graphs.
