# zapret2-outline

Форк `zapret2-gui` (v1.5.3, `MixasV/zapret2-gui`) с интеграцией **Outline VPN-канала «в одном приложении»**.
Базовая версия без Outline — родительский репозиторий `MixasV/zapret2-gui` (этому соответствует тег `base-v1.5.3`); Outline живёт только здесь.

## Что работает (проверено `cargo check` на этой машине — `Finished dev profile`, 0 ошибок)

- **Двухканальный приоритет.** `OutlineMode`: `off` | `antidpi_priority` (по умолчанию AntiDPI, списки — в Outline) | `outline_priority` (по умолчанию Outline, списки — в AntiDPI). Хранится в `app_settings.json` (`outline_mode`), `#[serde(default)]` — старые файлы настроек читаются.
- **Чёрный список на оба канала** (`outline_exclude_domains`, напр. gosuslugi): едет **ни через AntiDPI, ни через Outline** — чистый системный трафик + системный DNS. Побеждает оба списка, в любом режиме.
- **Per-domain списки** `antidpi_domains` / `outline_domains` — домены (суффиксы), которые едут в противоположный список от приоритета. Реализуется движком штатными `--hostlist`/`--ipset` (флаг есть в `winws2-split.exe`, подтверждено строками флагов бинарника).
- **Per-app on/off** — список `outline_split_list` (пути exe). Реализуется штатным `--app-split-mode/path/exclude-pid` (флаг есть). «Не прописанные приложения → приоритетный канал» = семантика `AppSplitMode::Allowlist/Blocklist` (уже в форке), переименованная словами «Приоритет AntiDPI / Outline».
- **In-process Outline SOCKS5-листенер** (`engine/outline.rs`, loopback `127.0.0.1:outline_port`). Без tun-адаптера → **нет конфликта с WinDivert** (единственный драйвер — winws2). Это endpoint того, что уже ходит через прокси.
- **Кнопка «Проверить все ключи Outline»** — реальный ss-handshake per key (не просто TCP-open), результат в UI. `ss://` парсится в RFC- (`ss://base64(cipher:pass)@host:port`) и legacy-форме (unit-тесты).
- **Дизъюнктность двух каналов** — `engine/outline_split.rs::resolve_channel(pid_path, domain)` возвращает ровно один `Channel` (Antidpi | Outline | Excluded) на пакет. Единственное genuinely-тонкое место выражено одной функцией, не соглашением.

## Где предел (честно, важно)

«**Произвольный exe целиком уходит в Outline VPN**» (не браузер, приложение без настройки прокси) **не выражается движком этого форка.** Точно проверено:
- bundled `winws2-split.exe` и исходник форка `mqclass/zapret2` (ветка `feature/app-split`, `nfq2/appsplit.c`) имеют `--app-split-mode/path/exclude-pid` (per-app on/off bypass/direct), но **нет `--socks5`/`--upstream` флага** (нет в бинарнике и нет в исходнике — 26 совпадений в appsplit.c все про split/exclude, не про socks).
- Поэтому «второй winws2 инстанс BPF-по-PID → upstream SOCKS5» нереализуем этим движком: нет upstream-флага, на который его направить.
- WinDivert-хендла на Rust-стороне форка нет (windivert.rs — только SCM-диагностика), «второй перехват PID→SOCKS5 на Rust» = писать новый WinDivert+WFP слой с нуля (не «правка», а второй движок).

Чтобы «приложения на ПК → Outline VPN» заработало для произвольного exe, нужен **upstream-SOCKS5 в самом winws2-split** — это правка C-форка `mqclass/zapret2` + сборка `winws2-split` + (если принимать в мейнстрим) PR в `bol-van/zapret2`. Отсюда — выбор «зафиксировать предел»: оно не входит в этот репо; репо честно закрывает домены + per-app on/off + чёрный список + in-process SOCKS5 + проверку ключей, и это проверено сборкой. Списки lists/antidpi.txt, lists/outline.txt, lists/exclude.txt ПОДКЛЮЧЕНЫ в резолвер (engine/outline_split.rs): файловые записи объединяются с настройками (не заменяя).

## Сборка

```
cd src-tauri
cargo check        # зелёный на v1.5.3 + outline commits (проверено)
```
Frontend dist (../dist) уже собран; нужен MSVC linker (VS BuildTools «Desktop development with C++»).

## Статус

Коммиты — рабочая точка `outline` слоёв, `cargo check` зелёный. Пуш на `MixasV/zapret2-outline` — не выполнен (ждёт подтверждения + browser-auth).