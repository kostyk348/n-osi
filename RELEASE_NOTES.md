# N-OSI v0.4.0 — «скачал и работает»

## Новое

- **`site-demo` в архиве.** Раньше `nosi.cmd` по умолчанию делал `--serve .\site-demo`,
  а самой папки в zip не было — первый запуск заканчивался пустой страницей. Теперь
  демо-страница едет вместе с бинарём, в tar.gz тоже.
- **`nosi.cmd` устойчив к раскладке:** если `site-demo` рядом нет, отдаётся текущая
  папка — вместо непонятной ошибки.
- **Право чтения на конкретное окно:** `--window-allow <id,...>` и `window_allow`
  в `nosi.toml`; чужому окну мост не отправляет ни байта.

## Проверено

- CI: `test`, `tun-e2e`, `eth-e2e`, `netns-e2e`, `bridge-e2e`, `win-e2e`,
  `scene-bridge-e2e` — success.
- Локально: скачанный архив → `nosi-tund --serve site-demo --no-tun --ui` →
  страница по N-OSI отдаётся HTTP 200 (проверка в отчёте).

## Артефакты

`nosi-v0.4.0-win64.zip` (nosi-tund.exe, bridge-demo.exe, nosi.cmd, QUICKSTART.md, site-demo/),
`nosi-v0.4.0-linux-x86_64.tar.gz` (+ install.sh, packaging/), `SHA256SUMS.txt`.
