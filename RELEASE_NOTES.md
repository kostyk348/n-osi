# N-OSI v0.3.1 — сцену получают только те, кому разрешено

## Новое

- **`--scene-allow <hex,...>`** (и `scene_allow = [...]` в `nosi.toml`): список узлов, которым
  мост сцены отдаёт данные. Пусто — всем туннелям (доверенная сеть). Непусто — **fail-closed**:
  туннель есть, права нет — байты не уходят.
- Фильтр вынесен в `Daemon::scene_viewers()` и покрыт юнит-тестом (пусто / точный hex / чужой id / мусор).
- CI теперь проверяет обе стороны: сначала «запрещено — не доставлено», затем «разрешено —
  доставлено», на двух реальных узлах.

## Проверено локально (Windows)

Два узла, разные ключи, мосты сцены; `scene_probe.py`:
- allow с чужим id → `OK: payload denied (no read right)`;
- allow с id зрителя → `OK: payload delivered through capsules`.

## Артефакты

- `nosi-v0.3.1-linux-x86_64.tar.gz` — `nosi-tund`, `bridge-demo`, `install.sh`, `packaging/`, `QUICKSTART.md`
- `nosi-v0.3.1-win64.zip` — `nosi-tund.exe`, `bridge-demo.exe`, `nosi.cmd`, `QUICKSTART.md`

## Дальше

Ввод с удалённого экрана (мышь/клавиатура через Capability), затем DRM/KMS на живом TTY.
