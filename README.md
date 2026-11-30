# N-OSI — Network-Object / NeWS OSI

Пятиуровневый стек, спроектированный как альтернатива эталонной модели OSI и
текущему IP-стеку: идентичность и целостность идут **снизу вверх**, мобильный
интерфейс (NeWS) живёт наверху в жёсткой песочнице. Не «доработка 7 уровней»,
а строгая модель с проверяемым инвариантом на каждом уровне.

| Уровень | Название | Инвариант (чего не может случиться) |
|---|---|---|
| L1 | Physical & Guarded Link | битый кадр не попадает в память узла |
| L2 | Crypto-Identity & Credit Mesh | нельзя отправить анонимно, подменить адрес или залить сверх кредитов |
| L3 | Capability & Causal State Bus | нельзя действовать без Capability и нельзя проиграть старую капсулу |
| L4 | Deterministic Compute & Policy | вычисление не выходит за бюджет и не нарушает интерлоки |
| L5 | NeWS Spatial & Reactive Surface | код интерфейса не трогает сеть/диск — только сцена и типизированные события |

## Что в репозитории

* `SOLUTION.md` — полное техническое решение: требования с проверяемостью,
  9 конфликтов с ценой каждого, wire-форматы, O-оценки, план вех M0–M5.
* `crates/nosi-l1-link` … `nosi-l5-surface` — по крейту на уровень, ноль внешних зависимостей.
* `crates/nosi-node` — демо полного пути «кнопка Пуск» + 8 интеграционных тестов.

```bash
cargo test --workspace        # 33 теста — все инварианты уровней
cargo run -p nosi-node        # трасса L5→L3→L2→L1→L3→L4→L5 с числами
cargo test --release -p nosi-l3-capsule -- --ignored --nocapture   # бенч: 96 нс/капсула
```

## Статус: M0 (скелет, инварианты проверены)

Криптография в скелете — честный **стаб** (`DemoAead`, XOR+FNV, помечен в коде);
реальная крипта (Ed25519/X25519/ChaCha20-Poly1305) подключается трейтом `Aead`
в вехе M2 без изменения API. Полный план — в `SOLUTION.md`, §7.

## Ответ на главный вопрос ТЗ

Какой слой проектировать первым: **L2/L3** — без крипто-адресации и Capability
верхние уровни нечем проверять. L5 (сцена) зависит от капсул, а не наоборот.

## Лицензия

AGPL-3.0-or-later. Код открыт, включая сетевые/SaaS-развёртывания: любой, кто
берёт этот код и что-то на нём зарабатывает, обязан опубликовать свои изменения.

Честная оговорка: лицензия защищает код и производные работы, но не идею как
таковую — идею независимо реализовать нельзя запретить ничем. Защита приоритета
здесь — публичная история коммитов этого репозитория.

## English (short)

N-OSI is a 5-layer stack designed as a strict replacement for the classic OSI
model and the IP stack: cryptographic identity and credit-based flow control at
L2, capability-based security with replay protection at L3, deterministic
compute with hard interlocks at L4, and a sandboxed NeWS-style reactive surface
at L5. Every layer invariant is enforced by a test (33 tests, zero external
dependencies). See `SOLUTION.md` for the full engineering rationale, conflict
table, wire formats, and roadmap. License: AGPL-3.0-or-later.
