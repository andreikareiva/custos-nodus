# custos — сборка 001 (демо v0.0.1)

Дистрибутив для **сторонних тестировщиков**. Демо-режим: узлы стартуют **без ключей**
(есть только NodeID), но контур работает по-честному — реальное шифрование шардов,
реальные подписи, загрузка/выгрузка. Везде метки `[DEMO]`.

> ⚠️ **Небезопасно для боя.** Это временный обход для тестов. Не использовать с реальными
> данными. Подробности и план снятия: `custos/plans/demo-mode-v0.0.1.md`.

## Что внутри

```
сборка 001/
├── windows/  custos_demo.exe                 (Windows x86-64)
├── mac/      custos_demo_mac_arm64           (macOS Apple Silicon)
│             custos_demo_mac_amd64           (macOS Intel)
├── debian/   custos_demo_linux_amd64         (Debian/Ubuntu Linux x86-64)
├── node-zero/                                узел-ноль (Debian, белый IP 91.233.44.140)
│   ├── custos_config.json                    конфиг: private, порт 7501
│   ├── run-node-zero.sh                      запуск node-zero (Debian)
│   ├── custos-node-zero.service              systemd-юнит (автозапуск)
│   ├── trust-pending.sh / trust-pending.ps1  допустить всех аттестованных в белый список
├── tester/                                   всё для тестировщика
│   ├── bruteforce.sh / bruteforce.ps1        брутфорс: N узлов на одной машине
│   ├── run-node.sh  / run-node.ps1           запуск одного узла
│   ├── attest-all.sh / attest-all.ps1        аттестовать все узлы к node-zero
│   └── custos_config.template.json           шаблон конфига тестировщика
└── README.md, УСТАНОВКА.md
```

Все узлы — **demo-режим** (`demo_mode: true`, `no_demo_bypass: false`), ключей нет.

## node-zero (Debian, белый IP 91.233.44.140)

Узел-ноль живёт на **Debian**, слушает **все интерфейсы** на порту **7501**, режим
**`private`** — принимает **только узлы из белого списка** (`trusted_nodes`). Список
наполняется через **attest → trust** (см. ниже).

```bash
# на машине node-zero (Debian)
cd node-zero
chmod +x ../debian/custos_demo_linux_amd64 run-node-zero.sh
./run-node-zero.sh                 # = CUSTOS_DEMO=1 ../debian/custos_demo_linux_amd64 serve
sudo ufw allow 7501/tcp            # открыть порт
```

Автозапуск (systemd):
```bash
sudo cp custos-node-zero.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now custos-node-zero
journalctl -u custos-node-zero -f
```

## Полный цикл демо: брутфорс узлов → attest → trust

**1. Тестировщик** запускает N узлов (macOS/Debian):

```bash
cd tester && chmod +x bruteforce.sh run-node.sh attest-all.sh
./bruteforce.sh ../debian/custos_demo_linux_amd64 10      # 10 узлов tester-1..10, порты 7601+
./attest-all.sh ../debian/custos_demo_linux_amd64         # каждый узел шлёт attest на node-zero
```

Windows (PowerShell):

```powershell
cd tester
powershell -ExecutionPolicy Bypass -File .\bruteforce.ps1 -Bin ..\windows\custos_demo.exe -N 10
powershell -ExecutionPolicy Bypass -File .\attest-all.ps1 -Bin ..\windows\custos_demo.exe
```

**2. Владелец node-zero (Debian)** допускает аттестованных:

```bash
cd node-zero
CUSTOS_DEMO=1 ../debian/custos_demo_linux_amd64 pending        # посмотреть ожидающих
./trust-pending.sh ../debian/custos_demo_linux_amd64          # допустить всех сразу
# или точечно: CUSTOS_DEMO=1 ../debian/custos_demo_linux_amd64 trust tester-1
```

После `trust` узлы попадают в `trusted_nodes` и **принимаются сразу, без рестарта**
(в демо-режиме node-zero перечитывает белый список на каждом запросе).

**3. Тестировщик** грузит файл (узлы уже допущены):

```bash
export CUSTOS_DEMO=1
./custos_demo_mac_arm64 ./файл
./custos_demo_mac_arm64 push ./файл http://91.233.44.140:7501
```

До `trust` push **отклоняется (403)** — это ожидаемо и проверяемо.

Остановить все узлы:
- macOS/Debian: `pkill -f custos_demo`
- node-zero на Debian (systemd): `sudo systemctl stop custos-node-zero`
- Windows: `Get-Process custos_demo | Stop-Process -Force`

## Как это устроено (важно понимать)

- **Белый список пишется только вручную** командой `trust` (в [`runTrust()`](custos/attest.go:302)):
  `trusted_nodes` дополняется NodeID и сохраняется в `custos_config.json`. Ни `serve`,
  ни `push/pull` список не пополняют.
- **`attest` — это challenge-response**: узел берёт nonce у node-zero, подписывает его
  своим ключом; node-zero проверяет подпись и кладёт узел в **ожидающие** (`attest_pending.json`).
  Затем владелец командой `trust` допускает его. Три слова (`attest` их печатает) —
  для ручной сверки владельцем по внешнему каналу.
- **В демо доверять белому списку нельзя как боевому**: NodeID — самопровозглашённый
  плейсхолдер (`tester-1`), а в демо-режиме ослаблена привязка `SHA256(pub)==NodeID`.
  Это учебный контур, а не безопасная идентичность.

## Важные замечания

- **macOS**: снять карантин — `xattr -d com.apple.quarantine custos_demo_mac_arm64`.
- **Debian**: `chmod +x custos_demo_linux_amd64`.
- **Порты**: node-zero — 7501; тестовые узлы — 7601+ (base-port 7600).
- **Демо-режим** включается только при снятии всех трёх замков: сборка `-tags demo`
  (бинарники уже собраны так), `CUSTOS_DEMO=1` (или `demo_mode:true`),
  `node_policy.no_demo_bypass:false`.
- Ключи на диск **не пишутся** — демо-KEK и демо-ключ подписи выводятся из NodeID.
