# Сборка и запуск BlueOS на Xiaomi Mi Note 3 (`sdm660_jason`)

Один репозиторий ядра поддерживает **два независимых профиля сборки**:

| Профиль | Конфиг Kconfig | Target в Ninja | Размер raw Image | Что внутри |
|---|---|---|---:|---|
| **Astra OS (чистое ядро)** | `build/boards/sdm660_jason/astra.conf` (`CONFIG_ANDROID_COMPAT=n`) | `jason_astra_app` | ~2.2 MB | Чистый BlueOS + порт `sdm660_jason` (дисплей 60 Hz/VSYNC, мультитач, eMMC, USB/ADB, `BLUPAY01` payload) + POSIX ABI, `CoW`, `sys_memfd`, `sys_uring` (Astra Ring). **0 Android-символов.** |
| **Android 15 Compat** | `build/boards/sdm660_jason/linux_abi.conf` (`CONFIG_ANDROID_COMPAT=y`) | `jason_linux_app` | ~22 MB | Всё из Astra-профиля + `devices/binder.rs`, 35 eBPF-карт (`sys_bpf`), `vfs/apex.rs` (28 APEX), SELinux/xattrs, `/system_ro`, `/vendor`, `/cache_rw`, `android_properties.bin`, `hwcomposer.blueos.so`, `vulkan.pastel.so`. |

---

## 1. Окружение и пути

- **Репозиторий ядра (macOS):** `/Users/rafkat/.gemini/antigravity/scratch/blueos-linux-abi` (ветка `linux-abi-exp`)
- **Рабочая папка образов и утилит (macOS):** `/Users/rafkat/.gemini/antigravity/scratch/blueos-jason`
- **Astra OS UI (macOS):** `/Users/rafkat/.gemini/antigravity/scratch/astra-ui-zig`
- **Сборочный хост (`lb-1`):** `ubuntu@100.119.76.113`, Docker-контейнер `blueos-dev`, рабочая директория `/work/kernel`
- **Компилятор Zig (macOS):** `/opt/homebrew/bin/zig`

```bash
SSH_OPTS=(
  -o BatchMode=yes -o ConnectTimeout=15
  -i ~/.ssh/lockbox-pass029-operator -o IdentitiesOnly=yes
  -o "ProxyCommand=/Applications/Tailscale.app/Contents/MacOS/Tailscale nc %h %p"
)
```

---

## 2. Локальные тесты ядра (хост)

Перед сборкой образа всегда прогоняем unit-тесты (и при необходимости Kani):

```bash
cd /Users/rafkat/.gemini/antigravity/scratch/blueos-linux-abi/tools/abi_verify
cargo test
# Формальная верификация (опционально):
cargo kani
```

---

## 3. Сборка профиля 1: Чистый Astra OS (`jason_astra_app`)

### 3.1. Собрать UI Astra OS (`astra_ui_arm64`)
```bash
cd /Users/rafkat/.gemini/antigravity/scratch/astra-ui-zig
make
# Результат: zig-out/astra_ui_arm64 (статический aarch64-linux-musl ELF)
```

### 3.2. Положить init ELF в контейнер `blueos-dev` и собрать ядро
> `vfs/root.rs` встраивает `/tmp/jason_init.elf` как `/sbin/init`. Для чистого Astra OS кладём туда `astra_ui_arm64` (или минимальный `serviced`/init).

```bash
scp "${SSH_OPTS[@]}" /Users/rafkat/.gemini/antigravity/scratch/astra-ui-zig/zig-out/astra_ui_arm64 \
  ubuntu@100.119.76.113:/tmp/jason_init.elf

ssh "${SSH_OPTS[@]}" ubuntu@100.119.76.113 '
  docker cp /tmp/jason_init.elf blueos-dev:/tmp/jason_init.elf &&
  docker exec blueos-dev bash -lc "
    cd /work/kernel &&
    touch kernel/kernel/src/vfs/root.rs &&
    ninja -C out/sdm660_jason.release.linux_abi jason_astra_app &&
    B=out/sdm660_jason.release.linux_abi/gen/build/boards/sdm660_jason/bin/jason_astra_app_pass &&
    llvm-objcopy -O binary \$B /tmp/blueos_astra_jason.raw &&
    gzip -9 -f /tmp/blueos_astra_jason.raw
  " &&
  docker cp blueos-dev:/tmp/blueos_astra_jason.raw.gz /tmp/blueos_astra_jason.raw.gz
'
```

### 3.3. Упаковать `blueos_astra_jason.img` (с опциональным `BLUPAY01` ramdisk)
```bash
cd /Users/rafkat/.gemini/antigravity/scratch/blueos-jason
scp "${SSH_OPTS[@]}" ubuntu@100.119.76.113:/tmp/blueos_astra_jason.raw.gz .
gunzip -f blueos_astra_jason.raw.gz
xxd -l 64 blueos_astra_jason.raw | grep ARMd

# Без ramdisk-payload:
python3 pack_boot.py blueos_astra_jason.raw appended.dtb blueos_astra_jason.img

# Или с BLUPAY01 payload (например, astra_aid + qwen3.gguf в DRAM zero-copy):
# python3 build_payload.py payload.bin copy:bin/astra_aid:0755:astra_aid_arm64 device:models/qwen3.gguf:0444:qwen3.gguf
# python3 pack_boot.py blueos_astra_jason.raw appended.dtb blueos_astra_jason.img payload.bin
```

---

## 4. Сборка профиля 2: Android 15 Compat (`jason_linux_app`)

### 4.1. Собрать Android PID 1 (`jason_init.zig`)
```bash
cd /Users/rafkat/.gemini/antigravity/scratch/blueos-jason
zig build-exe -target aarch64-freestanding -O ReleaseSmall -femit-bin=jason_init.elf jason_init.zig
```

### 4.2. Перелинковать ядро на `lb-1`
```bash
scp "${SSH_OPTS[@]}" /Users/rafkat/.gemini/antigravity/scratch/blueos-jason/jason_init.elf \
  ubuntu@100.119.76.113:/tmp/jason_init.elf

ssh "${SSH_OPTS[@]}" ubuntu@100.119.76.113 '
  docker cp /tmp/jason_init.elf blueos-dev:/tmp/jason_init.elf &&
  docker exec blueos-dev bash -lc "
    cd /work/kernel &&
    touch kernel/kernel/src/vfs/root.rs &&
    ninja -C out/sdm660_jason.release.linux_abi jason_linux_app &&
    B=out/sdm660_jason.release.linux_abi/gen/build/boards/sdm660_jason/bin/jason_linux_app_pass &&
    llvm-objcopy -O binary \$B /tmp/blueos_android_jason.raw &&
    gzip -9 -f /tmp/blueos_android_jason.raw
  " &&
  docker cp blueos-dev:/tmp/blueos_android_jason.raw.gz /tmp/blueos_android_jason.raw.gz
'
```

### 4.3. Упаковать `blueos_android_jason.img`
```bash
cd /Users/rafkat/.gemini/antigravity/scratch/blueos-jason
scp "${SSH_OPTS[@]}" ubuntu@100.119.76.113:/tmp/blueos_android_jason.raw.gz .
gunzip -f blueos_android_jason.raw.gz
xxd -l 64 blueos_android_jason.raw | grep ARMd
python3 pack_boot.py blueos_android_jason.raw appended.dtb blueos_android_jason.img
```

---

## 5. Проверка чистоты Astra-образа

После сборки можно одной командой убедиться, что в Astra-ядре нет Android-кода:
```bash
# Внутри blueos-dev:
nm out/sdm660_jason.release.linux_abi/gen/build/boards/sdm660_jason/bin/jason_astra_app_pass \
  | grep -iE "BinderDevice|sys_bpf|mount_apex_ext4" | wc -l
# Ожидается: 0
```

---

## 6. Загрузка и отладка на Mi Note 3 (`7279068`)

### Вход в fastboot и загрузка в RAM (без прошивки `boot`-раздела)
> На BlueOS первый `adb reboot bootloader` перезагружает в стоковую ОС; второй через ~20 секунд переводит в `fastboot`.

```bash
adb -s 7279068 reboot bootloader || true
sleep 20
adb -s 7279068 reboot bootloader || true
sleep 4
fastboot devices

# Запуск Astra OS:
fastboot -s 7279068 boot /Users/rafkat/.gemini/antigravity/scratch/blueos-jason/blueos_astra_jason.img

# Или запуск Android 15:
fastboot -s 7279068 boot /Users/rafkat/.gemini/antigravity/scratch/blueos-jason/blueos_android_jason.img
```

### Снятие логов и горячее обновление UI (Astra OS)
```bash
# Логи ядра по встроенному BlueOS ADB:
adb -s 7279068 shell dmesg

# Hot-reload UI без перезагрузки ядра (в Astra OS):
adb -s 7279068 push /Users/rafkat/.gemini/antigravity/scratch/astra-ui-zig/zig-out/astra_ui_arm64 /bin/astra_ui_new
adb -s 7279068 shell touch /tmp/ui_reload.ready
```

---

## 7. Правила безопасности eMMC

- Единственный разрешённый для записи раздел eMMC — **`cache` (256 MiB, LBA `1703936`)**.
- **Никогда** не разрешать запись на `cust` (`/vendor` на `sdm660_jason`), `system`, `userdata`, `boot`, `recovery`, `modem`, `persist`.
