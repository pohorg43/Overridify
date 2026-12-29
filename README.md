# Overridify

<p align="left">
  <strong>🌐</strong>
  <b>English</b> | <a href="README.ru.md">Русский</a>
</p>

**Low-level Ground Truth audit and selective override engine for Android system properties.**

Unlike conventional tweakers built around blind copy-pasted property lists from the internet, **Overridify** operates on the **Ground Truth** principle. It ships with a custom native C micro-scanner (`overridify-scan`) and a multi-threaded Dalvik DEX analyzer that disassemble ARM64 system binaries/libraries and parse framework/APK bytecode directly on the device — proving whether a flag is genuinely read by your ROM's machine code, what its true compile-time default is, or whether it is complete dead weight.

Alongside the audit engine, Overridify includes an intelligent preset manager: verified hardware-aware profiles, an interactive custom profile builder with real-time ROM validation, and instant preset/pack sharing.

---

## Key Features

- **Exact Property Provenance (Source Detection)** — identifies the real author of every flag and override in the live system: compiled into ROM code, declared in partition `build.prop`, set by `init` (`*.rc`) services, stored in `/data/property` (`persist`), or injected by a specific installed Magisk / KernelSU / APatch module.
- **Junk Radar & Module Auditor** — scans active system properties and exposes placebo "optimizer" modules by catching:
  - Cross-platform leftovers (e.g., MediaTek flags injected on Snapdragon devices, and vice versa);
  - Deprecated AOSP flags with exact Android lifecycle removal info (e.g., `deprecated A11+`);
  - Typos and mythical tweaker flags that never existed in Android binaries.
- **Compile-Time Machine Defaults** — extracts true factory default values compiled directly into native ARM64 libraries and Dalvik DEX bytecode.
- **Smart Preset Manager & Profile Builder** —
  - Built-in profiles (*Vulkan UI Pipeline*, *Experimental SF Smoothness*, *Touch Response*, *Gaming Mode*) with conflict detection against installed modules;
  - **Mali Guard & Qualcomm Guard** — experimental automatic binary patcher for the Mali Vulkan `vkGetDeviceQueue2` driver defect (prevents SurfaceFlinger black screen/hang) and anti-flicker protection for Snapdragon;
  - Interactive custom preset constructor (`key=value`) with instant scanner validation against your ROM's binaries;
  - Fast export & import of single presets or full packs via compact `OVRD1:` strings.
- **100% Offline & Self-Contained** — zero internet access, zero external dependencies (`pkg install` is not required). Bundles an embedded `mawk` engine and native C binaries.
- **Bilingual TUI & CLI** — full English and Russian interface.

---

## Reading Audit Results

Every audited property is presented as a detailed diagnostic card:

```text
* debug.hwui.renderer
    Value    : [unset]
    Source   : aosp
    Scanner  : DEFAULT_STR: "skiagl"
```

### 1. What `Source` means
Shows where the operating system actually obtains the property's value:

| Source | Meaning |
| :--- | :--- |
| **`aosp`** | Standard pure Android flag. When `[unset]`, the OS uses the verified AOSP reference default. |
| **`qti (caf)`** | Verified Qualcomm Snapdragon (CAF / QTI) platform property. |
| **`vendor (rom)`** | Firmware compile-time default: the number, boolean, or string is hardcoded directly into the binary by the compiler. |
| **`unverified`** | Property is `[unset]` in the live system and its default is computed dynamically at runtime (not yet in the static reference DB). |
| **`<partition> (build.prop)`** | Explicitly defined in partition prop files (`/system`, `/vendor`, `/odm`, `/product`, `/system_ext`). |
| **`module (<name>)`** | Overridden by a specific installed Magisk / KernelSU / APatch module. |
| **`service (<name.rc>)`** | Set dynamically by an Android `init` script (`*.rc`) during boot. |
| **`persist (/data)`** | Stored persistently in `/data/property`. |

### 2. What `Scanner` Verdicts mean
Result of static ARM64 machine code disassembly and Dalvik DEX bytecode inspection:

| Verdict | Meaning |
| :--- | :--- |
| **`DEFAULT_BOOL (true/false)`** | Resolved boolean compile-time default. |
| **`DEFAULT_INT: <number>`** | Resolved integer compile-time default. |
| **`DEFAULT_FLOAT: <number>`** | Resolved floating-point compile-time default. |
| **`DEFAULT_STR: "<text>"`** | Resolved string compile-time default. |
| **`DYNAMIC_DEFAULT`** | Binary genuinely reads the property, but its fallback value is computed dynamically at runtime. (Active work is underway to reduce the number of such verdicts by teaching the scanner to evaluate bool/int/str natively.) |
| **`DYNAMIC_SETTER`** | Binary only writes to the property via `property_set`/`SetProperty` without reading it. |
| **`NOT_FOUND_IN_BINARY`** | Property is present in `getprop`, but no reader exists in the target binary (or it is an unread legacy leftover). |

---

## Interface & CLI Usage

### Interactive TUI (in Termux)
The installer automatically creates a Termux shortcut — no manual `su` switch needed:

```bash
overridify
# or classically:
su -c overridify
```

### Quick CLI Commands

```bash
overridify audit [sub|full]   # Subsystem audit or full system audit across all ROM binaries/JARs
overridify radar              # Scan live system and installed modules for placebo/junk flags
overridify preset [cmd]       # Manage presets (status / apply / reset / export / import OVRD1)
overridify search <query>     # Search properties across system ELF binaries and DEX framework
overridify export [path]      # Export full detailed audit report (default: /sdcard/...)
overridify help               # Show CLI command reference
```

### Native Scanner CLI (`overridify-scan` v11.1)

For scripts and external integrations, `overridify-scan` can be invoked directly as a standalone ELF64 + Dalvik DEX/VDEX scanner:

| Flag | Description |
| :--- | :--- |
| `--format legacy\|tsv\|tsv-ext\|jsonl` | Output format (aliases: `--tsv`, `--tsv-ext`, `--jsonl`). `tsv` outputs 5 columns (`KIND\tPROP\tVERDICT\tDEFAULT\tSOURCE`); `tsv-ext` and `jsonl` include 9 fields (`kind`, `prop`, `verdict`, `default`, `source`, `value_type`, `symbol`, `addr`, `detail`). |
| `--elf-targets-file <path\|->` / `--dex-targets-file <path\|->` | Scan ELF and DEX target lists in a single process. Use `-` to read from `stdin`. |
| `--auto` / `--targets-file <path\|->` | Auto-route `.apk`/`.jar`/`.dex`/`.vdex` targets to DEX and all other files to ELF. |
| `--keys-file <path\|->` | Exact property name filter (O(1) hash table; empty file matches 0 records). |
| `--regex <pattern>` / `--icase` | POSIX extended regex property filter (applies to both ELF and DEX). |
| `--dedup[=source\|global\|prop\|none]` | Deduplicate results by `(kind, prop, source)` or globally by `prop`, keeping the highest-priority verdict. |
| `--threads <N>` | Worker threads `1..32` (`0` = auto online CPUs, default `8`). |
| `--no-xso` / `--no-device-config` | Skip cross-SO XSO/sysprop pre-pass in ELF, or skip `DeviceConfig`/`Aconfig` APIs in DEX (direct `SystemProperties.get*` calls remain). |
| `--progress` / `--stats` | Emit throttled `PROG\t<PHASE>\t<DONE>\t<TOTAL>` updates or `STATS\t...` summaries to `stderr`. |
| `-h, --help` / `-v, --version` | Show CLI help or print scanner version. |

```bash
overridify-scan --format jsonl --dedup --elf-targets-file elf.txt --dex-targets-file dex.txt --stats
overridify-scan --tsv-ext --keys-file keys.txt --auto --targets-file - < targets.txt
overridify-scan --tsv --no-xso --no-device-config --auto /system/lib64/libaudioflinger.so /system/framework/services.jar
```

---

## System Requirements

- **Architecture:** ARM64 (`aarch64`)
- **Android Version:** Android 6.0 Marshmallow+ (**API 23+**) *(Android 8.0+ / API 26+ recommended for full Treble `/vendor` & `/odm` partition separation)*
- **Root Solution:** Magisk 20.4+, KernelSU (and forks), or APatch
- **Terminal:** [Termux](https://github.com/termux/termux-app)

---

## Installation

1. Download the latest flashable `Overridify-v*.zip` from [**Releases**](../../releases).
2. Flash it via Magisk / KernelSU / APatch manager *(available immediately in Termux; reboot only required after applying property presets)*.
3. Open Termux and run `overridify`.

---

## License & Links

- **License:** [GNU General Public License v3.0](LICENSE)
- **Author:** **[@pohorg](https://t.me/pohorg)** (Telegram)
- **Community & Discussion (4PDA):** [Overridify on 4PDA](https://4pda.to/forum/index.php?showtopic=915158&view=findpost&p=145907205)
