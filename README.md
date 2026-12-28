<h1 align="center">VERSION FOR LINUX</h1>

<p align="center"><strong>CheatDetector for Linux</strong> &nbsp;·&nbsp; <a href="https://github.com/AxolotOfficialYT/CheatDetector">Windows version →</a></p>

---

By **Frisky** (Discord: `axolot_officialyt`).

Free for noncommercial use under the [PolyForm Noncommercial License 1.0.0](LICENSE). Contributions welcome.

Linux port of [CheatDetector](https://github.com/AxolotOfficialYT/CheatDetector):
a local, read-only review tool for Minecraft installations and running game
processes. Built for checking whether a machine/instance is running injected or
mod-based cheats.

The scanner itself makes no network calls and modifies no files. Everything is
written to `/tmp/mc-integrity-scanner/<timestamp>/` (or
`$TMPDIR/mc-integrity-scanner`). `run.sh` may download missing dependencies on
first launch.

> **Consent:** run this only on machines you own or are explicitly permitted to
> inspect. It reads game files, process memory and disk metadata (Trash,
> shell/recent-file history, open deleted files, and deleted inodes with root).

## Requirements

- Linux with Python 3.10+ (developed on Python 3.14)
- PySide6 — `./run.sh` installs it automatically into
  `~/.local/share/cheatdetector/venv` if missing (pip first, then your distro
  package manager)
- Optional: a JDK (`jcmd`) for JVM introspection and `debugfs` (e2fsprogs) for
  the full deleted-inode scan — `./run.sh` tries to install them too if missing

## Running

```bash
./run.sh
# or, with PySide6 already installed:
python3 -m cheatdetector
```

`run.sh` auto-installs missing PySide6 (and the optional `jcmd`/`debugfs`
packages) using pip or the system package manager. It needs network access only
for that first-time dependency install; if the install isn't possible it
continues with what is available (or exits with instructions if PySide6 is
still missing).

Headless self-test:

```bash
QT_QPA_PLATFORM=offscreen python3 -m cheatdetector --selftest
```

For the full deleted-inode scan and reading another user's process memory, run
as root (or as the user who launched the game). Without root the trash, open
deleted files and history scans still work.

## What it checks

### Supported launchers

| Launcher | Looks in |
|---|---|
| Minecraft Launcher | `~/.minecraft` (+ `versions/*` that contain mods/logs) |
| PrismLauncher | `~/.local/share/PrismLauncher/instances/*` (and Flatpak) |
| MultiMC | `~/.local/share/MultiMC/instances/*` |
| CurseForge | `~/curseforge/minecraft/Instances/*` (+ legacy `~/Documents/Curse`) |
| Modrinth App | `~/.local/share/com.modrinth.theseus/profiles/*` |
| GDLauncher | `~/.local/share/gdlauncher_next/instances/*` |
| ATLauncher | `~/.local/share/ATLauncher/instances/*` |
| Technic | `~/.technic/modpacks/*` |
| Lunar Client | `~/.lunarclient/offline/*` |
| Custom folder | any folder you pick that contains `logs/` and `mods/` |

Only launchers whose folder actually exists are listed, plus Custom.

### Target selection
- **Launcher** — auto-detects the launchers above.
- **Instance / version** — pick an instance, or type a path.
- **Running process** — lists live Minecraft `java` processes (from
  `/proc/<pid>/cmdline`) with the version, loader and `--gameDir`. Selecting one
  fills the game directory automatically.

### Game directory
- `latest.log`, the three newest rotated `.log.gz`, and recent crash reports:
  - Fabric/Quilt mod list, Forge `Found mod file` lines
  - `Picked up JAVA_TOOL_OPTIONS`, `-javaagent`, `EnableDynamicAgentLoading`,
    `Premain-Class`
  - known cheat names, obfuscated `Package/Class` identifiers
- Every jar in `mods/`:
  - name signatures, jars that disguise themselves as `fabric-*` / `forge-*`
  - `Premain-Class` / `Agent-Class` in the manifest (java agent)
  - `fabric.mod.json`, `mods.toml`, `mcmod.info` ids — unknown ids are flagged
  - jars with no mod metadata at all
  - cheat packages and obfuscated classes inside the archive
  - nested payload jars outside `META-INF/jars`
- Cheat config folders (`wurst`, `meteor-client`, `baritone`, `rusherhack`, …)
- Resource / texture packs (`resourcepacks/`, `server-resource-packs/`):
  - pack name or `pack.mcmeta` description advertising xray / wallhack
  - suspicious block textures — many block PNGs that are flat or 4x4 or smaller
  - a `.jar` in the pack folder, or a pack containing `fabric.mod.json`
- `versions/<v>/<v>.json` JVM args and libraries
- `libraries/` jar names
- `hs_err_pid*.log` JVM fatal error dumps (problematic frame, unexpected `.so`)

### Live process
- Command line: `-javaagent`, `-agentpath`, `-agentlib`,
  `-XX:+EnableDynamicAgentLoading`, `--tweakClass`, classpath entries
- `JAVA_TOOL_OPTIONS` / `_JAVA_OPTIONS` overrides (from the process environment)
- Loaded modules from `/proc/<pid>/maps`: anything outside system library paths,
  the Java runtime and expected LWJGL natives is flagged; a mapped `.so` whose
  backing file no longer exists is treated as reflective injection (Critical)
- `jcmd` layer (when a JDK is available):
  - `VM.command_line` — authoritative JVM args
  - `VM.system_properties` — classpath, `java.home`, launch command
  - `VM.classloader_stats` — every classloader and its class count
  - `VM.class_hierarchy` — every loaded class, grouped by its defining loader
  - `Thread.print` — thread names and classes on active stacks
  - optional `GC.class_histogram`
- Raw heap scan via `/proc/<pid>/mem`: cheat keywords in ASCII and UTF-16, plus
  optional obfuscated-identifier detection (`Deep memory strings`). Reports a
  clear "Memory scan blocked" finding if ptrace access is denied.

### Classloader analysis (works after self-destruct)

Same logic as the Windows build: a cheat that wipes itself from disk cannot
unload classes it already loaded. The scanner compares the classloader table
against what a normal client has (boot, platform, app, plus Fabric/Forge
loaders) and flags:

- a classloader whose name contains control characters or garbage bytes
- a loader not in the allowed set carrying 200+ classes
- a loader where a large share of class names contain control characters

Any of those is reported as `Injected agent classloader`, Critical.

### Deleted files / execution history
- Trash (`~/.local/share/Trash` and per-volume `.Trash-<uid>`) — original path,
  deletion time, size
- Open deleted files — still held open by running processes (`/proc/*/fd`)
- Full ext deleted-inode scan (root, optional) — `debugfs` `lsdel` on mounted
  ext2/3/4 filesystems
- Shell and recent-file history — `~/.bash_history`, `~/.zsh_history`, fish,
  `recently-used.xbel`; cheat names and random identifiers
- Downloads, Temp (`$TMPDIR`), Desktop — dropped `.jar/.zip/.exe/.dll/.sh/
  .AppImage` etc., archive contents, executables in temp

## Reading the results

Ratings focus on the **current session**:

| Severity | Meaning |
|----------|---------|
| Critical | Evidence inside the live process: agents, modules, classloaders, heap strings, JVM args |
| High     | Cheat artefacts in the selected version's files (jars, logs, configs, packs, version JSON) or deleted from that directory |
| Medium   | Deleted cheat artefacts outside the version; structural suspicions inside the version (agent jars, nested jars, jars without metadata, disguises) |
| Low      | Cheat artefacts outside the selected version (Downloads, Desktop, archives, history) and weak in-version heuristics |
| Info     | Context, weak heuristics and everything else (unknown mod ids, profiles, crash dumps, random names) |

Weight thresholds: ≥85 Critical, ≥60 High, ≥30 Medium, ≥15 Low, below that
Info. The overall risk and score reflect the highest single finding (capped at
100), and the Findings tab is colour-coded by that risk level.

## Known limits

- **External cheats** (Vape, DMA, hardware) do not inject into the JVM and leave
  almost no trace. Memory/mod scanning cannot prove absence.
- Reading `/proc/<pid>/mem` requires ptrace permission: the scanner must be the
  game's parent, the same user with `ptrace_scope` allowing it, or root.
- Obfuscated identifiers are a heuristic — legitimate mods that ship ProGuard or
  unusual class names can trigger it. Treat those as "review", not "confirmed".
- `jcmd` is missing from Mojang's bundled runtime; install a JDK or set
  `JAVA_HOME` to enable the JVM introspection layer.
- Linux has no Prefetch, USN journal or `$MFT`; the equivalent sources are
  shell/recent history, open deleted fds and `debugfs` for ext filesystems.
- Findings are advisory. This is a triage tool, not an anti-cheat verdict.

## Extending

Signature lists live at the top of `cheatdetector/common.py`:

- `_BRAND_TABLE` / `CheatBrands` — name → regex → weight
- `CheatConfigDirs` — config folders
- `LegitModRx` — allowlisted real mod ids
- `AllowedDllRx` — `.so` libraries expected inside a game process
- `BenignExeRx` — executables that should not be flagged in history

## Files

```
cheatdetector/common.py          signatures, findings bus, heuristics
cheatdetector/targets.py         launcher / instance / process discovery
cheatdetector/scan_instance.py   logs, mods, config dirs, version JSON
cheatdetector/scan_process.py    command line, modules, jcmd, memory scan
cheatdetector/scan_files.py      trash, history, dropped files, deleted fds
cheatdetector/runner.py          runs the selected modules, writes the summary
cheatdetector/ui/main_window.py  PySide6 interface
cheatdetector/app.py             entry point / self-test
run.sh                           launcher
tests/                           unit tests
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). The most useful contributions are new
cheat signatures and false-positive reports.

## Security

This tool reads sensitive local data and, by design, runs with whatever rights
the user grants it. If you find a vulnerability in the scanner itself, please
report it privately — see [SECURITY.md](SECURITY.md).

## License

[PolyForm Noncommercial 1.0.0](LICENSE) © 2026 Frisk. Not affiliated with Mojang or Microsoft.
