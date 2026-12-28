"""Game directory analysis: logs, mods, resource packs, version json, crash dumps."""

import fnmatch
import json
import os
import re
import struct

from .common import (
    AllowedDllRx,
    AllowedModulePathRx,
    CheatConfigDirs,
    W_HIGH,
    W_INFO,
    W_LOW,
    W_MEDIUM,
    add_finding,
    check_cancelled,
    clean_text,
    file_sha256,
    find_brand_hits,
    format_size,
    get_zip_entry_text,
    is_legit_mod_name,
    is_suspicious_token,
    open_zip,
    read_text_file,
    send_log,
    send_finding,
    state,
)

_RE_REMOTE_VERSION_DATA = None  # placeholder to keep names tidy


def _mtime(path):
    try:
        return os.path.getmtime(path)
    except OSError:
        return 0


def _list_files(directory, pattern=None):
    try:
        with os.scandir(directory) as it:
            entries = [e for e in it if e.is_file(follow_symlinks=False)]
    except OSError:
        return []
    if pattern:
        entries = [e for e in entries if fnmatch.fnmatch(e.name.lower(), pattern.lower())]
    entries.sort(key=lambda e: _mtime(e.path), reverse=True)
    return entries


def _list_subdirs(directory):
    try:
        with os.scandir(directory) as it:
            return [e for e in it if e.is_dir(follow_symlinks=False)]
    except OSError:
        return []


def _walk_files(root, suffix=None):
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        for fn in filenames:
            if suffix is None or fn.lower().endswith(suffix):
                out.append(os.path.join(dirpath, fn))
    return out


# ---------------------------------------------------------------- resource packs


def _png_dimensions(zf, info):
    try:
        with zf.open(info) as s:
            b = s.read(24)
    except Exception:
        return None
    if len(b) < 24:
        return None
    try:
        w, h = struct.unpack(">II", b[16:24])
        return (w, h)
    except Exception:
        return None


def scan_resource_packs(directory, source):
    folders = [
        os.path.join(directory, "resourcepacks"),
        os.path.join(directory, "server-resource-packs"),
    ]
    folders = [f for f in folders if f and os.path.isdir(f)]
    if not folders:
        return

    checked = 0
    for rp in folders:
        packs = [
            e
            for e in _list_files(rp)
            if os.path.splitext(e.name)[1].lower() in (".zip", ".jar")
        ]
        if packs:
            send_log(f"Scanning {len(packs)} pack(s) in {os.path.basename(rp)}")

        for f in packs:
            check_cancelled()
            checked += 1
            base = os.path.splitext(f.name)[0]
            ext = os.path.splitext(f.name)[1].lower()

            if ext == ".jar":
                add_finding(
                    "ResourcePack",
                    W_MEDIUM,
                    "Jar file in resource packs folder",
                    f.name,
                    f.path,
                    source,
                )
            if re.search(r"(?i)x.?ray|wallhack|noclip|see.?through", base):
                add_finding(
                    "ResourcePack",
                    W_HIGH,
                    f"Suspicious pack name: {base}",
                    f.name,
                    f.path,
                    source,
                )
            for h in find_brand_hits(base):
                add_finding(
                    "ResourcePack",
                    W_HIGH,
                    f"Cheat pack: {h['Name']}",
                    f.name,
                    f.path,
                    source,
                )

            zf = open_zip(f.path)
            if not zf:
                continue
            try:
                names = zf.namelist()
                if "fabric.mod.json" in names or "META-INF/mods.toml" in names:
                    add_finding(
                        "ResourcePack",
                        W_MEDIUM,
                        "Mod disguised as a resource pack",
                        f.name,
                        f.path,
                        source,
                    )

                mcmeta = get_zip_entry_text(zf, "pack.mcmeta")
                if mcmeta:
                    m = re.search(r'(?i)"description"\s*:\s*"([^"]*)"', mcmeta)
                    if m:
                        desc = m.group(1)
                        if re.search(r"(?i)x.?ray|wallhack|noclip|see.?through", desc):
                            add_finding(
                                "ResourcePack",
                                W_HIGH,
                                "Suspicious pack description",
                                f"{f.name}: {desc}",
                                f.path,
                                source,
                            )
                        for h in find_brand_hits(desc):
                            add_finding(
                                "ResourcePack",
                                W_HIGH,
                                f"Pack description: {h['Name']}",
                                desc,
                                f.path,
                                source,
                            )

                blocks = []
                for info in zf.infolist():
                    n = info.filename
                    if fnmatch.fnmatch(n.lower(), "assets/minecraft/textures/block/*.png"):
                        blocks.append(info)
                if len(blocks) >= 8:
                    flat = 0
                    tiny = 0
                    sampled = 0
                    for info in blocks:
                        if sampled >= 150:
                            break
                        sampled += 1
                        if info.file_size < 200:
                            flat += 1
                        dim = _png_dimensions(zf, info)
                        if dim and dim[0] <= 4 and dim[1] <= 4:
                            tiny += 1
                    if flat >= 20 or tiny >= 20:
                        add_finding(
                            "ResourcePack",
                            W_LOW,
                            "Suspicious block textures",
                            f"{f.name}: {flat}/{sampled} block textures are flat (<200 B), {tiny} are 4x4 or smaller",
                            f.path,
                            source,
                        )
                    elif flat >= 8 or tiny >= 8:
                        add_finding(
                            "ResourcePack",
                            W_INFO,
                            "Unusually flat block textures",
                            f"{f.name}: {flat}/{sampled} flat, {tiny} tiny",
                            f.path,
                            source,
                        )
            finally:
                try:
                    zf.close()
                except Exception:
                    pass

        # unzipped pack folders
        for d in _list_subdirs(rp):
            checked += 1
            mcmeta = os.path.join(d.path, "pack.mcmeta")
            if not os.path.isfile(mcmeta):
                continue
            desc = ""
            txt = read_text_file(mcmeta)
            if txt:
                m = re.search(r'(?i)"description"\s*:\s*"([^"]*)"', txt)
                if m:
                    desc = m.group(1)
            if re.search(r"(?i)x.?ray|wallhack|noclip", desc):
                add_finding(
                    "ResourcePack",
                    W_HIGH,
                    "Suspicious pack description",
                    f"{d.name}: {desc}",
                    d.path,
                    source,
                )
            block_dir = os.path.join(d.path, "assets", "minecraft", "textures", "block")
            if os.path.isdir(block_dir):
                pngs = _list_files(block_dir, "*.png")
                if len(pngs) >= 8:
                    flat = sum(1 for p in pngs if _safe_size(p.path) < 200)
                    if flat >= 20:
                        add_finding(
                            "ResourcePack",
                            W_LOW,
                            "Suspicious block textures",
                            f"{d.name}: {flat}/{len(pngs)} block textures are flat",
                            d.path,
                            source,
                        )
    if checked > 0:
        send_log(f"Resource packs: checked {checked}")


def _safe_size(path):
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


# ---------------------------------------------------------------- jar analysis


def scan_jar_file(path, source="", weight=1.0):
    leaf = os.path.basename(path)
    try:
        size = os.path.getsize(path)
    except OSError:
        return

    hits = find_brand_hits(leaf)
    for h in hits:
        add_finding(
            "Mod",
            W_HIGH,
            f"Cheat jar name: {h['Name']}",
            f"{leaf} ({format_size(size)})",
            path,
            source,
        )
    base_name = os.path.splitext(leaf)[0]
    if not hits and is_suspicious_token(base_name):
        add_finding("Mod", W_LOW, "Suspicious jar name", leaf, path, source)
    if (
        re.match(r"(?i)^(fabric|forge|neoforge|quilt|minecraft)[-_]", base_name)
        and not is_legit_mod_name(base_name)
        and not hits
    ):
        add_finding(
            "Mod", W_MEDIUM, "Jar disguises as a core library", leaf, path, source
        )

    zf = open_zip(path)
    if not zf:
        add_finding("Mod", W_MEDIUM, "Unreadable jar in mods folder", leaf, path, source)
        return
    try:
        names = zf.namelist()

        mf = get_zip_entry_text(zf, "META-INF/MANIFEST.MF")
        if mf:
            m = re.search(r"(?im)^Premain-Class:\s*(\S+)", mf)
            if m:
                add_finding(
                    "Agent",
                    W_HIGH,
                    "Java agent jar (Premain-Class)",
                    f"{leaf} -> {m.group(1)}",
                    path,
                    source,
                )
            m = re.search(r"(?im)^(Agent-Class|Launcher-Agent-Class):\s*(\S+)", mf)
            if m:
                add_finding(
                    "Agent",
                    W_HIGH,
                    "Java agent jar (Agent-Class)",
                    f"{leaf} -> {m.group(2)}",
                    path,
                    source,
                )

        has_meta = False
        mod_id = None
        fj = get_zip_entry_text(zf, "fabric.mod.json")
        if fj:
            has_meta = True
            state["DetectedJarLoader"] = "Fabric"
            m = re.search(r'"id"\s*:\s*"([^"]+)"', fj)
            if m:
                mod_id = m.group(1)
        if not has_meta:
            for cand in (
                "META-INF/mods.toml",
                "META-INF/neoforge.mods.toml",
                "mcmod.info",
                "quilt.mod.json",
            ):
                t = get_zip_entry_text(zf, cand)
                if t:
                    has_meta = True
                    state["DetectedJarLoader"] = "Forge/NeoForge"
                    m = re.search(r'(?m)^\s*modId\s*=\s*"([^"]+)"', t)
                    if m:
                        mod_id = m.group(1)
                    else:
                        m = re.search(r'"modid"\s*:\s*"([^"]+)"', t)
                        if m:
                            mod_id = m.group(1)
                    break

        if mod_id:
            mh = find_brand_hits(mod_id)
            for h in mh:
                add_finding(
                    "Mod",
                    W_HIGH,
                    f"Cheat mod id: {h['Name']}",
                    f"{leaf} -> modId={mod_id}",
                    path,
                    source,
                )
            if not mh and not is_legit_mod_name(mod_id):
                add_finding(
                    "Mod", W_INFO, f"Unknown mod id: {mod_id}", leaf, path, source
                )
        elif not has_meta:
            add_finding(
                "Mod",
                W_MEDIUM,
                "Jar in mods folder has no mod metadata",
                f"{leaf} ({format_size(size)})",
                path,
                source,
            )

        checked = 0
        random_seen = 0
        for n in names:
            checked += 1
            if checked > 6000:
                break
            bh = find_brand_hits(n)
            for h in bh:
                add_finding(
                    "Mod",
                    W_HIGH,
                    f"Cheat package inside jar: {h['Name']}",
                    f"{leaf} -> {n}",
                    path,
                    source,
                )
                checked = 6001
                break
            if random_seen < 1 and n.endswith(".class"):
                seg = n[: -len(".class")].replace("\\", "/").split("/")[-1]
                if is_suspicious_token(seg):
                    random_seen += 1
                    add_finding(
                        "Mod",
                        W_LOW,
                        "Obfuscated class in jar",
                        f"{leaf} -> {n}",
                        path,
                        source,
                    )

        for n in names:
            if n.endswith(".jar") and not n.startswith("META-INF/jars/"):
                add_finding(
                    "Mod",
                    W_MEDIUM,
                    "Nested jar payload",
                    f"{leaf} -> {n}",
                    path,
                    source,
                )
    finally:
        try:
            zf.close()
        except Exception:
            pass


# ---------------------------------------------------------------- instance scan


_RE_MODS_HEADER = re.compile(r"\(FabricLoader/GameProvider\)\s*Loading (\d+) mods:")
_RE_LOADING_MODS = re.compile(r"Loading (\d+) mods:")
_RE_MOD_LINE = re.compile(r"^\s*-\s+(\S+)(?:\s+(.*))?$")
_RE_ENV_OVERRIDE = re.compile(
    r"Picked up (_JAVA_OPTIONS|JAVA_TOOL_OPTIONS|JDK_JAVA_OPTIONS):\s*(.+)"
)
_RE_JAVAAGENT = re.compile(r'(?i)-javaagent:([^\s"]+)')
_RE_SUSPICIOUS_ID = re.compile(r"[A-Za-z0-9_$]{6,24}[\\/][A-Za-z0-9_$]{6,24}")
_RE_ALLOWED_UNDER_LOG = re.compile(
    r"(?i)(exception|error).{0,80}\b(net\.minecraft\.|java\.|net\.fabricmc\.)"
)


def scan_instance(directory):
    if not os.path.isdir(directory):
        send_log(f"Instance path missing: {directory}", "warn")
        return

    send_log(f"-- Instance: {directory}")
    dir_name = os.path.basename(os.path.normpath(directory))

    logs = []
    latest = os.path.join(directory, "logs", "latest.log")
    if os.path.isfile(latest):
        logs.append(latest)
    log_dir = os.path.join(directory, "logs")
    if os.path.isdir(log_dir):
        for e in _list_files(log_dir, "*.log.gz")[:3]:
            logs.append(e.path)
    crash_dir = os.path.join(directory, "crash-reports")
    if os.path.isdir(crash_dir):
        for e in _list_files(crash_dir, "*.txt")[:4]:
            logs.append(e.path)

    mod_ids = []
    mod_count = 0
    loader = "Vanilla"
    seen_brand = {}

    for log in logs:
        check_cancelled()
        send_log(
            f"Parsing {os.path.basename(log)} ({format_size(_safe_size(log))})"
        )
        text = read_text_file(log)
        if text is None:
            continue

        m = _RE_MODS_HEADER.search(text)
        if m:
            loader = "Fabric"
            mod_count = int(m.group(1))
        if _RE_LOADING_MODS.search(text):
            in_list = False
            for line in re.split(r"\r?\n", text):
                if not in_list:
                    if _RE_LOADING_MODS.search(line):
                        in_list = True
                    continue
                mm = _RE_MOD_LINE.match(line)
                if mm:
                    mid = mm.group(1)
                    mod_ids.append(mid)
                    if not is_legit_mod_name(mid):
                        hits = find_brand_hits(mid)
                        for h in hits:
                            add_finding(
                                "Mod",
                                W_HIGH,
                                f"Loaded mod: {h['Name']}",
                                line.strip(),
                                log,
                                dir_name,
                            )
                        if not hits:
                            add_finding(
                                "Mod",
                                W_INFO,
                                f"Unrecognised mod id: {mid}",
                                clean_text(line),
                                log,
                                dir_name,
                            )
                elif line.strip() != "":
                    in_list = False
        if re.search(r"cpw\.mods|net\.neoforged|net\.minecraftforge", text):
            loader = "Forge/NeoForge"
        if re.search(r"org\.quiltmc", text):
            loader = "Quilt"
        if re.search(r"FabricLoader|fabric-loader|fabricmc", text):
            if loader == "Vanilla":
                loader = "Fabric"

        for m in re.finditer(r"Found mod file (\S+\.jar)", text):
            jar_name = m.group(1)
            for h in find_brand_hits(jar_name):
                add_finding(
                    "Mod",
                    W_HIGH,
                    f"Forge loaded mod: {h['Name']}",
                    m.group(0),
                    log,
                    dir_name,
                )

        seen = seen_brand
        for line in re.split(r"\r?\n", text):
            if len(line) < 4:
                continue

            m = _RE_ENV_OVERRIDE.search(line)
            if m:
                add_finding(
                    "Injection",
                    W_HIGH,
                    f"JVM env override: {m.group(1)}",
                    m.group(2),
                    log,
                    dir_name,
                )
            m = _RE_JAVAAGENT.search(line)
            if m:
                add_finding(
                    "Agent", W_HIGH, "javaagent on log line", line, log, dir_name
                )
            if "EnableDynamicAgentLoading" in line:
                add_finding(
                    "Agent",
                    W_MEDIUM,
                    "Dynamic agent loading enabled",
                    line,
                    log,
                    dir_name,
                )
            if "Premain-Class" in line:
                add_finding(
                    "Agent",
                    W_HIGH,
                    "Premain-Class referenced in log",
                    line,
                    log,
                    dir_name,
                )
            if "It's all close now, write to the chat" in line:
                add_finding(
                    "Log",
                    W_HIGH,
                    "ThunderHack UnHook panic message",
                    clean_text(line),
                    log,
                    dir_name,
                )

            # in-game chat is player text, not a sign of a cheat client
            if "[CHAT]" in line:
                continue

            for h in find_brand_hits(line):
                if h["Id"] in seen:
                    continue
                seen[h["Id"]] = True
                add_finding(
                    "Log",
                    W_HIGH,
                    f"Log mentions {h['Name']}",
                    clean_text(line),
                    log,
                    dir_name,
                )

            if _RE_ALLOWED_UNDER_LOG.search(line):
                continue
            for mm in _RE_SUSPICIOUS_ID.finditer(line):
                if is_suspicious_token(mm.group(0)):
                    if "__rnd" not in seen:
                        seen["__rnd"] = True
                        add_finding(
                            "Log",
                            W_LOW,
                            "Obfuscated identifier in log",
                            mm.group(0),
                            log,
                            dir_name,
                        )

    if not logs:
        send_log("No logs found in instance", "warn")

    mods_dir = os.path.join(directory, "mods")
    jars_now = 0
    if os.path.isdir(mods_dir):
        jars = _list_files(mods_dir, "*.jar")
        jars_now = len(jars)
        send_log(f"Scanning {jars_now} jar(s) in mods/")
        for jar in jars:
            check_cancelled()
            scan_jar_file(jar.path, dir_name, 1.0)
        if jars_now == 0:
            send_log("mods folder is empty")

    extra_ids = [
        i
        for i in mod_ids
        if not re.match(
            r"(?i)^(fabric|fabric-api|fabricloader|minecraft|java|quilt|quilted|forge|neoforge)$",
            i,
        )
    ]
    if jars_now == 0 and extra_ids:
        add_finding(
            "Mod",
            W_MEDIUM,
            "Logs list mods but mods folder is empty",
            "log listed: " + ", ".join(extra_ids[:8]),
            mods_dir,
            dir_name,
        )

    remap = os.path.join(directory, ".fabric", "remappedJars")
    if os.path.isdir(remap):
        remap_jars = _walk_files(remap, ".jar")
        if remap_jars:
            send_log(f"Fabric remap cache: {len(remap_jars)} jar(s)")
        for rj in remap_jars:
            name = os.path.basename(rj)
            full = os.path.join(remap, os.path.relpath(rj, remap))
            hits = find_brand_hits(name)
            for h in hits:
                add_finding(
                    "Mod",
                    W_HIGH,
                    f"Fabric remap cache: {h['Name']}",
                    full,
                    full,
                    dir_name,
                )
            if not hits and is_suspicious_token(os.path.splitext(name)[0]):
                add_finding(
                    "Mod",
                    W_LOW,
                    "Obfuscated jar in Fabric remap cache",
                    full,
                    full,
                    dir_name,
                )

    for jar in _list_files(directory, "*.jar"):
        add_finding(
            "Mod",
            W_LOW,
            "Loose jar in game directory",
            jar.name,
            jar.path,
            dir_name,
        )
        scan_jar_file(jar.path, dir_name, 1.0)

    scan_resource_packs(directory, dir_name)

    for c in CheatConfigDirs:
        p = os.path.join(directory, c["Dir"])
        if os.path.exists(p):
            add_finding(
                "Config",
                W_HIGH,
                f"Cheat config folder: {c['Name']}",
                p,
                p,
                dir_name,
            )

    for d in _list_subdirs(directory):
        if re.match(r"(?i)^xaero[a-z0-9_]*backup\d{4,}$", d.name):
            # Real Xaero backups contain a backup/ folder or *.best waypoint data.
            looks_real = False
            try:
                with os.scandir(d.path) as it:
                    for entry in it:
                        if entry.name.lower().endswith(".best") or (
                            entry.is_dir(follow_symlinks=False)
                            and entry.name.lower() == "backup"
                        ):
                            looks_real = True
                            break
            except OSError:
                pass
            if looks_real:
                continue
            add_finding(
                "Config",
                W_HIGH,
                "Disguised cheat config (ThunderHack UnHook)",
                f"renamed to look like a Xaero backup: {d.name}",
                d.path,
                dir_name,
            )

    # version json
    ver_dir = os.path.join(directory, "versions")
    version_jsons = []
    if os.path.isdir(ver_dir):
        try:
            for entry in os.scandir(ver_dir):
                if entry.is_dir(follow_symlinks=False):
                    for e in _list_files(entry.path, "*.json"):
                        version_jsons.append(e.path)
                elif entry.is_file(follow_symlinks=False) and entry.name.lower().endswith(
                    ".json"
                ):
                    version_jsons.append(entry.path)
        except OSError:
            pass
    self_name = os.path.basename(os.path.normpath(directory))
    self_json = os.path.join(directory, f"{self_name}.json")
    if os.path.isfile(self_json):
        version_jsons.append(self_json)

    for vj in version_jsons:
        check_cancelled()
        try:
            with open(vj, "r", encoding="utf-8", errors="replace") as f:
                data = json.load(f)
        except (OSError, ValueError):
            continue
        if not isinstance(data, dict):
            continue
        jvm = []
        arguments = data.get("arguments")
        if isinstance(arguments, dict) and isinstance(arguments.get("jvm"), list):
            jvm = [x for x in arguments["jvm"] if isinstance(x, str)]

        for arg in jvm:
            m = re.search(r"-javaagent:?(.+)", arg)
            if m:
                add_finding(
                    "Agent",
                    W_HIGH,
                    "javaagent in version JSON",
                    arg,
                    vj,
                    dir_name,
                )
            if re.search(r"EnableDynamicAgentLoading|instrument", arg):
                add_finding(
                    "Agent",
                    W_MEDIUM,
                    "Instrumentation flag in version JSON",
                    arg,
                    vj,
                    dir_name,
                )
            for h in find_brand_hits(arg):
                add_finding(
                    "Agent",
                    W_HIGH,
                    f"JVM arg references {h['Name']}",
                    arg,
                    vj,
                    dir_name,
                )
        libs = data.get("libraries")
        if isinstance(libs, list):
            for lib in libs:
                if not isinstance(lib, dict):
                    continue
                ln = lib.get("name")
                if not isinstance(ln, str) or not ln:
                    continue
                for h in find_brand_hits(ln):
                    add_finding(
                        "Mod",
                        W_HIGH,
                        f"Version JSON library: {h['Name']}",
                        ln,
                        vj,
                        dir_name,
                    )

    lib_dir = os.path.join(directory, "libraries")
    if os.path.isdir(lib_dir):
        for lj in _walk_files(lib_dir, ".jar"):
            check_cancelled()
            for h in find_brand_hits(os.path.basename(lj)):
                add_finding(
                    "Mod",
                    W_HIGH,
                    f"Library folder contains {h['Name']}",
                    lj,
                    lj,
                    dir_name,
                )

    # JVM fatal error dumps (hs_err_pid*.log)
    hs_files = []
    for scan_dir in (directory, os.path.join(directory, "logs")):
        if os.path.isdir(scan_dir):
            for e in _list_files(scan_dir, "hs_err_pid*.log")[:3]:
                hs_files.append(e)

    for hs in hs_files:
        check_cancelled()
        ht = read_text_file(hs.path, 4000000)
        if ht is None:
            continue
        prob = ""
        m = re.search(r"(?m)^#\s+Problematic frame:\s*(.+)$", ht)
        if m:
            prob = m.group(1).strip()
        add_finding(
            "Crash",
            W_INFO,
            f"JVM fatal error dump: {hs.name}",
            clean_text("problematic frame: " + prob, 200),
            hs.path,
            dir_name,
        )

        hs_seen = {}
        dll_seen = 0
        for line in re.split(r"\r?\n", ht):
            if len(line) < 6:
                continue

            # Linux shared objects named in the crash dump
            for mm in re.finditer(r'(?i)(/[^"\s]+\.so(?:\.[0-9]+)*)', line):
                dll = mm.group(1)
                leaf = os.path.basename(dll)
                skip = False
                if AllowedDllRx.search(leaf):
                    skip = True
                if AllowedModulePathRx.search(dll):
                    skip = True
                if dll.startswith(("/usr/", "/lib/", "/lib64/", "/nix/store/", "/snap/")):
                    skip = True
                if not skip:
                    dll_seen += 1
                    if dll_seen <= 6:
                        add_finding(
                            "Module",
                            W_INFO,
                            f"Suspicious module in crash dump: {leaf}",
                            dll,
                            dll,
                            "hs_err",
                        )

            if not re.search(
                r"^\s+at |^\s*#|function:|libjvm|\.jar!|\.jar:", line
            ):
                continue
            for h in find_brand_hits(line):
                if h["Id"] in hs_seen:
                    continue
                hs_seen[h["Id"]] = True
                add_finding(
                    "Crash",
                    W_HIGH,
                    f"Crash dump mentions {h['Name']}",
                    clean_text(line, 180),
                    hs.path,
                    dir_name,
                )
        if hs_seen:
            send_log(f"Crash dump {hs.name}: {len(hs_seen)} signature hit(s)")

    if loader == "Vanilla" and state.get("DetectedJarLoader"):
        loader = state["DetectedJarLoader"]
    summary = f"Loader: {loader}"
    if mods_dir:
        summary += "; mods: " + str(len(_list_files(mods_dir, "*.jar")))
    if mod_count > 0:
        summary += f"; loader reported {mod_count} mods"
    add_finding("Info", W_INFO, "Instance profile", summary, directory, dir_name)
    send_log(summary)
