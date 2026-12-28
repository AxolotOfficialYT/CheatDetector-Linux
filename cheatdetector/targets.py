"""Launcher, instance and running-process discovery on Linux."""

import os
import re

from .common import state  # noqa: F401  (kept for parity with other modules)


def _home():
    return os.path.expanduser("~")


def get_mc_launchers():
    home = _home()
    xdg_data = os.environ.get("XDG_DATA_HOME") or os.path.join(home, ".local", "share")
    flatpak = os.path.join(home, ".var", "app")
    candidates = [
        ("vanilla", "Minecraft Launcher (~/.minecraft)", os.path.join(home, ".minecraft")),
        ("prism", "PrismLauncher", os.path.join(xdg_data, "PrismLauncher", "instances")),
        (
            "prism",
            "PrismLauncher (Flatpak)",
            os.path.join(flatpak, "org.prismlauncher.PrismLauncher", "data", "PrismLauncher", "instances"),
        ),
        ("multimc", "MultiMC", os.path.join(xdg_data, "MultiMC", "instances")),
        ("curseforge", "CurseForge", os.path.join(home, "curseforge", "minecraft", "Instances")),
        (
            "modrinth",
            "Modrinth App",
            os.path.join(xdg_data, "com.modrinth.theseus", "profiles"),
        ),
        ("gdlauncher", "GDLauncher", os.path.join(xdg_data, "gdlauncher_next", "instances")),
        ("atlauncher", "ATLauncher", os.path.join(xdg_data, "ATLauncher", "instances")),
        ("technic", "Technic", os.path.join(home, ".technic", "modpacks")),
        ("lunar", "Lunar Client", os.path.join(home, ".lunarclient")),
    ]
    out = []
    seen = set()
    for ident, label, root in candidates:
        if root and os.path.isdir(root):
            key = (ident, os.path.realpath(root))
            if key in seen:
                continue
            seen.add(key)
            out.append({"Id": ident, "Label": label, "Root": root})
    out.append({"Id": "custom", "Label": "Custom folder...", "Root": ""})
    return out


def _list_dirs(path):
    try:
        with os.scandir(path) as it:
            return sorted(
                (e.name, e.path) for e in it if e.is_dir(follow_symlinks=False)
            )
    except OSError:
        return []


def get_mc_instances(launcher_id):
    home = _home()
    out = []
    seen = set()

    def add_instance(name, directory, launcher):
        if not directory or not os.path.isdir(directory):
            return
        key = os.path.normpath(directory).lower()
        if key in seen:
            return
        seen.add(key)
        out.append({"Name": name, "Path": directory, "Launcher": launcher})

    if launcher_id == "vanilla":
        mc = os.path.join(home, ".minecraft")
        add_instance("default", mc, "vanilla")
        for name, path in _list_dirs(os.path.join(mc, "versions")):
            if os.path.isdir(os.path.join(path, "mods")) or os.path.isdir(
                os.path.join(path, "logs")
            ):
                add_instance(name, path, "vanilla")
        return out

    launcher = next((x for x in get_mc_launchers() if x["Id"] == launcher_id), None)
    if not launcher:
        return out
    root = launcher["Root"]
    if not root or not os.path.isdir(root):
        return out

    if launcher_id == "curseforge":
        for name, path in _list_dirs(root):
            add_instance(name, path, "curseforge")
        legacy = os.path.join(home, "Documents", "Curse", "Minecraft", "Instances")
        if os.path.isdir(legacy):
            for name, path in _list_dirs(legacy):
                add_instance(name, path, "curseforge")
        return out

    if launcher_id == "lunar":
        for name, path in _list_dirs(os.path.join(root, "offline")):
            add_instance(name, path, "lunar")
        return out

    for name, path in _list_dirs(root):
        # Prism/MultiMC/ATLauncher keep the game dir one level down.
        found = False
        for sub in ("minecraft", ".minecraft"):
            p = os.path.join(path, sub)
            if os.path.isdir(p):
                add_instance(name, p, launcher_id)
                found = True
                break
        if found:
            continue
        if os.path.isdir(os.path.join(path, "mods")) or os.path.isdir(
            os.path.join(path, "logs")
        ):
            add_instance(name, path, launcher_id)
    return out


_RE_GAMEDIR = re.compile(r'--gameDir\s+"?([^"]+)"?')
_RE_LIBPATH = re.compile(r'-Djava\.library\.path=["]?([^";]+)')
_RE_NATIVES = re.compile(r"^(.*)[\\/]natives$")
_RE_VERSION = re.compile(r'--version\s+"?([^"]+)"?')
_RE_MINECRAFT_JAR = re.compile(r"minecraft-([\w.\-]+)-client\.jar")
_RE_FML_VER = re.compile(r'--fml\.(?:mcVersion|forgeVersion)\s+"?([^"]+)"?')


def _flag_value(tokens, flag):
    for i, tok in enumerate(tokens[:-1]):
        if tok == flag:
            return tokens[i + 1].strip()
    return None


def _parse_process(pid, argv):
    cmd = " ".join(_quote_arg(a) for a in argv)
    tokens = argv[1:]

    game_dir = _flag_value(tokens, "--gameDir")
    if not game_dir:
        m = _RE_LIBPATH.search(" ".join(tokens))
        if m:
            lp = m.group(1).strip()
            mm = _RE_NATIVES.match(lp)
            if mm:
                game_dir = mm.group(1)
    if not game_dir:
        # Prism/MultiMC style: -Djava.library.path=/path/instance/natives
        for tok in tokens:
            if tok.startswith("-Djava.library.path="):
                lp = tok.split("=", 1)[1].strip('"')
                mm = _RE_NATIVES.match(lp)
                if mm:
                    game_dir = mm.group(1)
                break
    if not game_dir:
        m = _RE_GAMEDIR.search(cmd)
        if m:
            game_dir = m.group(1).strip()

    if game_dir and os.path.isdir(os.path.join(game_dir, "minecraft")):
        game_dir = os.path.join(game_dir, "minecraft")
    elif game_dir:
        game_dir = game_dir.strip('"')

    version = _flag_value(tokens, "--version")
    if not version:
        m = _RE_VERSION.search(cmd)
        if m:
            version = m.group(1).strip()
    if not version:
        m = _RE_MINECRAFT_JAR.search(cmd)
        if m:
            version = m.group(1)
    if not version:
        version = _flag_value(tokens, "--fml.mcVersion") or _flag_value(
            tokens, "--fml.forgeVersion"
        )
    if not version:
        m = _RE_FML_VER.search(cmd)
        if m:
            version = m.group(1).strip()

    loader = "Vanilla"
    if re.search(r"net\.fabricmc\.loader|fabric-loader|\bQuiltLoader\b", cmd, re.IGNORECASE):
        loader = "Fabric"
    if re.search(r"cpw\.mods|net\.neoforged|net\.minecraftforge", cmd):
        loader = "Forge/NeoForge"
    elif re.search(r"org\.quiltmc", cmd):
        loader = "Quilt"

    shown = version or "unknown"
    return {
        "Pid": pid,
        "Name": "java",
        "Command": cmd,
        "GameDir": game_dir,
        "Version": shown,
        "Loader": loader,
        "Title": f"PID {pid} - {shown} - {loader}",
    }


def _quote_arg(a):
    if not a or any(c.isspace() for c in a):
        return '"' + a.replace('"', '\\"') + '"'
    return a


def _read_argv(pid):
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            data = f.read()
    except OSError:
        return None
    if not data:
        return None
    parts = data.split(b"\x00")
    if parts and parts[-1] == b"":
        parts = parts[:-1]
    return [p.decode("utf-8", errors="replace") for p in parts]


def get_mc_processes():
    out = []
    try:
        entries = os.listdir("/proc")
    except OSError:
        return out
    for entry in entries:
        if not entry.isdigit():
            continue
        pid = int(entry)
        argv = _read_argv(pid)
        if not argv:
            continue
        exe = os.path.basename(argv[0])
        if exe not in ("java", "javaw"):
            # java may be started via a wrapper path; check /proc/pid/exe too
            try:
                link = os.path.basename(os.readlink(f"/proc/{pid}/exe"))
            except OSError:
                link = ""
            if link not in ("java", "javaw"):
                continue
        cmd = " ".join(argv)
        # Only real Minecraft JVMs: require a Minecraft/Bukkit marker in the cmdline.
        if not re.search(
            r"minecraft|net\.fabricmc|fabric-loader|net\.minecraftforge|cpw\.mods|"
            r"net\.neoforged|org\.quiltmc|--gameDir|--assetsDir|--assetIndex",
            cmd,
            re.IGNORECASE,
        ):
            continue
        try:
            out.append(_parse_process(pid, argv))
        except Exception:
            continue
    out.sort(key=lambda p: p["Pid"])
    return out
