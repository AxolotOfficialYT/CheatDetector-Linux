"""Signature database, findings bus and shared helpers for CheatDetector (Linux)."""

import gzip
import hashlib
import json
import math
import os
import re
import time
import zipfile
from urllib.parse import quote, unquote

# ---------------------------------------------------------------- signature DB

_BRAND_TABLE = [
    ("wurst", r"wurst", "Wurst Client", "Cheat client", 95, ["wurstclient", "wurst"]),
    ("meteor", r"meteor[-\s]?client|meteordevelopment[./]meteorclient", "Meteor Client", "Cheat client", 95, ["meteorclient"]),
    ("liquidbounce", r"liquidbounce|ccbluex", "LiquidBounce", "Cheat client", 95, ["liquidbounce", "ccbluex"]),
    ("baritone", r"cabaletta|baritone", "Baritone (pathing bot)", "Pathing bot", 45, ["baritone", "cabaletta"]),
    ("aristois", r"aristois", "Aristois", "Cheat client", 95, ["aristois"]),
    ("impact", r"impactclient|impact[-\s]client", "Impact", "Cheat client", 90, ["impactclient"]),
    ("sigma", r"sigmaclient|sigma[-\s]client|sigma-java", "Sigma", "Cheat client", 90, ["sigmaclient"]),
    ("future", r"futureclient|future[-\s]client", "Future", "Cheat client", 90, ["futureclient"]),
    ("kami", r"kamiblue|zeroeightysix|\bkami\b", "KAMI Blue", "Cheat client", 85, ["kamiblue", "zeroeightysix"]),
    ("ares", r"aresclient|ares[-\s]client", "Ares", "Cheat client", 85, ["aresclient"]),
    ("rusherhack", r"rusherhack", "RusherHack", "Cheat client", 95, ["rusherhack"]),
    ("konas", r"\bkonas\b", "Konas", "Cheat client", 90, ["konas"]),
    ("astolfo", r"astolfo", "Astolfo", "Cheat client", 90, ["astolfo"]),
    ("novo", r"novoclient|novo[-\s]client", "Novo", "Cheat client", 85, ["novoclient"]),
    ("raven", r"ravenclient|raven[-\s]client|ravenbs", "Raven BS", "Cheat client", 85, ["ravenclient", "ravenbs"]),
    ("pandora", r"pandoraclient", "Pandora", "Cheat client", 85, ["pandoraclient"]),
    ("prodigy", r"prodigyclient", "Prodigy", "Cheat client", 85, ["prodigyclient"]),
    ("tenacity", r"tenacityclient|tenacity[-\s]client", "Tenacity", "Cheat client", 85, ["tenacityclient"]),
    ("doomsday", r"doomsday", "Doomsday", "Cheat client", 95, ["doomsday"]),
    ("moon", r"moonclient|moon[-\s]client", "Moon", "Cheat client", 80, ["moonclient"]),
    ("lambda", r"lambdaclient|lambda[-\s]client", "Lambda", "Cheat client", 85, ["lambdaclient"]),
    ("seppuku", r"seppuku", "Seppuku", "Cheat client", 85, ["seppuku"]),
    ("phobos", r"phobos", "Phobos", "Cheat client", 80, ["phobos"]),
    ("bleachhack", r"bleachhack", "BleachHack", "Cheat client", 85, ["bleachhack"]),
    ("entropy", r"entropyclient|entropy[-\s]client", "Entropy", "Cheat client", 85, ["entropyclient"]),
    ("vape", r"vape\.gg|vapeclient|vape[-\s]client", "Vape", "Cheat client", 95, ["vapeclient", "vape.gg"]),
    ("thunderhack", r"thunderhack|thunder\.hack", "ThunderHack", "Cheat client", 90, ["thunderhack"]),
    ("catlean", r"catlean", "CatLean", "Cheat client", 90, ["catlean"]),
    ("ventura", r"venturaclient|ventura[-\s]client|ventura\.wtf", "Ventura", "Cheat client", 90, ["venturaclient"]),
    ("grimclient", r"grimclient|grim[-\s]client", "Grim Client", "Cheat client", 85, ["grimclient"]),
]

CheatBrands = [
    {
        "Id": b[0],
        "Rx": b[1],
        "RxC": re.compile(b[1], re.IGNORECASE),
        "Name": b[2],
        "Cat": b[3],
        "W": b[4],
        "Mem": b[5],
    }
    for b in _BRAND_TABLE
]

# Config / data folders that only cheat clients create inside a game directory.
CheatConfigDirs = [
    {"Name": "wurst", "Dir": "wurst", "W": 90},
    {"Name": ".wurst", "Dir": ".wurst", "W": 90},
    {"Name": "meteor-client", "Dir": "meteor-client", "W": 90},
    {"Name": ".meteor", "Dir": ".meteor", "W": 90},
    {"Name": "liquidbounce", "Dir": "liquidbounce", "W": 90},
    {"Name": "baritone", "Dir": "baritone", "W": 40},
    {"Name": "aristois", "Dir": "aristois", "W": 90},
    {"Name": ".impact", "Dir": ".impact", "W": 90},
    {"Name": "sigma", "Dir": "sigma", "W": 85},
    {"Name": "rusherhack", "Dir": "rusherhack", "W": 90},
    {"Name": "konas", "Dir": "konas", "W": 85},
    {"Name": "astolfo", "Dir": "astolfo", "W": 85},
    {"Name": "kami", "Dir": "kami", "W": 80},
    {"Name": "ares", "Dir": "ares", "W": 80},
    {"Name": "raven", "Dir": "raven", "W": 80},
    {"Name": "novo", "Dir": "novo", "W": 80},
    {"Name": "tenacity", "Dir": "tenacity", "W": 80},
    {"Name": "pandora", "Dir": "pandora", "W": 80},
    {"Name": "prodigy", "Dir": "prodigy", "W": 80},
    {"Name": "seppuku", "Dir": "seppuku", "W": 80},
    {"Name": "phobos", "Dir": "phobos", "W": 75},
    {"Name": "doomsday", "Dir": "doomsday", "W": 90},
    {"Name": "thunderhack", "Dir": "thunderhack", "W": 90},
    {"Name": "catlean", "Dir": "catlean", "W": 90},
    {"Name": "ventura", "Dir": "ventura", "W": 85},
    {"Name": "grim", "Dir": "grim", "W": 80},
]

# Real mod ids. Anything in mods/ that is not here and carries no mod metadata
# is treated as suspicious.
LegitModRx = re.compile(
    r"^(fabric|fabric-api|fabricloader|forge|neoforge|quilt|quilted|minecraft|mc[a-z]*|"
    r"mod[a-z]*|lib[a-z]*|api[a-z]*|optifine|sodium|sodium-extra|iris|oculus|rubidium|"
    r"embeddium|lithium|krypton|indium|ferritecore|cloth-config|architectury|"
    r"reach-entity-attributes|fabric-api-base|fabric-loader|rei|roughlyenoughitems|jei|"
    r"xaeros?[a-z]*|journeymap|appleskin|patchouli|curios|trinkets|geckolib|creativecore|"
    r"placebo|iceberg|puzzles-lib|yacl|modmenu|modernfix|immediatelyfast|entityculling|"
    r"c2me|noisium|badoptimizations|distanthorizons|waystones|balm|bookshelf|collective|"
    r"configured|corpse|darkmodeeverywhere|fallingleaves|ftb[a-z-]*|libraryferret|cofh[a-z]*|"
    r"tconstruct|mantle|create|flywheel|epicfight|alexsmobs|citadel|terrablender|biomesoplenty|"
    r"byg|oh-the-biomes|twilightforest|aether|farmersdelight|sereneseasons|sophisticated[a-z]*|"
    r"storagedrawers|jade|wthit|hwyla|invtweaks|emi|emi[a-z]*|continuity|indium|"
    r"lambdabettergrass|lambda[a-z]*|fabric-language-kotlin|kotlinforforge|owo-lib|trinkets|"
    r"malilib|litematica|seedcrackerx|voicechat|distanthorizons|sodium|iris|ferritecore|"
    r"fzzy[a-z]*|satin|smoothboot|starlight|lazydfu|ferrite|memoryleakfix|debugify|"
    r"fabric-rendering[a-z-]*|fabric-[a-z-]+|minecraft-[a-z-]+|forge-[a-z-]+|neoforge-[a-z-]+)$",
    re.IGNORECASE,
)

# Shared libraries that legitimately live inside a Linux game process.
AllowedDllRx = re.compile(
    r"^(libjvm|libjava|libzip|libnet|libnio|libmanagement|libinstrument|libverify|libjsig|"
    r"libattach|libdt_socket|libdt_shmem|libjawt|libawt.*|libfontmanager|liblcms|"
    r"libfreetype|libharfbuzz|libprism.*|libjavafx[a-z0-9_]*|libjimage|libjli|libjpackage|"
    r"libextnet|librmi|libunpack|libj2pcsc|libj2gss|libjaccess.*|libjna[0-9]*|liblwjgl.*|"
    r"libjemalloc|libopenal.*|libSDL[23]?.*|libspirv.*|libshaderc.*|libglfw.*|libtracy.*|"
    r"libzstd|libstdc\+\+|libgcc_s|libc|libm|libdl|librt|libpthread|libresolv|ld-linux.*|"
    r"libnvidia.*|libcuda.*|libGL.*|libEGL.*|libGLES.*|libGLX.*|libOpenGL.*|libvulkan.*|"
    r"libdrm.*|libgallium.*|libLLVM.*|libamd.*|libvdpau.*|libva.*|libX11.*|libxcb.*|"
    r"libwayland.*|libasound.*|libpulse.*|libpipewire.*|libdbus.*|libgio.*|libglib.*|"
    r"libgobject.*|libgtk.*|libgdk.*|libpango.*|libcairo.*|libfontconfig.*|libexpat.*|"
    r"libz|libxkbcommon.*|libudev.*|libsystemd.*|libcap.*|libgcrypt.*|libgnutls.*|"
    r"libssl.*|libcrypto.*|libcurl.*|libsodium.*|libjpeg.*|libpng.*|libwebp.*|libtiff.*|"
    r"libgif.*|libfribidi.*|libthai.*|libdatrie.*|libgraphite.*|libavcodec.*|libavformat.*|"
    r"libavutil.*|libswscale.*|libswresample.*|libopus.*|libvorbis.*|libogg.*|libflac.*|"
    r"libmpg123.*|libsndfile.*|libjack.*|libcanberra.*|libgdk_pixbuf.*|libatk.*|libatspi.*|"
    r"libepoxy.*|libgirepository.*|libmount.*|libblkid.*|libselinux.*|libpcre2?.*|libffi.*|"
    r"liblzma.*|libbz2.*|liblz4.*|libgpg-error.*|libunistring.*|libidn2.*|libnghttp2.*|"
    r"libssh.*|libpsl.*|libbrotli.*|libicu.*|libxml2.*|libsqlite.*|libgssapi.*|libkrb5.*|"
    r"libk5crypto.*|libcom_err.*|libkeyutils.*|libldap.*|libsasl.*|libtasn1.*|libnettle.*|"
    r"libhogweed.*|libp11-kit.*|libseccomp.*|libaudit.*|libxau.*|libxdmcp.*|libbsd.*|"
    r"libmd.*|libxext.*|libxrender.*|libxi.*|libxrandr.*|libxfixes.*|libxcursor.*|"
    r"libxinerama.*|libxxf86vm.*|libxtst.*|libmirclient.*|libgmp.*|libgnutls.*|libtasn1.*|"
    r"libzstd.*|libnss.*|libnspr.*|libsoftokn.*|libnss3.*|libsmime3.*|libplc4.*|libplds4.*|"
    r"libasound.*)\.so(\.[0-9]+)*$",
    re.IGNORECASE,
)

# Native libraries legitimately extracted to temp by Minecraft mods/runtimes
# (DistantHorizons sqlite/zstd/codec libs, etc.). Matched on basename only.
ModNativeRx = re.compile(
    r"^(lib)?(lame4j|opus4j|rnnoise4j|speex4j|zstd-jni[a-z0-9_.-]*|sqlite[a-z0-9_.-]*|sqlitejdbc)"
    r"[a-z0-9_.-]*\.so(\.[0-9]+)*$",
    re.IGNORECASE,
)

# Paths that are normal places for a game process to load native libraries from.
AllowedModulePathRx = re.compile(
    r"(?i)/usr/lib/jvm/|/usr/lib/x86_64-linux-gnu/|/usr/lib/aarch64-linux-gnu/|"
    r"/usr/lib/i386-linux-gnu/|/usr/lib64/|/lib/x86_64-linux-gnu/|/lib/aarch64-linux-gnu/|"
    r"/lib64/|/usr/lib/|/lib/|/usr/share/|/nix/store/|/snap/|/var/lib/flatpak/|"
    r"lwjgl|net\.minecraft|/natives/|/versions/|/runtime/|/jdk|/jre|"
    r"/dev/dri/|/usr/local/lib/",
)

# Classloaders that are normal in a Minecraft JVM.
LoaderAllowRx = re.compile(
    r"<boot|ClassLoaders\$(App|Platform)ClassLoader|^jdk\.|^sun\.|^com\.sun\.|^java\.|"
    r"Knot|Launch|FML|ModLauncher|TransformingClassLoader|DelegatingClassLoader|"
    r"URLClassLoader|SecureClassLoader|BuiltinClassLoader|fabric|quilt|forge|neoforged|"
    r"Mixin|^net\.minecraft|cpw\.mods|org\.spongepowered",
    re.IGNORECASE,
)

BenignExeRx = re.compile(
    r"^(bash|sh|zsh|fish|dash|python[0-9.]*|python|node|npm|npx|java|javac|jcmd|jstack|jps|"
    r"firefox|firefox-bin|chromium|chromium-browser|chrome|google-chrome|brave|vivaldi|"
    r"opera|steam|steamwebhelper|discord|spotify|code|codium|sublime_text|gedit|kate|"
    r"vim|nvim|nano|xdg-open|nautilus|dolphin|thunar|konsole|gnome-terminal|kitty|alacritty|"
    r"apt|apt-get|dpkg|pacman|dnf|yum|flatpak|snap|pip|pip3|curl|wget|git|make|cmake|gcc|"
    r"g\+\+|cargo|rustc|unzip|tar|gzip|less|cat|ls|cp|mv|rm|mkdir|chmod|chown|sudo|su|"
    r"systemctl|journalctl|dmesg|ps|top|htop|kill|killall|pkill|mount|umount|lsblk|"
    r"openscad|orca-slicer|OrcaSlicer|prusa-slicer|freecad|blender|gimp|inkscape|vlc|"
    r"obs|obs-studio|telegram|signal|slack|zoom|skype|thunderbird|libreoffice|soffice)$",
    re.IGNORECASE,
)

# ---------------------------------------------------------------- state / bus


def _new_state():
    return {
        "BusPath": None,
        "Findings": [],
        "Admin": False,
        "StartedAt": time.time(),
        "Seen": {},
        "DetectedJarLoader": None,
        "Cancelled": False,
        "CancelEvent": None,
    }


state = _new_state()


class ScanCancelled(Exception):
    pass


def reset_state(bus_path=None, admin=False, cancel_event=None):
    s = _new_state()
    s["BusPath"] = bus_path
    s["Admin"] = admin
    s["CancelEvent"] = cancel_event
    state.clear()
    state.update(s)


def check_cancelled():
    ev = state.get("CancelEvent")
    if ev is not None and ev.is_set():
        state["Cancelled"] = True
        raise ScanCancelled()


def _bus_line(fname, line):
    bus = state.get("BusPath")
    if not bus:
        return
    try:
        with open(os.path.join(bus, fname), "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass


def send_log(text, level="info"):
    if isinstance(text, Exception):
        text = str(text)
    text = str(text)
    if not state.get("BusPath"):
        if level in ("error", "warn"):
            print(f"[{level.upper()}] {text}")
        return
    _bus_line("run.log", f"[{level.upper()}] {text}")


def send_finding(finding):
    if not state.get("BusPath"):
        return
    _bus_line("findings.jsonl", json.dumps(finding, separators=(",", ":"), ensure_ascii=False))


# Rating tiers:
#   Critical - evidence inside the live process (agents, modules, heap, jcmd)
#   High     - cheat artefacts in the selected version's files / deleted from it
#   Medium   - deleted cheat artefacts elsewhere, structural suspicions in-version
#   Low      - cheat artefacts outside the selected version
#   Info     - context, weak heuristics and everything else
W_CRITICAL = 90
W_HIGH = 70
W_MEDIUM = 45
W_LOW = 20
W_INFO = 8

_PROCESS_SOURCES = {
    "cmdline",
    "classpath",
    "env",
    "modules",
    "memory",
    "jcmd/cmdline",
    "jcmd/classloader",
    "jcmd/threads",
    "jcmd/histogram",
}


def severity_from_weight(weight):
    weight = int(weight)
    if weight >= 85:
        return "Critical"
    if weight >= 60:
        return "High"
    if weight >= 30:
        return "Medium"
    if weight >= 15:
        return "Low"
    return "Info"


def clean_text(text, max_len=300):
    if not text:
        return ""
    t = re.sub(r"\s+", " ", str(text)).strip()
    if len(t) > max_len:
        t = t[:max_len] + "..."
    return t


def add_finding(category, weight, title, evidence="", path="", source=""):
    seen = state.get("Seen")
    if seen is None:
        seen = {}
        state["Seen"] = seen
    key = f"{category}|{title}|{path}"
    if key in seen:
        return
    seen[key] = True
    weight = int(weight)
    if weight > 0 and source in _PROCESS_SOURCES:
        weight = max(W_CRITICAL, weight)
    f = {
        "Time": time.strftime("%H:%M:%S"),
        "Severity": severity_from_weight(weight),
        "Weight": weight,
        "Category": category,
        "Title": title,
        "Evidence": clean_text(evidence),
        "Path": path,
        "Source": source,
    }
    state["Findings"].append(f)
    send_finding(f)


# ---------------------------------------------------------------- heuristics


def find_brand_hits(text):
    if not text or not str(text).strip():
        return []
    out = []
    s = str(text)
    for b in CheatBrands:
        if b["RxC"].search(s):
            out.append(b)
    return out


def shannon_entropy(text):
    if not text:
        return 0
    counts = {}
    for c in text:
        counts[c] = counts.get(c, 0) + 1
    length = float(len(text))
    e = 0.0
    for v in counts.values():
        p = v / length
        e -= p * math.log2(p)
    return round(e, 3)


_RE_SPLIT_PATH = re.compile(r"[./\\]")
_RE_ALNUM = re.compile(r"^[A-Za-z0-9_]+$")
_RE_HTTPSERVER = re.compile(r"^[A-Z]{2,}[A-Z][a-z]+$")
_RE_CLASSNAME = re.compile(r"^[A-Z][a-z]+[A-Z][a-z]+$")
_RE_LOWER = re.compile(r"^[a-z0-9_]+$")
_RE_CAMEL_SEG = re.compile(r"[A-Z]+(?=[A-Z][a-z]|\d|$)|[A-Z]?[a-z]+|\d+")
_VOWEL_CHARS = set("aeiou")
_SOFT_VOWEL_CHARS = set("aeiouy")


def _part_is_suspicious(part):
    if len(part) < 6 or len(part) > 40:
        return False
    if not _RE_ALNUM.match(part):
        return False
    if _RE_HTTPSERVER.match(part) or _RE_CLASSNAME.match(part) or _RE_LOWER.match(part):
        return False
    letters = sum(1 for c in part if c.isalpha())
    upper = sum(1 for c in part if c.isupper())
    lower = sum(1 for c in part if c.islower())
    if letters < 5 or upper < 2 or lower == 0:
        return False
    digits = any(c.isdigit() for c in part)
    segs = [(m.group(0), m.start(), m.end()) for m in _RE_CAMEL_SEG.finditer(part)]
    # Alternating two-letter chunks such as AbCdEf look generated.
    if len(part) <= 10 and len(segs) >= 3 and all(len(s) <= 2 for s, _, _ in segs):
        return True
    plain_letters = 0
    plain_vowels = 0
    for seg, start, end in segs:
        if seg.isdigit():
            continue
        if len(seg) == 1:
            adjacent_digit = (start > 0 and part[start - 1].isdigit()) or (
                end < len(part) and part[end].isdigit()
            )
            if seg.isalpha():
                plain_letters += 1
                if seg.lower() in _VOWEL_CHARS:
                    plain_vowels += 1
            if not adjacent_digit and start != 0 and len(part) <= 8 and len(segs) <= 3:
                return True
            continue
        if seg.isupper():
            continue
        low = seg.lower()
        run = max_cons = 0
        for ch in low:
            if ch in _SOFT_VOWEL_CHARS:
                run = 0
            else:
                run += 1
                max_cons = max(max_cons, run)
        if max_cons >= 6:
            return True
        run = max_vowels = 0
        for ch in low:
            if ch in _VOWEL_CHARS:
                run += 1
                max_vowels = max(max_vowels, run)
            else:
                run = 0
        if max_vowels >= 3 and not low.startswith("queue"):
            return True
        vowels = sum(1 for ch in low if ch in _VOWEL_CHARS)
        soft_vowels = sum(1 for ch in low if ch in _SOFT_VOWEL_CHARS)
        plain_letters += len(low)
        plain_vowels += vowels
        if len(low) >= 5 and soft_vowels == 0:
            return True
    if not digits and plain_letters >= 5 and plain_vowels <= 1:
        return True
    return False


# Detects obfuscated / generated identifiers such as CoUOaw or ZWXnmEj,
# while ignoring normal CamelCase, package and environment-variable names.
def is_suspicious_token(name):
    if not name:
        return False
    core = str(name).strip()
    if not core:
        return False
    if _RE_SPLIT_PATH.search(core):
        core = _RE_SPLIT_PATH.split(core)[-1]
    # anonymous / inner classes: Outer$1, Outer$Inner -> Outer
    if "$" in core:
        core = core.split("$")[0]
    if len(core) < 6 or len(core) > 40:
        return False
    if not _RE_ALNUM.match(core):
        return False
    parts = [p for p in re.split(r"[_-]+", core) if p]
    if len(parts) > 1:
        return any(_part_is_suspicious(p) for p in parts)
    return _part_is_suspicious(core)


_RE_VERSION_SUFFIX = re.compile(r"[-_.+ ]v?\d[\d._+\-]*$", re.IGNORECASE)


def is_legit_mod_name(name):
    if not name:
        return False
    n = _RE_VERSION_SUFFIX.sub("", str(name).lower())
    return bool(LegitModRx.match(n))


# ---------------------------------------------------------------- file helpers


def read_text_file(path, max_bytes=8 * 1024 * 1024):
    try:
        if path.lower().endswith(".gz"):
            with gzip.open(path, "rt", encoding="utf-8", errors="replace") as f:
                return f.read(max_bytes)
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            data = f.read(max_bytes if size > max_bytes else size)
        return data.decode("utf-8", errors="replace")
    except (OSError, EOFError, ValueError):
        return None


def file_sha256(path):
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def open_zip(path):
    try:
        return zipfile.ZipFile(path, "r")
    except (OSError, zipfile.BadZipFile, ValueError):
        return None


def get_zip_entry_text(zf, entry_name):
    try:
        info = zf.getinfo(entry_name)
    except KeyError:
        return None
    except (OSError, ValueError):
        return None
    try:
        return zf.read(info).decode("utf-8", errors="replace")
    except (OSError, zipfile.BadZipFile, RuntimeError, ValueError):
        return None


def format_size(num):
    num = int(num)
    if num >= 1 << 30:
        return f"{num / (1 << 30):.1f} GB"
    if num >= 1 << 20:
        return f"{num / (1 << 20):.1f} MB"
    if num >= 1 << 10:
        return f"{num / (1 << 10):.1f} KB"
    return f"{num} B"


def bus_root():
    return os.path.join(os.environ.get("TMPDIR") or "/tmp", "mc-integrity-scanner")
