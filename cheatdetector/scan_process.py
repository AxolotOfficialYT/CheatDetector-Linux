"""Live process analysis on Linux: cmdline, modules, JVM internals (jcmd), heap scan."""

import os
import re
import shutil
import subprocess
import time

from .common import (
    AllowedDllRx,
    AllowedModulePathRx,
    LoaderAllowRx,
    ModNativeRx,
    CheatBrands,
    ScanCancelled,
    add_finding,
    check_cancelled,
    clean_text,
    find_brand_hits,
    format_size,
    is_suspicious_token,
    send_log,
    state,
)


# ---------------------------------------------------------------- helpers


def _read_file(path, binary=False):
    try:
        with open(path, "rb" if binary else "r", encoding=None if binary else "utf-8",
                  errors=None if binary else "replace") as f:
            return f.read()
    except OSError:
        return None


def _read_proc_cmdline(pid):
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            data = f.read()
    except OSError:
        return None
    if not data:
        return []
    parts = data.split(b"\x00")
    if parts and parts[-1] == b"":
        parts = parts[:-1]
    return [p.decode("utf-8", errors="replace") for p in parts]


def _read_environ(pid):
    try:
        with open(f"/proc/{pid}/environ", "rb") as f:
            data = f.read()
    except OSError:
        return {}
    env = {}
    for item in data.split(b"\x00"):
        if b"=" in item:
            k, v = item.split(b"=", 1)
            env[k.decode("utf-8", errors="replace")] = v.decode(
                "utf-8", errors="replace"
            )
    return env


def _process_name(pid):
    t = _read_file(f"/proc/{pid}/comm")
    if t:
        return t.strip()
    argv = _read_proc_cmdline(pid)
    if argv:
        return os.path.basename(argv[0])
    return None


def _proc_exe(pid):
    try:
        return os.readlink(f"/proc/{pid}/exe")
    except OSError:
        return None


# ---------------------------------------------------------------- jcmd


def _find_jcmd(exe_path, modules):
    candidates = []
    # Prefer the runtime that owns the process: locate libjvm.so in its modules.
    for m in modules:
        leaf = os.path.basename(m)
        if leaf in ("libjvm.so",):
            java_home = os.path.dirname(os.path.dirname(os.path.dirname(m)))
            candidates.append(os.path.join(java_home, "bin", "jcmd"))
            break
    if exe_path:
        real = os.path.realpath(exe_path)
        bin_dir = os.path.dirname(real)
        candidates += [
            os.path.join(bin_dir, "jcmd"),
            os.path.join(os.path.dirname(bin_dir), "bin", "jcmd"),
        ]
    java_home = os.environ.get("JAVA_HOME")
    if java_home:
        candidates.append(os.path.join(java_home, "bin", "jcmd"))
    candidates.append(shutil.which("jcmd") or "")
    for c in candidates:
        if c and os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    return None


def _invoke_jcmd(jcmd, pid, command, timeout_sec=30):
    try:
        proc = subprocess.run(
            [jcmd, "-J-Dfile.encoding=UTF-8", str(pid), *command.split()],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout_sec,
        )
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return None
    out = (proc.stdout or b"").decode("utf-8", errors="replace")
    err = (proc.stderr or b"").decode("utf-8", errors="replace")
    return out + "\n" + err


def _unescape_jcmd_text(text):
    if not text:
        return text
    return text.replace("\\\\", "\\").replace("\\:", ":")


_RE_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def _printable(text, max_len=80):
    if not text:
        return ""
    t = _RE_CONTROL.sub("?", text)
    if len(t) > max_len:
        t = t[:max_len] + "..."
    return t


def _check_classpath(classpath, instance_dir):
    if not classpath:
        return
    outside = 0
    for entry in classpath.split(os.pathsep):
        if not entry:
            continue
        entry = _unescape_jcmd_text(entry).strip()
        if not entry.endswith(".jar"):
            continue
        norm = entry.replace("\\", "/")
        lower = norm.lower()

        for h in find_brand_hits(entry):
            add_finding(
                "Mod",
                h["W"],
                f"Classpath jar: {h['Name']}",
                entry,
                entry,
                "classpath",
            )

        expected = False
        if "/libraries/" in lower or "/versions/" in lower or "/assets/" in lower:
            expected = True
        if (
            "prismlauncher/jars/" in lower
            or "multimc/jars/" in lower
            or "/prismlauncher/" in lower
            or "/multimc/" in lower
            or "/atlauncher/" in lower
        ):
            expected = True
        if instance_dir and lower.startswith(instance_dir.lower()):
            expected = True
        if expected:
            continue
        outside += 1
        if outside <= 6:
            add_finding(
                "Mod",
                40,
                "Classpath jar outside libraries",
                entry,
                entry,
                "classpath",
            )


def _scan_jvm_internals(jcmd, pid, class_histogram=False):
    # ---------------------------------------------------------- VM arguments
    cl = _invoke_jcmd(jcmd, pid, "VM.command_line", 25)
    if not cl:
        send_log("jcmd attach failed (no VM.command_line)", "warn")
        return
    m = re.search(r"(?m)^jvm_args:\s*(.+)$", cl)
    if m:
        jvm_args = m.group(1)
        send_log("jvm_args: " + clean_text(jvm_args, 300))
        mm = re.search(r'-javaagent:?\s*"?([^\s"]+)', jvm_args)
        if mm:
            add_finding(
                "Agent",
                95,
                "javaagent in VM arguments",
                mm.group(1),
                mm.group(1),
                "jcmd/cmdline",
            )
        mm = re.search(r'-agentpath:?\s*"?([^\s"]+)|-agentlib:?\s*"?([^\s"]+)', jvm_args)
        if mm:
            what = mm.group(1) or mm.group(2)
            add_finding(
                "Agent",
                90,
                "Native agent in VM arguments",
                what,
                "",
                "jcmd/cmdline",
            )
        if "EnableDynamicAgentLoading" in jvm_args:
            add_finding(
                "Agent",
                55,
                "Dynamic agent loading enabled",
                "-XX:+EnableDynamicAgentLoading",
                "",
                "jcmd/cmdline",
            )
        if "-Xbootclasspath" in jvm_args:
            add_finding(
                "Agent",
                85,
                "Custom boot classpath",
                clean_text(jvm_args, 200),
                "",
                "jcmd/cmdline",
            )

    # ---------------------------------------------------------- properties
    sys_props = _invoke_jcmd(jcmd, pid, "VM.system_properties", 25)
    if sys_props:
        sys_u = _unescape_jcmd_text(sys_props)
        mm = re.search(r"(?m)^java\.class\.path=(.+)$", sys_u)
        if mm:
            _check_classpath(mm.group(1).strip(), None)
        mm = re.search(r"(?m)^java\.home=(.+)$", sys_u)
        if mm:
            send_log("java.home = " + mm.group(1).strip())
        mm = re.search(r"(?m)^sun\.java\.command=(.+)$", sys_u)
        if mm:
            send_log("java command = " + clean_text(mm.group(1), 200))

    # ---------------------------------------------------------- classloaders
    send_log("Reading classloader table...")
    stats = _invoke_jcmd(jcmd, pid, "VM.classloader_stats", 30)
    loaders = []
    if stats:
        for line in re.split(r"\r?\n", stats):
            m = re.match(
                r"^\s*(0x[0-9a-f]+)\s+(0x[0-9a-f]+)\s+(0x[0-9a-f]+)\s+(\d+)\s+\d+\s+\d+\s+(.*)$",
                line,
            )
            if not m:
                continue
            raw = m.group(5).strip()
            display = re.sub(r"/0x[0-9a-f]+$", "", raw)
            loaders.append(
                {
                    "Addr": m.group(1),
                    "Cld": m.group(3),
                    "Classes": int(m.group(4)),
                    "Name": display,
                    "Raw": raw,
                }
            )
    send_log(f"classloaders: {len(loaders)}")

    # ------------------------------------------------ classes per classloader
    send_log("Reading class hierarchy...")
    hier = _invoke_jcmd(
        jcmd, pid, "VM.class_hierarchy -i -s java.lang.Object", 90
    )
    counts = {}
    junk = {}
    samples = {}
    line_count = 0
    if hier:
        for line in re.split(r"\r?\n", hier):
            line_count += 1
            if line_count > 400000:
                break
            i = line.rfind("/0x")
            if i < 0:
                continue
            laddr = line[i + 1 :]
            sp = laddr.find(" ")
            if sp > 0:
                laddr = laddr[:sp]
            if len(laddr) < 4:
                continue

            nm = line[:i]
            k = nm.rfind("--")
            if k >= 0:
                nm = nm[k + 2 :]
            else:
                k = nm.rfind("implements ")
                if k >= 0:
                    nm = nm[k + 11 :]
            nm = nm.strip()
            if not nm:
                continue

            if laddr not in counts:
                counts[laddr] = 0
                junk[laddr] = 0
                samples[laddr] = []
            counts[laddr] += 1
            if _RE_CONTROL.search(nm):
                junk[laddr] += 1
                if len(samples[laddr]) < 6:
                    samples[laddr].append(nm)
            elif len(samples[laddr]) < 3:
                samples[laddr].append(nm)
    send_log(
        f"hierarchy lines: {line_count}, loaders with classes: {len(counts)}"
    )

    # ---------------------------------------------------------- verdict
    flagged = 0
    for l in loaders:
        addr = l["Cld"]
        total = counts.get(addr, 0)
        bad = junk.get(addr, 0)
        ratio = bad / float(total) if total > 0 else 0.0

        control = bool(_RE_CONTROL.search(l["Name"]))
        allowed = bool(LoaderAllowRx.search(l["Name"]))
        is_injected = control or (ratio >= 0.05) or ((not allowed) and total >= 200)
        if not is_injected:
            continue

        weight = 70
        title = "Non-standard classloader"
        if control or ratio >= 0.2:
            weight = 95
            title = "Injected agent classloader (obfuscated names)"
        elif ratio >= 0.05:
            weight = 90
            title = "Classloader with obfuscated class names"

        sample = ""
        if samples.get(addr):
            sample = " | ".join(_printable(s, 48) for s in samples[addr])
        ev = (
            f"loader '{_printable(l['Name'], 48)}' - {total} classes, "
            f"{bad} with control characters ({ratio:.0%}); sample: "
            f"{clean_text(sample, 220)}"
        )
        add_finding(
            "Injection", weight, title, ev, "", "jcmd/classloader"
        )
        flagged += 1
    if flagged > 0:
        send_log(f"classloader check: {flagged} suspicious loader(s)")
    else:
        send_log("classloader check: nothing unusual")

    # ---------------------------------------------------------- thread stacks
    threads = _invoke_jcmd(jcmd, pid, "Thread.print", 30)
    if threads:
        tseen = {}
        for m in re.finditer(r'(?m)^"([^"]{1,80})"', threads):
            tn = m.group(1)
            if _RE_CONTROL.search(tn):
                add_finding(
                    "Injection",
                    80,
                    "Thread with non-printable name",
                    _printable(tn, 60),
                    "",
                    "jcmd/threads",
                )
                continue
            for h in find_brand_hits(tn):
                if h["Id"] in tseen:
                    continue
                tseen[h["Id"]] = True
                add_finding(
                    "Injection",
                    min(h["W"], 90),
                    f"Thread name: {h['Name']}",
                    tn,
                    "",
                    "jcmd/threads",
                )

        seen = {}
        checked = 0
        for m in re.finditer(
            r"at\s+([A-Za-z0-9_$.]+)\.[A-Za-z0-9_$<>]+\(|L([A-Za-z0-9_/$]+);",
            threads,
        ):
            cls = m.group(1) or m.group(2)
            if not cls:
                continue
            checked += 1
            if checked > 20000:
                break
            for h in find_brand_hits(cls):
                if h["Id"] in seen:
                    continue
                seen[h["Id"]] = True
                add_finding(
                    "Memory",
                    h["W"],
                    f"Live class: {h['Name']}",
                    _printable(cls, 120),
                    "",
                    "jcmd/threads",
                )
            last = cls.split(".")[-1]
            jdk_or_game = cls.startswith(
                ("java.", "javax.", "jdk.", "sun.", "com.sun.", "net.minecraft.", "com.mojang.")
            )
            if not jdk_or_game and "__rnd" not in seen and is_suspicious_token(last):
                seen["__rnd"] = True
                add_finding(
                    "Memory",
                    35,
                    "Obfuscated class on thread stack",
                    _printable(cls, 120),
                    "",
                    "jcmd/threads",
                )

    # ---------------------------------------------------------- histogram
    if class_histogram:
        send_log("Running class histogram (may take a while)...")
        hist = _invoke_jcmd(jcmd, pid, "GC.class_histogram", 120)
        if hist:
            seen2 = {}
            for line in re.split(r"\r?\n", hist):
                if not re.match(r"^\s*\d+:", line):
                    continue
                parts = line.split()
                if not parts:
                    continue
                cls = parts[-1]
                for h in find_brand_hits(cls):
                    if h["Id"] in seen2:
                        continue
                    seen2[h["Id"]] = True
                    add_finding(
                        "Memory",
                        h["W"],
                        f"Loaded class: {h['Name']}",
                        clean_text(line.strip(), 160),
                        "",
                        "jcmd/histogram",
                    )


# ---------------------------------------------------------------- heap scan


def _memory_needles():
    out = []
    for b in CheatBrands:
        for m in b.get("Mem") or []:
            if len(m) >= 5 and m not in out:
                out.append(m)
    for extra in ("javaagent", "EnableDynamicAgentLoading", "Premain-Class"):
        if extra not in out:
            out.append(extra)
    return out


def _build_patterns(words):
    pats = []  # (bytes, canonical)
    seen = set()
    by_first = {}

    def add(raw, canonical):
        if not raw or len(raw) < 3 or raw in seen:
            return
        seen.add(raw)
        idx = len(pats)
        pats.append((raw, canonical))
        by_first.setdefault(raw[0], []).append(idx)

    for word in words:
        if not word or len(word) < 3:
            continue
        add(word.encode("ascii", errors="ignore"), word)
        add(word.lower().encode("ascii", errors="ignore"), word)
        add(word.upper().encode("ascii", errors="ignore"), word)
        if len(word) > 1:
            add(
                (word[0].upper() + word[1:].lower()).encode("ascii", errors="ignore"),
                word,
            )
        add(word.encode("utf-16-le"), word)
        add(word.lower().encode("utf-16-le"), word)
    return pats, by_first


_RND_SEPARATORS = set("\\/.:;, ()[]<>=-\\\"'")


def _looks_random(s):
    if s is None or len(s) < 6 or len(s) > 40:
        return False
    upper = letters = vowels = trans = max_cons = run = digits = 0
    for i, c in enumerate(s):
        if not (c.isalnum() or c in "_$"):
            return False
        if c.isdigit():
            digits += 1
            run = 0
            continue
        letters += 1
        if c.isupper():
            upper += 1
        if c in "aeiouAEIOU":
            vowels += 1
            run = 0
        else:
            run += 1
            if run > max_cons:
                max_cons = run
        if i > 0 and s[i - 1].isalpha() and s[i - 1].isupper() != c.isupper():
            trans += 1
    if letters < 5 or upper < 2:
        return False
    vr = vowels / float(letters)
    score = 0
    if trans >= 3:
        score += 2
    if trans >= 3 and trans / float(len(s)) >= 0.45:
        score += 2
    if vr < 0.30:
        score += 2
    if max_cons >= 4:
        score += 2
    if vr > 0.62:
        score += 1
    if digits > 0:
        score += 1
    if re.match(r"^[A-Z]{2,}[A-Z][a-z]+$", s):
        return False
    if re.match(r"^[A-Z][a-z]+[A-Z][a-z]+$", s):
        return False
    return score >= 4


def _scan_chunk_random(buf, rnd):
    start = -1
    n = len(buf)
    for i in range(n + 1):
        b = buf[i] if i < n else 0
        printable = i < n and 0x20 <= b <= 0x7E
        if printable:
            if start < 0:
                start = i
        else:
            if start >= 0:
                run = buf[start:i].decode("ascii", errors="ignore")
                _evaluate_run(run, rnd)
                start = -1


def _evaluate_run(run, rnd):
    token = []
    for ch in run + " ":
        if ch in _RND_SEPARATORS:
            if token:
                s = "".join(token)
                token = []
                if _looks_random(s):
                    if len(rnd) > 400:
                        return
                    rnd[s] = rnd.get(s, 0) + 1
        else:
            token.append(ch)


def _parse_maps(pid):
    regions = []
    txt = _read_file(f"/proc/{pid}/maps")
    if not txt:
        return regions
    for line in txt.splitlines():
        m = re.match(r"^([0-9a-f]+)-([0-9a-f]+)\s+(\S+)\s+", line)
        if not m:
            continue
        start = int(m.group(1), 16)
        end = int(m.group(2), 16)
        perms = m.group(3)
        if "r" not in perms:
            continue
        if end <= start:
            continue
        regions.append((start, end - start))
    return regions


def _scan_process_memory(pid, words, max_bytes, max_seconds, collect_random):
    output = []
    try:
        fd = os.open(f"/proc/{pid}/mem", os.O_RDONLY)
    except PermissionError:
        return ["ERR\tpermission"]
    except OSError as e:
        return [f"ERR\t{e.errno or e}"]
    # O_RDONLY open may succeed even without ptrace access; first pread reveals it.
    pats, _by_first = _build_patterns(words)
    # One compiled alternation lets the C regex engine scan at memory speed.
    pat_map = {}
    ordered = []
    for raw, canon in pats:
        if raw not in pat_map:
            pat_map[raw] = canon
            ordered.append(raw)
    rx = re.compile(b"|".join(re.escape(p) for p in ordered)) if ordered else None
    counts = {}  # canonical lower -> [display, count]
    rnd = {}
    t0 = time.monotonic()
    total = 0
    regions = _parse_maps(pid)
    buffer = bytearray(1 << 20)
    boundary = b""
    max_pat_len = max((len(p[0]) for p in pats), default=0)
    keep = max(0, max_pat_len - 1)
    first_access = True
    try:
        for base, size in regions:
            if total >= max_bytes or (time.monotonic() - t0) > max_seconds:
                break
            off = 0
            while off < size and total < max_bytes and (time.monotonic() - t0) <= max_seconds:
                check_cancelled()
                want = min(len(buffer), size - off)
                try:
                    got = os.preadv(fd, [memoryview(buffer)[:want]], base + off)
                except OSError as e:
                    if first_access and e.errno == 13:
                        return ["ERR\tpermission"]
                    break
                first_access = False
                if got <= 0:
                    break
                total += got
                data = bytes(memoryview(buffer)[:got])
                # Combine a small tail of the previous chunk so patterns crossing
                # a 1 MiB boundary are still found.
                chunk = boundary + data
                if rx is not None:
                    if len(chunk) > keep:
                        _count_patterns(chunk[: len(chunk) - keep] if keep else chunk, rx, pat_map, counts)
                        boundary = chunk[-keep:] if keep else b""
                    else:
                        boundary = chunk
                if collect_random:
                    _scan_chunk_random(data, rnd)
                off += got
        if boundary and rx is not None and (time.monotonic() - t0) <= max_seconds:
            _count_patterns(boundary, rx, pat_map, counts)
    finally:
        os.close(fd)

    for key, (display, n) in counts.items():
        output.append(f"KW\t{display}\t{n}")
    if collect_random:
        for k, v in rnd.items():
            output.append(f"RND\t{k}\t{v}")
    output.append(f"STATS\t{total}")
    return output


def _count_patterns(chunk, rx, pat_map, counts):
    for m in rx.finditer(chunk):
        canon = pat_map.get(m.group(0))
        if canon is None:
            continue
        key = canon.lower()
        entry = counts.get(key)
        if entry is None:
            counts[key] = [canon, 1]
        else:
            entry[1] += 1


# ---------------------------------------------------------------- scan process


_RE_JAVAAGENT_CMD = re.compile(r'-javaagent:?\s*"?([^\s"]+)')
_RE_NATIVE_AGENT = re.compile(r'-agentpath:?\s*"?([^\s"]+)|-agentlib:?\s*"?([^\s"]+)')
_RE_TWEAK = re.compile(r"--tweakClass\s+(\S+)")
_RE_LINUX_JAR = re.compile(r"(?i)(/[^\"\s]*\.jar)")


def scan_process(pid, deep_strings=False, class_histogram=False, no_memory=False):
    if not os.path.isdir(f"/proc/{pid}"):
        add_finding(
            "Process",
            0,
            "Process not found",
            f"PID {pid} is not running",
            "",
            "live",
        )
        return
    proc_name = _process_name(pid) or "unknown"
    send_log(f"-- Process: {proc_name} (PID {pid})")

    # ---------------------------------------------------------- command line
    argv = _read_proc_cmdline(pid) or []
    cmd = " ".join(argv)
    exe_path = _proc_exe(pid)

    if cmd:
        add_finding("Info", 0, "Command line", clean_text(cmd, 500), "", "cmdline")

        m = _RE_JAVAAGENT_CMD.search(cmd)
        if m:
            add_finding(
                "Agent",
                90,
                "javaagent attached at launch",
                m.group(1),
                m.group(1),
                "cmdline",
            )
        m = _RE_NATIVE_AGENT.search(cmd)
        if m:
            what = m.group(1) or m.group(2)
            add_finding(
                "Agent",
                85,
                "Native agent library attached",
                what,
                "",
                "cmdline",
            )
        if "EnableDynamicAgentLoading" in cmd:
            add_finding(
                "Agent",
                45,
                "Dynamic agent loading enabled",
                "-XX:+EnableDynamicAgentLoading",
                "",
                "cmdline",
            )
        m = _RE_TWEAK.search(cmd)
        if m:
            tw = m.group(1)
            for h in find_brand_hits(tw):
                add_finding(
                    "Mod",
                    h["W"],
                    f"Launch tweaker: {h['Name']}",
                    tw,
                    "",
                    "cmdline",
                )
        for jar in _RE_LINUX_JAR.findall(cmd):
            for h in find_brand_hits(jar):
                add_finding(
                    "Mod",
                    h["W"],
                    f"Classpath jar: {h['Name']}",
                    jar,
                    jar,
                    "cmdline",
                )
        cp = None
        m = re.search(r'-cp\s+"([^"]+)"', cmd) or re.search(
            r'-classpath\s+"([^"]+)"', cmd
        )
        if m:
            cp = m.group(1)
        else:
            m = re.search(r"(?:^|\s)-cp\s+([^\"\s]+)", cmd) or re.search(
                r"(?:^|\s)-classpath\s+([^\"\s]+)", cmd
            )
            if m:
                cp = m.group(1)
        if not cp:
            for i, tok in enumerate(argv[:-1]):
                if tok in ("-cp", "-classpath"):
                    cp = argv[i + 1]
                    break
        if cp:
            _check_classpath(cp, None)

    # env overrides (target process environment, falling back to our own)
    env = _read_environ(pid)
    for v in ("JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS"):
        val = env.get(v) or os.environ.get(v)
        if val:
            add_finding(
                "Injection",
                60,
                f"Environment override: {v}",
                val,
                "",
                "env",
            )

    # ---------------------------------------------------------- loaded modules
    send_log("Enumerating loaded modules...")
    modules = []
    maps_txt = _read_file(f"/proc/{pid}/maps")
    if maps_txt:
        seen_mods = set()
        for line in maps_txt.splitlines():
            parts = line.split(None, 5)
            if len(parts) < 6:
                continue
            path = parts[5].strip()
            if not path.startswith("/"):
                continue
            if path.endswith(" (deleted)"):
                path = path[: -len(" (deleted)")]
            if ".so" not in os.path.basename(path):
                continue
            if path in seen_mods:
                continue
            seen_mods.add(path)
            modules.append(path)
    else:
        send_log("Module list not accessible (ptrace required)", "warn")

    java_home = None
    for m in modules:
        if os.path.basename(m) == "libjvm.so":
            d = os.path.dirname(m)
            java_home = os.path.dirname(os.path.dirname(d))
            break

    suspicious = 0
    is_java = proc_name in ("java", "javaw")
    for file in modules:
        leaf = os.path.basename(file)
        # handle kernel-suffixed names like libfoo.so.1
        if not re.search(r"\.so(\.\d+)*$", leaf):
            continue
        if ModNativeRx.match(leaf):
            continue

        if not os.path.exists(file):
            add_finding(
                "Module",
                95,
                f"Module has no file on disk: {leaf}",
                "mapped module whose backing file is gone - reflective injection",
                file,
                "modules",
            )
            continue
        if AllowedModulePathRx.search(file):
            continue
        if java_home and file.lower().startswith(java_home.lower()):
            continue
        if AllowedDllRx.search(leaf):
            # Known library name, but loaded from an unexpected place.
            if not is_java:
                continue

        # Linux has no Authenticode; use ownership/writability as the risk hint.
        sig = "unsigned"
        try:
            st = os.stat(file)
            if st.st_uid == 0 and not (st.st_mode & 0o002):
                sig = "root-owned"
        except OSError:
            pass

        base = re.sub(r"\.so(\.\d+)*$", "", leaf)
        random_name = is_suspicious_token(base.split(".")[0])
        hot = bool(
            re.search(r"(?i)^(/(tmp|var/tmp|dev/shm)/|.*/Downloads/)", file)
        )

        if not is_java and not hot and not random_name:
            continue

        weight = 40
        where = "unexpected location"
        if re.search(r"(?i)^/tmp/|^/var/tmp/|^/dev/shm/", file):
            weight = 65
            where = "loaded from temp"
        elif re.search(r"(?i)/Downloads/", file):
            weight = 60
            where = "loaded from Downloads"
        elif re.search(r"(?i)/\.local/|/\.config/", file):
            weight = 50
            where = "loaded from user profile"

        if random_name:
            weight += 10
            where += ", obfuscated name"

        if suspicious < 12:
            add_finding(
                "Module",
                min(weight, 88),
                f"Injected module: {leaf}",
                f"{where}; signed: {sig}",
                file,
                "modules",
            )
        suspicious += 1
    if suspicious > 12:
        send_log(f"{suspicious - 12} more unexpected modules suppressed", "warn")

    # ---------------------------------------------------------- jcmd layer
    jcmd = _find_jcmd(exe_path, modules)
    if jcmd:
        send_log(f"jcmd found: {jcmd}")
        _scan_jvm_internals(jcmd, pid, class_histogram)
    else:
        send_log("jcmd not available for this runtime; raw memory scan only", "warn")

    # ---------------------------------------------------------- heap scan
    if no_memory:
        return
    send_log("Scanning process memory for cheat signatures...")
    needles = _memory_needles()
    max_bytes = 1536 * 1024 * 1024
    max_seconds = 120
    started = time.monotonic()
    try:
        res = _scan_process_memory(
            pid, needles, max_bytes, max_seconds, bool(deep_strings)
        )
    except ScanCancelled:
        raise
    except PermissionError:
        res = ["ERR\tpermission"]
    except Exception as e:  # noqa: BLE001
        send_log(f"Memory scan failed: {e}", "error")
        return

    scanned = 0
    for line in res:
        parts = line.split("\t")
        if parts[0] == "ERR":
            err = parts[1] if len(parts) > 1 else "unknown"
            if err in ("permission", "13", "1"):
                ev = (
                    f"cannot read /proc/{pid}/mem (EACCES) - ptrace access denied; "
                    "run CheatDetector as root or as the same user that launched the game "
                    "(or lower /proc/sys/kernel/yama/ptrace_scope)"
                )
            else:
                ev = f"cannot read /proc/{pid}/mem - error {err}"
            add_finding(
                "Memory", 0, "Memory scan blocked", ev, "", "memory"
            )
            return
        if parts[0] == "STATS":
            scanned = int(parts[1]) if len(parts) > 1 else 0
            continue
        if parts[0] == "KW":
            if len(parts) < 3:
                continue
            word = parts[1]
            try:
                count = int(parts[2])
            except ValueError:
                continue
            if not word or not word.strip():
                continue
            if len(word) <= 7 and count < 2:
                continue
            hits = find_brand_hits(word)
            is_agent_marker = bool(
                re.search(r"javaagent|Premain|EnableDynamicAgentLoading", word)
            )
            # A clean JVM already contains these strings a few times in its own
            # metadata, so only treat a clear concentration as a heap hit.
            if count < (10 if is_agent_marker else 5):
                continue
            weight = 55
            title = f"Heap contains '{word}'"
            if hits:
                title = "Heap contains " + hits[0]["Name"]
                weight = 55
            if count >= 5:
                weight += 10
            if re.search(r"javaagent|Premain|EnableDynamicAgentLoading", word):
                weight = 55
                title = f"Heap contains agent marker '{word}'"
            add_finding(
                "Memory",
                weight,
                title,
                f"found {count} time(s) in process memory - a string can also come from a file path or URL",
                "",
                "memory",
            )
        elif parts[0] == "RND":
            if len(parts) < 3:
                continue
            try:
                count = int(parts[2])
            except ValueError:
                continue
            if count < 1:
                continue
            add_finding(
                "Memory",
                32,
                "Obfuscated identifier in heap",
                f"{parts[1]} (x{count})",
                "",
                "memory",
            )
    elapsed = int(time.monotonic() - started)
    send_log(f"Memory scan: {format_size(scanned)} scanned in {elapsed}s")

    if scanned < 32 * 1024 * 1024:
        send_log(
            "Very little memory readable - the game may run under another user or ptrace may be restricted (root required)",
            "warn",
        )
