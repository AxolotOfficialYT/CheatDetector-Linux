"""On-disk artefacts on Linux: Trash, shell/recent history, loose files, deleted fds."""

import os
import re
import shutil
import subprocess
import tempfile
import time
import urllib.parse
import xml.etree.ElementTree as ET

from .common import (
    BenignExeRx,
    W_HIGH,
    W_INFO,
    W_LOW,
    W_MEDIUM,
    add_finding,
    check_cancelled,
    clean_text,
    find_brand_hits,
    format_size,
    is_suspicious_token,
    open_zip,
    read_text_file,
    send_log,
)

_INTERESTING_EXTS = {
    ".jar", ".zip", ".exe", ".dll", ".bat", ".cmd", ".ps1", ".scr",
    ".sh", ".appimage", ".so", ".run", ".py", ".desktop",
}
_EXEC_EXTS = {".exe", ".dll", ".bat", ".cmd", ".ps1", ".scr", ".sh", ".appimage", ".so", ".run"}
_LOOSE_EXTS = _INTERESTING_EXTS | {".msi", ".bin"}
_TEMP_EXEC_EXTS = {".sh", ".appimage", ".run", ".bin"}


def _safe_size(path):
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


def _file_date(path):
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(os.path.getmtime(path)))
    except OSError:
        return "-"


def _path_in_dir(path, directory):
    if not path or not directory:
        return False
    try:
        p = os.path.realpath(path)
        d = os.path.realpath(directory)
        return p == d or p.startswith(d + os.sep)
    except OSError:
        return False


# ---------------------------------------------------------------- Trash


def _trash_dirs():
    dirs = []
    home = os.path.expanduser("~")
    xdg_data = os.environ.get("XDG_DATA_HOME") or os.path.join(home, ".local", "share")
    dirs.append(os.path.join(xdg_data, "Trash"))
    uid = os.getuid()
    seen_devs = set()
    try:
        with open("/proc/mounts", "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                parts = line.split()
                if len(parts) < 2:
                    continue
                mnt, fstype = parts[1], parts[2] if len(parts) > 2 else ""
                if fstype in ("proc", "sysfs", "devtmpfs", "devpts", "cgroup", "cgroup2", "tmpfs", "overlay", "squashfs", "iso9660", "fusectl", "securityfs", "debugfs", "tracefs", "pstore", "bpf", "mqueue", "hugetlbfs", "autofs", "binfmt_misc", "efivarfs", "ramfs", "configfs", "nsfs"):
                    continue
                try:
                    st = os.stat(mnt)
                except OSError:
                    continue
                if st.st_dev in seen_devs:
                    continue
                seen_devs.add(st.st_dev)
                cand = os.path.join(mnt, f".Trash-{uid}")
                if os.path.isdir(cand):
                    dirs.append(cand)
    except OSError:
        pass
    return dirs


def _parse_trashinfo(path):
    """Returns dict(Path, DeletionDate) from a .trashinfo file."""
    info = {"Path": "", "DeletionDate": ""}
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if line.startswith("Path="):
                    info["Path"] = urllib.parse.unquote(line[5:])
                elif line.startswith("DeletionDate="):
                    info["DeletionDate"] = line[13:].replace("T", " ")
    except OSError:
        return None
    return info


def _check_trash_item(name, orig, when, size, instance_dir=None):
    leaf = os.path.basename(orig or name)
    hits = find_brand_hits(orig or name)
    random_name = is_suspicious_token(os.path.splitext(leaf)[0])
    if not hits and not random_name:
        return False
    if hits:
        weight = W_HIGH if _path_in_dir(orig, instance_dir) else W_MEDIUM
        title = "Trashed cheat artefact: " + hits[0]["Name"]
    else:
        weight = W_INFO
        title = f"Randomly named file in trash: {leaf}"
    ev = f"deleted {when or 'unknown'}; {format_size(size)}"
    add_finding("DeletedFile", weight, title, ev, orig or name, "trash")
    return True


def scan_trash(instance_dir=None):
    send_log("Reading trash metadata...")
    found = 0
    for base in _trash_dirs():
        files_dir = os.path.join(base, "files")
        info_dir = os.path.join(base, "info")
        if not os.path.isdir(files_dir):
            continue
        # primary: freedesktop .trashinfo metadata
        if os.path.isdir(info_dir):
            try:
                infos = sorted(os.listdir(info_dir))
            except OSError:
                infos = []
            for fn in infos:
                if not fn.endswith(".trashinfo"):
                    continue
                check_cancelled()
                stem = fn[: -len(".trashinfo")]
                info = _parse_trashinfo(os.path.join(info_dir, fn))
                if info is None:
                    continue
                item = os.path.join(files_dir, stem)
                size = _dir_size(item) if os.path.isdir(item) else _safe_size(item)
                if _check_trash_item(stem, info["Path"], info["DeletionDate"], size, instance_dir):
                    found += 1
        # orphans without metadata
        try:
            entries = sorted(os.listdir(files_dir))
        except OSError:
            entries = []
        for name in entries:
            if os.path.isdir(info_dir) and os.path.isfile(
                os.path.join(info_dir, name + ".trashinfo")
            ):
                continue
            item = os.path.join(files_dir, name)
            size = _dir_size(item) if os.path.isdir(item) else _safe_size(item)
            if _check_trash_item(name, name, _file_date(item), size, instance_dir):
                found += 1
    send_log(f"Trash: {found} interesting item(s)")


def _dir_size(path):
    total = 0
    for dirpath, _dirs, files in os.walk(path):
        for fn in files:
            total += _safe_size(os.path.join(dirpath, fn))
    return total


# ---------------------------------------------------------------- execution history


_HISTORY_FILES = [
    ("~/.bash_history", "bash"),
    ("~/.zsh_history", "zsh"),
    ("~/.local/share/fish/fish_history", "fish"),
    ("~/.config/fish/fish_history", "fish"),
    ("~/.history", "sh"),
    ("~/.python_history", "python"),
]


def _history_commands(line, shell):
    s = line.strip()
    if not s or s.startswith("#"):
        return []
    if shell == "fish":
        if s.startswith("- cmd:"):
            return [s[6:].strip()]
        return []
    if shell == "zsh":
        m = re.match(r"^:\s*\d+:\d+;(.*)$", s)
        if m:
            s = m.group(1)
    return [s]


def scan_history(instance_dir=None):
    send_log("Reading shell and recent-file history...")
    home = os.path.expanduser("~")
    seen_cmd = {}
    hits = 0

    for rel, shell in _HISTORY_FILES:
        path = os.path.join(home, rel[2:])
        if not os.path.isfile(path):
            continue
        txt = read_text_file(path, 4 * 1024 * 1024)
        if not txt:
            continue
        for line in txt.splitlines():
            check_cancelled()
            for cmd in _history_commands(line, shell):
                if not cmd or len(cmd) < 3:
                    continue
                if cmd in seen_cmd:
                    continue
                brands = find_brand_hits(cmd)
                sus = False
                for tok in re.split(r"[\s;|&()<>'\"`$]+", cmd):
                    tok = tok.strip()
                    if not tok or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tok):
                        continue
                    has_path = "/" in tok or "\\" in tok
                    base = tok.replace("\\", "/").split("/")[-1]
                    stem, ext = os.path.splitext(base)
                    if ext.lower() in _INTERESTING_EXTS and is_suspicious_token(stem):
                        sus = True
                        break
                    if has_path and is_suspicious_token(base):
                        sus = True
                        break
                benign = bool(BenignExeRx.match(cmd.split()[0])) if cmd.split() else False
                if not brands and not sus:
                    continue
                if benign and not brands:
                    continue
                seen_cmd[cmd] = True
                weight = W_INFO
                title = "Shell history: " + clean_text(cmd, 70)
                if brands:
                    in_version = bool(instance_dir) and (
                        instance_dir in cmd or os.path.realpath(instance_dir) in cmd
                    )
                    weight = W_HIGH if in_version else W_LOW
                    title = "Shell history mentions " + brands[0]["Name"]
                elif sus:
                    weight = W_INFO
                    title = "Obfuscated identifier in shell history"
                add_finding(
                    "Execution",
                    weight,
                    title,
                    f"{rel}: {clean_text(cmd, 220)}",
                    path,
                    "history",
                )
                hits += 1

    # recently-used.xbel (GTK recent files list)
    recent = os.path.join(
        home, ".local", "share", "recently-used.xbel"
    )
    if os.path.isfile(recent):
        try:
            tree = ET.parse(recent)
            for bm in tree.iter():
                if not bm.tag.endswith("bookmark"):
                    continue
                href = bm.attrib.get("href") or ""
                if not href.startswith("file://"):
                    continue
                path = urllib.parse.unquote(href[7:])
                leaf = os.path.basename(path)
                base = os.path.splitext(leaf)[0]
                ext = os.path.splitext(leaf)[1].lower()
                brands = find_brand_hits(leaf)
                sus = is_suspicious_token(base)
                if not brands and not sus:
                    continue
                if not brands and ext not in _INTERESTING_EXTS:
                    continue
                when = bm.attrib.get("modified") or ""
                m = re.search(r"(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})", when)
                if m:
                    when = f"{m.group(1)} {m.group(2)}"
                weight = W_INFO
                title = f"Recent file: {clean_text(leaf, 60)}"
                if brands:
                    weight = W_HIGH if _path_in_dir(path, instance_dir) else W_LOW
                    title = "Recent file mentions " + brands[0]["Name"]
                elif sus:
                    weight = W_INFO
                ev = f"last used {when or 'unknown'} - {path}"
                add_finding("Execution", weight, title, ev, path, "recent")
                hits += 1
        except (ET.ParseError, OSError):
            pass

    send_log(f"Execution history: {hits} flagged")


# ---------------------------------------------------------------- loose files


def _iter_files_depth(root, max_depth=2):
    root = os.path.abspath(root)
    base_depth = root.rstrip(os.sep).count(os.sep)
    for dirpath, dirs, files in os.walk(root):
        if dirpath.rstrip(os.sep).count(os.sep) - base_depth >= max_depth:
            dirs[:] = []
        for fn in sorted(files):
            yield os.path.join(dirpath, fn)


def scan_loose_files(instance_dir=None):
    send_log("Scanning Downloads / Temp / Desktop for dropped artefacts...")
    home = os.path.expanduser("~")
    roots_raw = [
        os.path.join(home, "Downloads"),
        tempfile.gettempdir(),
        os.path.join(home, "Desktop"),
    ]
    roots = []
    for r in roots_raw:
        if r and os.path.isdir(r):
            real = os.path.realpath(r)
            if real not in roots:
                roots.append(real)

    cutoff = time.time() - 180 * 86400
    count = 0
    for root in roots:
        try:
            files = []
            for p in _iter_files_depth(root, 2):
                try:
                    if os.path.getmtime(p) <= cutoff:
                        continue
                except OSError:
                    continue
                ext = os.path.splitext(p)[1].lower()
                if ext in _LOOSE_EXTS:
                    files.append(p)
        except OSError:
            continue

        for path in files:
            check_cancelled()
            count += 1
            if count > 900:
                break
            leaf = os.path.basename(path)
            base = os.path.splitext(leaf)[0]
            ext = os.path.splitext(leaf)[1].lower()
            dname = os.path.dirname(path)
            size = _safe_size(path)

            brands = find_brand_hits(leaf)
            in_version = _path_in_dir(path, instance_dir)
            for h in brands:
                w = W_HIGH if in_version else W_LOW
                add_finding(
                    "File",
                    w,
                    f"Dropped {h['Name']} {ext}",
                    f"{dname} - {format_size(size)}",
                    path,
                    "files",
                )

            if not brands and is_suspicious_token(base):
                w = W_INFO
                title = f"Randomly named {ext}"
                if ext in (".exe", ".dll", ".scr", ".sh", ".appimage", ".so"):
                    title = "Randomly named executable"
                add_finding(
                    "File",
                    w,
                    title,
                    f"{leaf} - {format_size(size)} - modified {_file_date(path)}",
                    path,
                    "files",
                )

            if ext in _TEMP_EXEC_EXTS and not brands:
                temp_norm = os.path.realpath(tempfile.gettempdir())
                in_temp = os.path.realpath(dname).startswith(temp_norm)
                if in_temp and size < 5 * 1024 * 1024:
                    try:
                        executable = bool(os.stat(path).st_mode & 0o111)
                    except OSError:
                        executable = False
                    if executable or ext in (".appimage", ".sh"):
                        add_finding(
                            "Executable",
                            W_INFO,
                            "Executable in temp folder",
                            f"{leaf} - not from a package manager - {format_size(size)}",
                            path,
                            "files",
                        )

            if ext in (".zip", ".jar") and size < 200 * 1024 * 1024:
                inspect_archive(path, instance_dir)
    send_log(f"Loose files: checked {count} file(s)")


def inspect_archive(path, instance_dir=None):
    leaf = os.path.basename(path)
    zf = open_zip(path)
    if not zf:
        return
    try:
        i = 0
        reported = False
        for info in zf.infolist():
            if reported:
                break
            i += 1
            if i > 4000:
                break
            n = info.filename
            in_version = _path_in_dir(path, instance_dir)
            for h in find_brand_hits(n):
                add_finding(
                    "Archive",
                    W_HIGH if in_version else W_LOW,
                    f"Archive contains {h['Name']}",
                    f"{leaf} -> {n}",
                    path,
                    "archive",
                )
                reported = True
                break
            if not reported and re.search(r"\.(jar|exe|dll|so|sh|appimage|bin)$", n, re.IGNORECASE):
                bn = os.path.splitext(os.path.basename(n))[0]
                if is_suspicious_token(bn):
                    add_finding(
                        "Archive",
                        W_INFO,
                        "Archive contains randomly named payload",
                        f"{leaf} -> {n}",
                        path,
                        "archive",
                    )
                    reported = True
    finally:
        try:
            zf.close()
        except Exception:
            pass


# ---------------------------------------------------------------- deleted recovery


def test_interesting_deleted_name(name):
    leaf = os.path.basename(name)
    if not leaf:
        return None
    ext = os.path.splitext(leaf)[1].lower()
    hits = find_brand_hits(leaf)
    if hits:
        return {
            "Weight": W_MEDIUM,
            "Why": "name matches " + hits[0]["Name"],
            "Brand": True,
        }
    if ext in _EXEC_EXTS and is_suspicious_token(os.path.splitext(leaf)[0]):
        return {"Weight": W_INFO, "Why": "randomly named artefact", "Brand": False}
    return None


def _scan_open_deleted_files(instance_dir=None):
    """Look for still-open files that were unlinked (Linux equivalent of USN hits)."""
    found = 0
    try:
        pids = [p for p in os.listdir("/proc") if p.isdigit()]
    except OSError:
        return found
    for pid in pids:
        check_cancelled()
        fd_dir = f"/proc/{pid}/fd"
        try:
            fds = os.listdir(fd_dir)
        except OSError:
            continue
        for fd in fds:
            try:
                target = os.readlink(os.path.join(fd_dir, fd))
            except OSError:
                continue
            if not target.endswith(" (deleted)"):
                continue
            path = target[: -len(" (deleted)")]
            leaf = os.path.basename(path)
            info = test_interesting_deleted_name(leaf)
            if not info:
                continue
            try:
                size = os.path.getsize(os.path.join(fd_dir, fd))
            except OSError:
                size = 0
            w = info["Weight"]
            if info.get("Brand"):
                w = W_HIGH if _path_in_dir(path, instance_dir) else W_MEDIUM
            add_finding(
                "DeletedFile",
                w,
                f"Open deleted file: {leaf}",
                f"held open by PID {pid} - {format_size(size)} - {info['Why']}",
                path,
                "open-deleted",
            )
            found += 1
    return found


def _ext_filesystems():
    out = []
    try:
        with open("/proc/mounts", "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                parts = line.split()
                if len(parts) < 3:
                    continue
                dev, mnt, fstype = parts[0], parts[1], parts[2]
                if fstype in ("ext2", "ext3", "ext4") and dev.startswith("/dev/"):
                    out.append((dev, mnt))
    except OSError:
        pass
    return out


def _debugfs_lsdel(dev):
    if not shutil.which("debugfs"):
        return None
    try:
        proc = subprocess.run(
            ["debugfs", "-R", "lsdel", dev],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=60,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    lines = proc.stdout.decode("utf-8", errors="replace").splitlines()
    return [l for l in lines if re.match(r"^\s*\d+\s+", l)]


def scan_deleted_recovery(full=False, instance_dir=None):
    """Recycle-bin style recovery on Linux.

    Always checks unlinked files still held open by processes. With root and
    full=True, walks ext2/3/4 free inodes with debugfs.
    """
    log_prefix = "" if os.geteuid() == 0 else "not root: "
    if os.geteuid() != 0:
        send_log(
            "Deleted-file recovery outside the trash needs root for all-user/disk view - scanning visible open deleted files",
            "warn",
        )
    n = _scan_open_deleted_files(instance_dir)
    send_log(f"Open deleted files: {n} reported")

    if full and os.geteuid() == 0:
        for dev, mnt in _ext_filesystems():
            check_cancelled()
            rows = _debugfs_lsdel(dev)
            if rows is None:
                continue
            send_log(f"{log_prefix}-- {dev} ({mnt}): {len(rows)} deleted inode(s) on ext filesystem")
            # debugfs lsdel has no names, only sizes/times; report the summary
            # and large deleted items as advisory info.
            big = 0
            for row in rows:
                cols = row.split()
                try:
                    size = int(cols[3])
                except (IndexError, ValueError):
                    continue
                if size >= 1024 * 1024:
                    big += 1
            if rows:
                add_finding(
                    "DeletedFile",
                    W_INFO,
                    f"Deleted inodes recoverable on {dev}",
                    f"{mnt}: {len(rows)} unlinked inode(s), {big} larger than 1 MB (use debugfs to recover)",
                    dev,
                    "lsdel",
                )
    elif full:
        send_log("Full deleted-inode scan skipped (needs root)", "warn")
