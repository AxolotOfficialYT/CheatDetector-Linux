#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

PY=""
if command -v python3 >/dev/null 2>&1 && python3 -c 'import PySide6' >/dev/null 2>&1; then
    PY="python3"
fi

detect_pm() {
    if command -v pacman >/dev/null 2>&1; then echo pacman
    elif command -v apt-get >/dev/null 2>&1; then echo apt
    elif command -v dnf >/dev/null 2>&1; then echo dnf
    elif command -v zypper >/dev/null 2>&1; then echo zypper
    fi
}

run_priv() {
    if [ "$(id -u)" -eq 0 ]; then
        "$@"
    elif command -v sudo >/dev/null 2>&1; then
        if [ -t 0 ] || sudo -n true >/dev/null 2>&1; then
            sudo "$@"
        else
            return 1
        fi
    else
        return 1
    fi
}

pm_install() {
    local pm="$1"; shift
    local pkg
    case "$pm" in
        pacman)
            for pkg in "$@"; do
                run_priv pacman -S --noconfirm --needed "$pkg" && return 0
            done ;;
        apt)
            for pkg in "$@"; do
                run_priv env DEBIAN_FRONTEND=noninteractive apt-get install -y "$pkg" && return 0
            done ;;
        dnf)
            for pkg in "$@"; do
                run_priv dnf install -y "$pkg" && return 0
            done ;;
        zypper)
            for pkg in "$@"; do
                run_priv zypper --non-interactive install "$pkg" && return 0
            done ;;
    esac
    return 1
}

if [ -z "$PY" ]; then
    DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}"
    VENV="${CHEATDETECTOR_VENV:-$DATA_HOME/cheatdetector/venv}"
    if [ ! -x "$VENV/bin/python" ] && command -v python3 >/dev/null 2>&1; then
        mkdir -p "$(dirname "$VENV")" 2>/dev/null || true
        python3 -m venv "$VENV" >/dev/null 2>&1 || true
    fi
    if [ -x "$VENV/bin/python" ]; then
        if ! "$VENV/bin/python" -c 'import PySide6' >/dev/null 2>&1; then
            echo "CheatDetector: installing PySide6 into $VENV ..." >&2
            "$VENV/bin/python" -m pip install --disable-pip-version-check -r "$ROOT/requirements.txt" || true
        fi
        if "$VENV/bin/python" -c 'import PySide6' >/dev/null 2>&1; then
            PY="$VENV/bin/python"
        fi
    fi
fi

if [ -z "$PY" ] && command -v python3 >/dev/null 2>&1; then
    if python3 -m pip --version >/dev/null 2>&1; then
        echo "CheatDetector: trying user pip install for PySide6 ..." >&2
        python3 -m pip install --user --break-system-packages --disable-pip-version-check -r "$ROOT/requirements.txt" >/dev/null 2>&1 \
            || python3 -m pip install --user --disable-pip-version-check -r "$ROOT/requirements.txt" >/dev/null 2>&1 \
            || true
        if python3 -c 'import PySide6' >/dev/null 2>&1; then
            PY="python3"
        fi
    fi
fi

PM="$(detect_pm || true)"
if [ -z "$PY" ] && [ -n "$PM" ]; then
    echo "CheatDetector: installing PySide6 via $PM ..." >&2
    pm_install "$PM" pyside6 python3-pyside6.qtwidgets python3-pyside6 || true
    if python3 -c 'import PySide6' >/dev/null 2>&1; then
        PY="python3"
    fi
fi

if [ -z "$PY" ]; then
    echo "CheatDetector: PySide6 is required. Install Python 3.10+ and PySide6 (pip install PySide6 or your package manager), then run again." >&2
    exit 1
fi

if ! command -v jcmd >/dev/null 2>&1 && [ ! -x "${JAVA_HOME:-}/bin/jcmd" ]; then
    if [ -n "$PM" ]; then
        echo "CheatDetector: optional jcmd not found - trying to install a JDK ..." >&2
        pm_install "$PM" jdk-openjdk default-jdk-headless openjdk-17-jdk-headless java-21-openjdk-devel java-17-openjdk-devel java-21-openjdk-headless default-jdk || true
    fi
fi

if ! command -v debugfs >/dev/null 2>&1; then
    if [ -n "$PM" ]; then
        echo "CheatDetector: optional debugfs not found - trying to install e2fsprogs ..." >&2
        pm_install "$PM" e2fsprogs || true
    fi
fi

if ! command -v jcmd >/dev/null 2>&1 && [ ! -x "${JAVA_HOME:-}/bin/jcmd" ]; then
    echo "CheatDetector: jcmd still unavailable - JVM introspection will be skipped (install a JDK to enable it)." >&2
fi
if ! command -v debugfs >/dev/null 2>&1; then
    echo "CheatDetector: debugfs still unavailable - full ext deleted-inode scan will be skipped." >&2
fi

exec "$PY" -m cheatdetector "$@"
