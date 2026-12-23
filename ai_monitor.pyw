#!/usr/bin/env python3
"""
AI Monitor (AI Izleme) - Lightweight Floating Monitor (v1.0)
Monitors active rules, skills, built-in & custom subagents, and project protocols
for Google Antigravity, OpenAI Codex, and Anthropic Claude Code.

Features:
- Single cross-platform codebase for Windows, macOS, and Linux.
- Isolated per-platform state files (~/.ai-monitor/state_<platform>.json).
- Dedicated platform tab bar when 2+ platforms are connected.
- Auto-detects OS language on first run (TR / FA / JA / default EN).
- Inline How-It-Works (?) panel and language switcher without resizing the window.
- Live local RAM and offline context/token/rate-limit bars (zero cloud calls).
- Offline SHA-256 skill integrity baseline (detects quiet skill swaps even if timestamps are forged).
- Zero tokens, zero outbound network requests, low idle RAM.
"""

from __future__ import annotations

from contextlib import contextmanager
import fnmatch
import hashlib
import json
import locale
import math
import os
import plistlib
import re
import secrets
import shlex
import socket
import sqlite3
import stat
import sys
import tempfile
import threading
import time
from datetime import datetime
from pathlib import Path, PurePosixPath


def _safe_stderr_write(msg: str) -> None:
    """Writes to stderr safely even under consoleless Windows pythonw.exe where sys.stderr can be None."""
    stream = sys.stderr
    if stream is None:
        return
    try:
        stream.write(msg)
    except Exception:
        pass


try:
    import tkinter as tk
    import tkinter.font as tkfont
except ImportError:
    _safe_stderr_write(
        "AI Monitor / AI Izleme: Python 'tkinter' module is not installed.\n"
        "  Ubuntu/Debian: sudo apt install python3-tk\n"
        "  Fedora:        sudo dnf install python3-tkinter\n"
        "  Arch Linux:    sudo pacman -S tk\n"
        "  macOS:         brew install python-tk\n"
    )
    sys.exit(1)

try:
    import tomllib
except ImportError:
    tomllib = None  # type: ignore[assignment]

# Isletim sistemine uygun HiDPI ve yazi tipi secimi
if sys.platform == "win32":
    try:
        import ctypes

        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass
    UI_FONT = "Segoe UI"
elif sys.platform == "darwin":
    UI_FONT = "SF Pro Text"
else:
    UI_FONT = "DejaVu Sans"

WINDOWS_DEVICE_NAMES = {
    "con", "prn", "aux", "nul",
    *(f"com{i}" for i in range(1, 10)),
    *(f"lpt{i}" for i in range(1, 10)),
}

ALLOWED_STATE_KEYS = {
    "platform",
    "running",
    "conversation_id",
    "transcript_path",
    "workspace",
    "project_name",
    "model",
    "turn_id",
    "updated_at",
    "active_skills",
    "active_agents",
    "active_protocols",
    "last_event",
}


def _as_dict(val: object) -> dict:
    return val if isinstance(val, dict) else {}


def _safe_float(val: object, default: float = 0.0) -> float:
    if isinstance(val, bool) or val is None:
        return default
    try:
        f = float(val)  # type: ignore[arg-type]
        return f if math.isfinite(f) else default
    except Exception:
        return default


def _safe_int_val(val: object, default: int = 0) -> int:
    if isinstance(val, bool) or val is None:
        return default
    if isinstance(val, int):
        return val
    try:
        f = float(val)  # type: ignore[arg-type]
        return int(f) if math.isfinite(f) else default
    except Exception:
        return default


MAX_CONFIG_BYTES = 2 * 1024 * 1024


def is_reparse_or_symlink(path: Path) -> bool:
    """Detects symlinks AND Windows NTFS junctions / reparse points across Python 3.10+."""
    try:
        if path.is_symlink():
            return True
        is_junc = getattr(path, "is_junction", None)
        if callable(is_junc) and is_junc():
            return True
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode):
            return True
        file_attrs = getattr(st, "st_file_attributes", 0)
        reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
        return bool(file_attrs & reparse_flag)
    except FileNotFoundError:
        return False
    except OSError:
        return True


def is_remote_or_device_path(raw: str) -> bool:
    s = str(raw or "").strip()
    if not s:
        return True
    if s.startswith(("\\\\", "//")):
        return True
    base = os.path.basename(s.replace("\\", "/")).split(".")[0].lower()
    return base in WINDOWS_DEVICE_NAMES


def read_bounded_bytes_exact(path: Path, max_bytes: int) -> tuple[bool, bytes]:
    """Returns (ok, bytes); fails if path is remote, symlink/junction chain, unreadable, or exceeds max_bytes."""
    try:
        s = str(path)
        if is_remote_or_device_path(s) or has_reparse_chain(path, stop_at=HOME) or not path.is_file():
            return False, b""
        with path.open("rb") as f:
            chunk = f.read(max_bytes + 1)
        if len(chunk) > max_bytes:
            return False, b""
        return True, chunk
    except Exception:
        return False, b""


def read_bounded_bytes(path: Path, max_bytes: int) -> bytes:
    """Reads at most max_bytes from a regular non-UNC, non-reparse file before allocating strings."""
    try:
        s = str(path)
        if is_remote_or_device_path(s) or has_reparse_chain(path, stop_at=HOME) or not path.is_file():
            return b""
        with path.open("rb") as f:
            return f.read(max_bytes)
    except Exception:
        return b""


def read_bounded_text(path: Path, max_bytes: int) -> str:
    raw = read_bounded_bytes(path, max_bytes)
    return raw.decode("utf-8", errors="ignore") if raw else ""


def _is_strict_lexical_ancestor(ancestor: Path, descendant: Path) -> bool:
    anc_n = os.path.normcase(os.path.normpath(str(ancestor)))
    desc_n = os.path.normcase(os.path.normpath(str(descendant)))
    if anc_n == desc_n:
        return False
    try:
        Path(desc_n).relative_to(Path(anc_n))
        return True
    except ValueError:
        return False


def has_reparse_chain(path: Path, stop_at: Path | None = None) -> bool:
    """Checks path and every ancestor up to drive/filesystem root for symlinks/junctions."""
    if stop_at is not None and is_reparse_or_symlink(stop_at):
        return True
    cur = Path(os.path.normpath(str(path)))
    visited: set[str] = set()
    mac_sys_links = {"/var", "/tmp", "/etc"}
    while True:
        cur_norm = os.path.normcase(str(cur))
        if cur_norm in visited:
            break
        visited.add(cur_norm)
        if (
            sys.platform == "darwin"
            and stop_at is not None
            and str(cur) in mac_sys_links
            and _is_strict_lexical_ancestor(cur, stop_at)
        ):
            break
        if is_reparse_or_symlink(cur):
            return True
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
    return False


def _validated_root_dir(root_dir: Path, stop_at: Path | None = None) -> Path | None:
    """Returns resolved root_dir only when it is a local directory with no symlink/junction anywhere in its chain."""
    try:
        if is_remote_or_device_path(str(root_dir)):
            return None
        if has_reparse_chain(root_dir, stop_at=stop_at if stop_at is not None else HOME):
            return None
        if not root_dir.is_dir():
            return None
        return root_dir.resolve()
    except Exception:
        return None


def _resolve_inside_boundary(
    candidate: Path,
    boundary_resolved: Path,
    boundary_raw: Path | None = None,
) -> Path | None:
    """Verifies candidate is a regular file with no symlink/junction chain and stays inside boundary_resolved."""
    try:
        if is_remote_or_device_path(str(candidate)):
            return None
        if has_reparse_chain(candidate, stop_at=boundary_raw if boundary_raw is not None else boundary_resolved):
            return None
        res = candidate.resolve()
        res.relative_to(boundary_resolved)
        return res if res.is_file() else None
    except Exception:
        return None


def _safe_rglob_files(root_dir: Path, filename_glob: str, boundary_root: Path) -> list[Path]:
    """Walks root_dir without descending into symlinks or NTFS junctions and keeps only files inside boundary_root."""
    out: list[Path] = []
    b_res = _validated_root_dir(boundary_root)
    if b_res is None:
        return out
    r_res = _validated_root_dir(root_dir, stop_at=boundary_root)
    if r_res is None:
        return out
    try:
        r_res.relative_to(b_res)
    except Exception:
        return out
    pat_low = filename_glob.lower()
    for cur_dir, dirs, files in os.walk(str(root_dir), followlinks=False):
        cur_p = Path(cur_dir)
        dirs[:] = [d for d in sorted(dirs, key=str.lower) if not is_reparse_or_symlink(cur_p / d)]
        for fn in sorted(files, key=str.lower):
            if fnmatch.fnmatch(fn.lower(), pat_low):
                res_f = _resolve_inside_boundary(cur_p / fn, b_res, boundary_raw=boundary_root)
                if res_f is not None:
                    out.append(res_f)
    return out


def _safe_rglob_dirs(root_dir: Path, target_dirname_low: str, boundary_root: Path) -> list[Path]:
    """Finds subdirectories matching target_dirname_low without crossing symlinks or NTFS junctions."""
    out: list[Path] = []
    b_res = _validated_root_dir(boundary_root)
    if b_res is None:
        return out
    r_res = _validated_root_dir(root_dir, stop_at=boundary_root)
    if r_res is None:
        return out
    try:
        r_res.relative_to(b_res)
    except Exception:
        return out
    for cur_dir, dirs, _files in os.walk(str(root_dir), followlinks=False):
        cur_p = Path(cur_dir)
        kept_dirs: list[str] = []
        for d in sorted(dirs, key=str.lower):
            dp = cur_p / d
            if is_reparse_or_symlink(dp):
                continue
            try:
                dp.resolve().relative_to(b_res)
            except Exception:
                continue
            kept_dirs.append(d)
            if d.lower() == target_dirname_low:
                out.append(dp)
        dirs[:] = kept_dirs
    return out


def _resolve_env_config_dir(env_key: str, fallback: Path) -> Path:
    raw = os.environ.get(env_key, "").strip()
    if not raw:
        return fallback
    p = Path(raw).expanduser()
    if not p.is_absolute() or is_remote_or_device_path(str(p)):
        return fallback
    try:
        if has_reparse_chain(p, stop_at=fallback.parent):
            return fallback
        if p.exists() and not p.is_dir():
            return fallback
    except Exception:
        return fallback
    return p


HOME = Path.home()
BASE_DIR = HOME / ".ai-monitor"
LAST_ACTIVE_FILE = BASE_DIR / "last_active.json"
PREFS_FILE = BASE_DIR / "settings.json"
LOCAL_OVERRIDES_FILE = BASE_DIR / "local_descriptions.json"
SKILL_HASHES_FILE = BASE_DIR / "skill_hashes.json"
IPC_TOKEN_FILE = BASE_DIR / ".ipc_token"
MAX_SKILL_HASH_BYTES = 512 * 1024
SKILL_INTEGRITY_POLL_TICKS = 66
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

# Platform klasorleri (yalnizca dogrulanmis mutlak yerel ortam degiskenleri kabul edilir)
GEMINI_CONFIG = HOME / ".gemini" / "config"
AG_BRAIN_DIR = HOME / ".gemini" / "antigravity" / "brain"
BUILTIN_SKILLS_DIR = HOME / ".gemini" / "antigravity" / "builtin" / "skills"
CODEX_CONFIG = _resolve_env_config_dir("CODEX_HOME", HOME / ".codex")
CLAUDE_CONFIG = _resolve_env_config_dir("CLAUDE_CONFIG_DIR", HOME / ".claude")


def trusted_global_roots() -> list[Path]:
    roots: list[Path] = []
    for cand in (
        HOME / ".gemini",
        HOME / ".codex",
        HOME / ".claude",
        HOME / ".agents",
        CODEX_CONFIG,
        CLAUDE_CONFIG,
    ):
        res = _validated_root_dir(cand)
        if res is not None and res not in roots:
            roots.append(res)
    return roots


def resolve_within_roots(candidate: str, allowed_roots: list[Path]) -> Path | None:
    if not candidate or is_remote_or_device_path(candidate):
        return None
    try:
        p = Path(candidate)
        if not p.is_absolute() or has_reparse_chain(p, stop_at=HOME):
            return None
        resolved = p.resolve()
        for root in allowed_roots:
            try:
                resolved.relative_to(root)
                if resolved.is_file():
                    return resolved
            except ValueError:
                continue
    except Exception:
        return None
    return None


def _pid_is_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name != "nt":
        try:
            os.kill(pid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        except OSError:
            return False
    try:
        import ctypes

        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        handle = ctypes.windll.kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return ctypes.windll.kernel32.GetLastError() == 5
        try:
            code = ctypes.c_ulong(0)
            if ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return code.value == STILL_ACTIVE
            return True
        finally:
            ctypes.windll.kernel32.CloseHandle(handle)
    except Exception:
        return False


def _try_remove_dead_stale_lock(lock_p: Path, stale_after_sec: float = 4.0) -> bool:
    """Removes a lock file older than stale_after_sec ONLY if its recorded PID is no longer alive."""
    try:
        st = os.lstat(lock_p)
        if stat.S_ISLNK(st.st_mode):
            return False
        if (time.time() - st.st_mtime) <= stale_after_sec:
            return False
        with lock_p.open("rb") as f:
            raw = f.read(64).decode("ascii", errors="ignore").strip()
        pid_part = raw.split(":", 1)[0].strip()
        if pid_part.isdigit() and _pid_is_alive(int(pid_part)):
            return False
        cur_st = os.lstat(lock_p)
        if (cur_st.st_dev, cur_st.st_ino) != (st.st_dev, st.st_ino):
            return False
        lock_p.unlink()
        return True
    except Exception:
        return False


@contextmanager
def platform_state_lock(platform: str, timeout_sec: float = 0.35):
    """Short-lived per-platform lock shared with hook_observer.py; never steals a live holder's lock."""
    safe_p = re.sub(r"[^a-z0-9_-]", "", (platform or "antigravity").lower()) or "antigravity"
    lock_p = BASE_DIR / f".lock_{safe_p}"
    acquired_fd: int | None = None
    lock_token = f"{os.getpid()}:{secrets.token_hex(8)}"
    my_id: tuple[int, int] | None = None
    try:
        if not has_reparse_chain(BASE_DIR, stop_at=HOME):
            BASE_DIR.mkdir(parents=True, exist_ok=True)
            deadline = time.monotonic() + timeout_sec
            while time.monotonic() < deadline:
                try:
                    acquired_fd = os.open(str(lock_p), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                    os.write(acquired_fd, lock_token.encode("ascii"))
                    try:
                        st_mine = os.fstat(acquired_fd)
                        my_id = (st_mine.st_dev, st_mine.st_ino)
                    except OSError:
                        my_id = None
                    break
                except (FileExistsError, PermissionError):
                    if _try_remove_dead_stale_lock(lock_p):
                        continue
                    time.sleep(0.01)
                except Exception:
                    break
    except Exception:
        acquired_fd = None
    try:
        yield acquired_fd is not None
    finally:
        if acquired_fd is not None:
            if os.name != "nt":
                try:
                    if my_id is not None:
                        cur_st = os.lstat(lock_p)
                        if (cur_st.st_dev, cur_st.st_ino) == my_id:
                            lock_p.unlink()
                except Exception:
                    pass
                try:
                    os.close(acquired_fd)
                except Exception:
                    pass
            else:
                try:
                    os.close(acquired_fd)
                except Exception:
                    pass
                try:
                    can_unlink = False
                    cur_st = os.lstat(lock_p)
                    if my_id is not None and my_id[1] != 0 and (cur_st.st_dev, cur_st.st_ino) != my_id:
                        can_unlink = False
                    else:
                        with lock_p.open("rb") as f:
                            can_unlink = f.read(64).decode("ascii", errors="ignore").strip() == lock_token
                    if can_unlink:
                        lock_p.unlink()
                except Exception:
                    pass


def parse_wake_port() -> int:
    try:
        raw = os.environ.get("AI_MONITOR_WAKE_PORT") or os.environ.get("AI_IZLEME_WAKE_PORT") or "47831"
        p = int(raw)
        return p if 1024 <= p <= 65535 else 47831
    except Exception:
        return 47831


WAKE_PORT = parse_wake_port()
HOOK_RUNNING_TIMEOUT_SEC = 180.0
MIN_OPEN_HEIGHT = 180
COLLAPSED_HEIGHT = 40
PLATFORM_ORDER = ["antigravity", "codex", "claude"]
PLATFORM_LABELS = {
    "antigravity": "Antigravity",
    "codex": "Codex",
    "claude": "Claude",
}
PLATFORM_FULL = {
    "antigravity": "Antigravity",
    "codex": "OpenAI Codex",
    "claude": "Claude Code",
}

LANG_ORDER = ["tr", "en", "fa", "ja"]
LANG_NAMES = {
    "tr": "Türkçe",
    "en": "English",
    "fa": "فارسی",
    "ja": "日本語",
}


def detect_system_language() -> str:
    """Ilk acilista sistem dilini algilar: TR, FA, JA veya varsayilan EN."""
    if sys.platform == "win32":
        try:
            import ctypes

            lcid = ctypes.windll.kernel32.GetUserDefaultUILanguage()
            primary = lcid & 0x3FF
            if primary == 0x1F:  # Turkish
                return "tr"
            if primary == 0x29:  # Persian (Farsi)
                return "fa"
            if primary == 0x11:  # Japanese
                return "ja"
        except Exception:
            pass
    elif sys.platform == "darwin":
        try:
            gpref = HOME / "Library" / "Preferences" / ".GlobalPreferences.plist"
            raw_b = read_bounded_bytes(gpref, 131072)
            if raw_b:
                pdata = plistlib.loads(raw_b)
                langs = pdata.get("AppleLanguages") if isinstance(pdata, dict) else None
                if isinstance(langs, list) and langs:
                    first_lang = str(langs[0]).strip().lower()
                    if first_lang.startswith("tr"):
                        return "tr"
                    if first_lang.startswith("fa"):
                        return "fa"
                    if first_lang.startswith("ja"):
                        return "ja"
                    return "en"
        except Exception:
            pass

    candidates = [
        os.environ.get("LC_ALL", ""),
        os.environ.get("LC_MESSAGES", ""),
        os.environ.get("LANG", ""),
    ]
    try:
        loc = locale.getlocale()[0]
        if loc:
            candidates.append(loc)
    except Exception:
        pass

    for c in candidates:
        low = str(c).strip().lower()
        if not low:
            continue
        if low.startswith(("tr", "turkish")):
            return "tr"
        if low.startswith(("fa", "persian", "farsi")):
            return "fa"
        if low.startswith(("ja", "japanese")):
            return "ja"
    return "en"


def format_copy_value(kind: str, name: str, platform: str = "antigravity") -> str:
    """Aktif platformun sozdizimine gore sohbete hazir kopyalama metni uretir."""
    clean = (name or "").strip()
    if not clean:
        return ""
    plat = (platform or "antigravity").lower()
    if kind == "skill":
        if plat == "codex":
            return f"${clean}"
        return f"/{clean}"
    if kind in ("rule", "protocol"):
        if any(ch.isspace() for ch in clean):
            return f'@"{clean}"'
        return f"@{clean}"
    return clean


def state_file_for(platform: str) -> Path:
    return BASE_DIR / f"state_{platform}.json"


def _state_base_is_safe() -> bool:
    return not is_remote_or_device_path(str(BASE_DIR)) and not has_reparse_chain(BASE_DIR, stop_at=HOME)


def _state_file_mtime(path: Path, *, base_safe: bool) -> float | None:
    """Check a direct child of the validated state directory without following the final link."""
    if not base_safe or path.parent != BASE_DIR:
        return None
    try:
        info = os.lstat(path)
    except OSError:
        return None
    file_attrs = getattr(info, "st_file_attributes", 0)
    if not stat.S_ISREG(info.st_mode) or file_attrs & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400):
        return None
    return info.st_mtime


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key: {k}")
        out[k] = v
    return out


def _reject_nonfinite_json_constant(val: str) -> object:
    raise ValueError(f"Non-standard JSON constant: {val}")


def _parse_finite_json_float(val: str) -> float:
    f = float(val)
    if not math.isfinite(f):
        raise ValueError(f"Non-finite JSON number: {val}")
    return f


def _is_case_sensitive_home(home: Path) -> bool:
    if sys.platform != "win32" or isinstance(home, PurePosixPath):
        return True
    s = str(home)
    return s.startswith("/") and not (len(s) >= 3 and s[1] == ":")


def _norm_cmp_path(raw: str, case_sensitive: bool = False) -> str:
    s = raw.strip()
    if not case_sensitive:
        s = s.replace("\\", "/")
    while "//" in s:
        s = s.replace("//", "/")
    s = s.rstrip("/")
    return s if case_sensitive else s.lower()


def _split_command_tokens(cmd: str, posix_mode: bool = False) -> list[str]:
    """Splits Windows or POSIX command strings without mangling Windows backslashes (e.g. \\$dir)."""
    s = cmd.strip()
    if not s or "\n" in s or "\r" in s:
        return []
    if posix_mode:
        try:
            return shlex.split(s, posix=True)
        except ValueError:
            return []
    tokens: list[str] = []
    i = 0
    n = len(s)
    while i < n:
        while i < n and s[i].isspace():
            i += 1
        if i >= n:
            break
        buf: list[str] = []
        in_sq = False
        in_dq = False
        while i < n:
            ch = s[i]
            if in_sq:
                if ch == "'":
                    in_sq = False
                else:
                    buf.append(ch)
                i += 1
            elif in_dq:
                if ch == '"':
                    in_dq = False
                    i += 1
                elif ch == "\\" and i + 1 < n and s[i + 1] == '"':
                    buf.append('"')
                    i += 2
                else:
                    buf.append(ch)
                    i += 1
            else:
                if ch.isspace():
                    break
                if ch == "'":
                    in_sq = True
                    i += 1
                elif ch == '"':
                    in_dq = True
                    i += 1
                else:
                    buf.append(ch)
                    i += 1
        if in_sq or in_dq:
            return []
        tokens.append("".join(buf))
    return tokens


def _looks_like_python_exe(exe_tok: str) -> bool:
    base = os.path.basename(exe_tok.replace("\\", "/")).lower()
    if not base:
        return False
    cur_base = os.path.basename(sys.executable.replace("\\", "/")).lower()
    if cur_base and base == cur_base:
        return True
    return bool(re.fullmatch(r"(?:python(?:w)?|pypy)(?:\d+(?:\.\d+)*)?(?:t|d|td|m|u|_d|_t)?(?:\.exe)?", base))


def _extract_platform_tail(tokens: list[str]) -> str | None:
    if not tokens:
        return ""
    if len(tokens) == 2 and tokens[0] == "--platform" and tokens[1].lower() in PLATFORM_ORDER:
        return tokens[1].lower()
    if len(tokens) == 1 and tokens[0].startswith("--platform="):
        p = tokens[0].split("=", 1)[1].lower()
        return p if p in PLATFORM_ORDER else None
    return None


def is_our_single_handler(
    handler: object,
    home: Path | None = None,
    expected_platform: str | None = None,
) -> bool:
    if not isinstance(handler, dict):
        return False
    htype = handler.get("type")
    if htype is not None and htype != "command":
        return False
    cmd = handler.get("command")
    if not isinstance(cmd, str) or not cmd.strip() or "\n" in cmd or "\r" in cmd:
        return False
    h_ref = home if home is not None else HOME
    cs = _is_case_sensitive_home(h_ref)
    allowed = {
        _norm_cmp_path(str(h_ref / ".ai-monitor" / "hook_observer.py"), cs),
        _norm_cmp_path(str(h_ref / ".ai-monitor" / "hook_izleyici.py"), cs),
        _norm_cmp_path(str(h_ref / ".ai-izleme" / "hook_izleyici.py"), cs),
    }
    if home is None:
        allowed.add(_norm_cmp_path(str(BASE_DIR / "hook_observer.py"), cs))
        allowed.add(_norm_cmp_path(str(BASE_DIR / "hook_izleyici.py"), cs))

    script_norm = ""
    plat_val: str | None = None
    args = handler.get("args")
    if args is not None:
        if not isinstance(args, list) or not args or not all(isinstance(a, str) for a in args):
            return False
        if not _looks_like_python_exe(cmd.strip()):
            return False
        script_norm = _norm_cmp_path(args[0], cs)
        plat_val = _extract_platform_tail(args[1:])
    else:
        toks = _split_command_tokens(cmd, posix_mode=cs)
        if not toks:
            return False
        if _norm_cmp_path(toks[0], cs) in allowed:
            script_norm = _norm_cmp_path(toks[0], cs)
            plat_val = _extract_platform_tail(toks[1:])
        elif len(toks) >= 2 and _looks_like_python_exe(toks[0]):
            script_norm = _norm_cmp_path(toks[1], cs)
            plat_val = _extract_platform_tail(toks[2:])
        else:
            return False

    if plat_val is None or script_norm not in allowed:
        return False
    if expected_platform is not None:
        exp = expected_platform.lower()
        if plat_val == "":
            return exp == "antigravity"
        return plat_val == exp
    return True


_HOOK_CFG_CACHE: dict[str, tuple[tuple[int, int], bool]] = {}


def hook_config_has_monitor(cfg_path: Path, platform: str) -> bool:
    """Checks parsed JSON structure (cached by mtime_ns+size) to confirm enabled AI Monitor hooks are registered."""
    key = f"{platform}:{cfg_path}"
    try:
        if (
            is_remote_or_device_path(str(cfg_path))
            or has_reparse_chain(cfg_path, stop_at=HOME)
            or not cfg_path.is_file()
        ):
            sig = (0, 0)
        else:
            st = cfg_path.stat()
            sig = (int(st.st_mtime_ns), int(st.st_size))
    except Exception:
        sig = (0, 0)
    if sig == (0, 0):
        _HOOK_CFG_CACHE[key] = ((0, 0), False)
        return False
    cached = _HOOK_CFG_CACHE.get(key)
    if cached is not None and cached[0] == sig:
        return cached[1]

    found = False
    try:
        ok_b, raw_b = read_bounded_bytes_exact(cfg_path, MAX_CONFIG_BYTES)
        raw_txt = raw_b.decode("utf-8-sig").strip() if ok_b else ""
        if raw_txt:
            data = json.loads(
                raw_txt,
                object_pairs_hook=_reject_duplicate_json_keys,
                parse_constant=_reject_nonfinite_json_constant,
                parse_float=_parse_finite_json_float,
            )
            if isinstance(data, dict):
                if platform == "antigravity":
                    for bname in ("ai-monitor", "ai-izleme"):
                        blk = data.get(bname)
                        if isinstance(blk, dict) and blk.get("enabled") is not False:
                            for ev_list in blk.values():
                                if isinstance(ev_list, list):
                                    for item in ev_list:
                                        if is_our_single_handler(item, expected_platform="antigravity"):
                                            found = True
                                            break
                                        if isinstance(item, dict) and isinstance(item.get("hooks"), list):
                                            if any(
                                                is_our_single_handler(h, expected_platform="antigravity")
                                                for h in item["hooks"]
                                            ):
                                                found = True
                                                break
                                if found:
                                    break
                else:
                    if platform == "claude" and data.get("disableAllHooks") is True:
                        found = False
                    else:
                        hooks_obj = data.get("hooks")
                        if isinstance(hooks_obj, dict):
                            for ev_list in hooks_obj.values():
                                if isinstance(ev_list, list):
                                    for grp in ev_list:
                                        if is_our_single_handler(grp, expected_platform=platform):
                                            found = True
                                            break
                                        if isinstance(grp, dict) and isinstance(grp.get("hooks"), list):
                                            if any(
                                                is_our_single_handler(h, expected_platform=platform)
                                                for h in grp["hooks"]
                                            ):
                                                found = True
                                                break
                                if found:
                                    break
    except Exception:
        found = False

    if len(_HOOK_CFG_CACHE) > 16:
        _HOOK_CFG_CACHE.clear()
    _HOOK_CFG_CACHE[key] = (sig, found)
    return found


def claude_hooks_installed() -> bool:
    """~/.claude/settings.json icinde gecerli AI Monitor kancasi olup olmadigini denetler."""
    return hook_config_has_monitor(CLAUDE_CONFIG / "settings.json", "claude")


def _codex_has_local_footprint() -> bool:
    cx_res = _validated_root_dir(CODEX_CONFIG)
    if cx_res is None:
        return False
    if _resolve_inside_boundary(CODEX_CONFIG / "sqlite" / "codex.db", cx_res, boundary_raw=CODEX_CONFIG) is not None:
        return True
    sess_dir = CODEX_CONFIG / "sessions"
    if not has_reparse_chain(sess_dir, stop_at=CODEX_CONFIG) and sess_dir.is_dir():
        try:
            if any(True for _ in sess_dir.iterdir()):
                return True
        except Exception:
            pass
    return False


def discover_connected_platforms() -> list[str]:
    """Gercek kancasi kurulu, durum dosyasi veya aktif oturum izi bulunan platformlari listeler."""
    connected: list[str] = []
    base_res = _validated_root_dir(BASE_DIR)
    gem_res = _validated_root_dir(GEMINI_CONFIG)

    def _has_safe_state(plat: str) -> bool:
        if base_res is None:
            return False
        return _resolve_inside_boundary(state_file_for(plat), base_res, boundary_raw=BASE_DIR) is not None

    checks = {
        "antigravity": (
            _has_safe_state("antigravity")
            or hook_config_has_monitor(GEMINI_CONFIG / "hooks.json", "antigravity")
            or (
                gem_res is not None
                and _resolve_inside_boundary(GEMINI_CONFIG / "GEMINI.md", gem_res, boundary_raw=GEMINI_CONFIG) is not None
            )
            or (
                gem_res is not None
                and not is_reparse_or_symlink(GEMINI_CONFIG / "skills")
                and (GEMINI_CONFIG / "skills").is_dir()
            )
        ),
        "codex": (
            _has_safe_state("codex")
            or hook_config_has_monitor(CODEX_CONFIG / "hooks.json", "codex")
            or _codex_has_local_footprint()
        ),
        "claude": (
            _has_safe_state("claude")
            or claude_hooks_installed()
        ),
    }
    for p in PLATFORM_ORDER:
        if checks.get(p):
            connected.append(p)
    return connected or ["antigravity"]


def _open_sqlite_ro(db_path: Path, boundary_root: Path | None = None) -> sqlite3.Connection | None:
    """Yerel SQLite veritabanini yalnizca salt-okunur (mode=ro, yazma izinsiz) ve junction korumali acar."""
    if is_remote_or_device_path(str(db_path)):
        return None
    if boundary_root is not None:
        b_res = _validated_root_dir(boundary_root)
        if b_res is None:
            return None
        res_db = _resolve_inside_boundary(db_path, b_res, boundary_raw=boundary_root)
    else:
        if has_reparse_chain(db_path, stop_at=HOME) or not db_path.is_file():
            return None
        try:
            res_db = db_path.resolve()
        except Exception:
            return None
    if res_db is None:
        return None
    try:
        return sqlite3.connect(f"{res_db.as_uri()}?mode=ro", uri=True, timeout=0.25)
    except Exception:
        return None


def _collect_chatgpt_project_names(obj, pid_map: dict[str, tuple[str, str]], depth: int = 0) -> None:
    if depth > 7 or obj is None:
        return
    if isinstance(obj, dict):
        pid = obj.get("id")
        pname = obj.get("name")
        if isinstance(pid, str) and pid.startswith("g-p-") and isinstance(pname, str) and pname.strip():
            prev = pid_map.get(pid)
            if not prev or not prev[0]:
                pid_map[pid] = (pname.strip(), prev[1] if prev else "")
        for v in obj.values():
            _collect_chatgpt_project_names(v, pid_map, depth + 1)
    elif isinstance(obj, list):
        for it in obj:
            _collect_chatgpt_project_names(it, pid_map, depth + 1)


def load_codex_project_maps() -> tuple[dict[str, str], dict[str, tuple[str, str]]]:
    """~/.codex/.codex-global-state.sqlite (ve eski .json yedegi) icinden yol -> proje adi
    ve ChatGPT proje kimligi -> (proje adi, yerel kok yol) eslemelerini okur."""
    path_map: dict[str, str] = {}
    pid_map: dict[str, tuple[str, str]] = {}

    def ingest_local_projects(local_projs) -> None:
        if not isinstance(local_projs, dict):
            return
        for proj in local_projs.values():
            if not isinstance(proj, dict):
                continue
            pname = str(proj.get("name") or "").strip()
            roots = proj.get("rootPaths") or []
            first_root = ""
            if pname and isinstance(roots, list):
                for rp in roots:
                    if isinstance(rp, str) and rp.strip() and not is_remote_or_device_path(rp):
                        norm_rp = os.path.normpath(rp.strip())
                        if not first_root:
                            first_root = norm_rp
                        path_map[os.path.normcase(norm_rp)] = pname
            cg_pid = str(_as_dict(proj.get("chatGptBacking")).get("projectId") or "").strip()
            if cg_pid and pname:
                pid_map[cg_pid] = (pname, first_root)

    cx_res = _validated_root_dir(CODEX_CONFIG)
    if cx_res is None:
        return path_map, pid_map

    gs_json = _resolve_inside_boundary(
        CODEX_CONFIG / ".codex-global-state.json", cx_res, boundary_raw=CODEX_CONFIG
    )
    raw_gs = read_bounded_text(gs_json, 524288) if gs_json is not None else ""
    if raw_gs:
        try:
            data = json.loads(raw_gs)
            if isinstance(data, dict):
                ingest_local_projects(data.get("local-projects"))
        except Exception:
            pass

    con = _open_sqlite_ro(CODEX_CONFIG / ".codex-global-state.sqlite", boundary_root=CODEX_CONFIG)
    if con is not None:
        try:
            row = con.execute(
                "SELECT value FROM settings WHERE scope='global' AND key='local-projects' LIMIT 1"
            ).fetchone()
            if row and isinstance(row[0], str) and len(row[0]) <= 1048576:
                ingest_local_projects(json.loads(row[0]))
            for (raw_val,) in con.execute(
                "SELECT value FROM settings WHERE key='chatgpt-sidebar-state-v2' LIMIT 4"
            ).fetchall():
                if isinstance(raw_val, str) and raw_val and len(raw_val) <= 1048576:
                    try:
                        _collect_chatgpt_project_names(json.loads(raw_val), pid_map)
                    except Exception:
                        pass
        except Exception:
            pass
        finally:
            try:
                con.close()
            except Exception:
                pass

    return path_map, pid_map


def read_codex_sqlite_activity(
    path_map: dict[str, str],
    pid_map: dict[str, tuple[str, str]],
) -> dict:
    """~/.codex/sqlite/codex.db icindeki en son sohbeti ve aktif turu salt-okunur okur."""
    con = _open_sqlite_ro(CODEX_CONFIG / "sqlite" / "codex.db", boundary_root=CODEX_CONFIG)
    if con is None:
        return {}
    try:
        now_ts = datetime.now().timestamp()
        active_tid = ""
        active_ts = 0.0
        try:
            arow = con.execute(
                "SELECT thread_id, observed_at_ms FROM active_chat_turns ORDER BY observed_at_ms DESC LIMIT 1"
            ).fetchone()
            if arow and arow[0]:
                obs_s = _safe_float(arow[1], 0.0) / 1000.0
                if obs_s > 0.0 and (now_ts - obs_s) < HOOK_RUNNING_TIMEOUT_SEC:
                    active_tid = str(arow[0])
                    active_ts = obs_s
        except Exception:
            pass

        row = None
        if active_tid:
            row = con.execute(
                "SELECT thread_id, display_title, source_updated_at, cwd, source_kind, project_id "
                "FROM local_thread_catalog WHERE thread_id=? LIMIT 1",
                (active_tid,),
            ).fetchone()
        if row is None:
            row = con.execute(
                "SELECT thread_id, display_title, source_updated_at, cwd, source_kind, project_id "
                "FROM local_thread_catalog ORDER BY source_updated_at DESC LIMIT 1"
            ).fetchone()
        if not row:
            return {}

        tid, title, upd_at, cwd, src_kind, proj_id = row
        upd_ts = max(_safe_float(upd_at, 0.0), active_ts)
        src_low = str(src_kind or "").strip().lower()
        title_s = str(title or "").strip()
        pid_s = str(proj_id or "").strip()
        raw_cwd = str(cwd or "").strip()
        cwd_s = os.path.normpath(raw_cwd) if (raw_cwd and not is_remote_or_device_path(raw_cwd)) else ""
        is_cloud = (src_low == "chatgpt") or (not cwd_s and bool(pid_s))

        if not is_cloud:
            return {
                "cloud_chat": False,
                "thread_id": str(tid or ""),
                "updated_at": upd_ts,
                "running": bool(active_tid) and (str(tid) == active_tid),
                "workspace": cwd_s,
                "project_name": path_map.get(os.path.normcase(cwd_s), "") if cwd_s else "",
            }

        p_info = pid_map.get(pid_s) if pid_s else None
        pname = (p_info[0] if p_info and p_info[0] else "") or title_s or "ChatGPT"
        is_run = (bool(active_tid) and (str(tid) == active_tid)) or (upd_ts > 0.0 and (now_ts - upd_ts) < 25.0)
        return {
            "platform": "codex",
            "running": is_run,
            "conversation_id": str(tid or ""),
            "workspace": "",
            "project_name": pname,
            "cloud_chat": True,
            "cloud_title": title_s,
            "updated_at": upd_ts,
            "active_skills": {},
            "active_agents": {},
            "active_protocols": {},
            "last_event": "codex_cloud_chat",
        }
    except Exception:
        return {}
    finally:
        try:
            con.close()
        except Exception:
            pass


_ROLLOUT_STEM_RE = re.compile(r"^rollout-\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}-(.+)$")


def _extract_codex_conv_id(raw: str) -> str:
    """Extracts the exact thread/conversation identifier from a Codex thread_id or rollout filename stem."""
    s = str(raw or "").strip()
    if not s:
        return ""
    m = _ROLLOUT_STEM_RE.match(s)
    return m.group(1).strip() if m else s


def find_newest_codex_session(preferred_tid: str = "", *, search_archive: bool = True) -> tuple[Path | None, float]:
    """~/.codex/sessions icindeki aktif thread_id eslesmesini veya en guncel rollout-*.jsonl dosyasini bulur."""
    codex_res = _validated_root_dir(CODEX_CONFIG)
    if codex_res is None:
        return None, 0.0
    sess_root = CODEX_CONFIG / "sessions"
    sess_res = _validated_root_dir(sess_root, stop_at=CODEX_CONFIG)
    if sess_res is None:
        return None, 0.0
    try:
        sess_res.relative_to(codex_res)
    except Exception:
        return None, 0.0

    best_path: Path | None = None
    best_mtime = 0.0
    tid_path: Path | None = None
    tid_mtime = 0.0
    tid_clean = preferred_tid.strip() if re.fullmatch(r"[A-Za-z0-9_-]{6,80}", preferred_tid.strip()) else ""

    def scan_directory(directory: Path) -> None:
        # Rank by non-following metadata. Resolve only the winner before using it.
        nonlocal best_path, best_mtime, tid_path, tid_mtime
        if directory != sess_root and has_reparse_chain(directory, stop_at=sess_root):
            return
        try:
            with os.scandir(directory) as entries:
                for entry in entries:
                    if not entry.name.lower().endswith(".jsonl") or is_remote_or_device_path(entry.name):
                        continue
                    try:
                        info = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    attrs = getattr(info, "st_file_attributes", 0)
                    if not stat.S_ISREG(info.st_mode) or attrs & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400):
                        continue
                    mt = info.st_mtime
                    if mt > best_mtime:
                        best_path, best_mtime = Path(entry.path), mt
                    if tid_clean and mt > tid_mtime and _extract_codex_conv_id(entry.name[:-6]) == tid_clean:
                        tid_path, tid_mtime = Path(entry.path), mt
        except OSError:
            return

    try:
        scan_directory(sess_root)

        years = sorted(
            [d for d in sess_root.iterdir() if d.name.isdigit() and not is_reparse_or_symlink(d) and d.is_dir()],
            key=lambda p: p.name,
            reverse=True,
        )
        checked_days = 0
        for y in years[:3]:
            months = sorted(
                [d for d in y.iterdir() if not is_reparse_or_symlink(d) and d.is_dir() and d.name.isdigit()],
                key=lambda p: p.name,
                reverse=True,
            )
            for m in months[:4]:
                days = sorted(
                    [d for d in m.iterdir() if not is_reparse_or_symlink(d) and d.is_dir() and d.name.isdigit()],
                    key=lambda p: p.name,
                    reverse=True,
                )
                for day in days:
                    scan_directory(day)
                    checked_days += 1
                    if checked_days >= 14:
                        break
                if checked_days >= 14:
                    break
            if checked_days >= 14:
                break

        if search_archive and tid_clean and tid_path is None:
            for hit in _safe_rglob_files(sess_root, f"*{tid_clean}*.jsonl", sess_root):
                if _extract_codex_conv_id(hit.stem) == tid_clean:
                    tid_path = hit
                    break
    except Exception:
        pass
    for candidate in (tid_path, best_path):
        if candidate is not None:
            resolved = _resolve_inside_boundary(candidate, sess_res, boundary_raw=sess_root)
            if resolved is not None:
                try:
                    return resolved, resolved.stat().st_mtime
                except OSError:
                    continue
    return None, 0.0


NON_PROTOCOL_MD_FILES = {
    "skill.md", "agent.md", "gemini.md", "agents.md", "agents.override.md",
    "claude.md", "claude.local.md", "readme.md", "license.md",
}


def is_non_protocol_md(base_low: str) -> bool:
    return base_low in NON_PROTOCOL_MD_FILES or base_low.startswith("readme.")


def read_jsonl_tail_lines_with_offsets(path: Path, max_bytes: int = 131072) -> tuple[int, list[tuple[int, str]]]:
    """Buyuk .jsonl kuyrugunu her satirin dosya sonu bayt konumuyla birlikte sinirli bellekle okur."""
    if is_remote_or_device_path(str(path)) or has_reparse_chain(path, stop_at=HOME):
        return 0, []
    with path.open("rb") as f:
        sz = f.seek(0, os.SEEK_END)
        off = max(0, sz - max_bytes)
        f.seek(off)
        chunk = f.read(max_bytes)
    raw_lines = chunk.splitlines(keepends=True)
    out: list[tuple[int, str]] = []
    pos = off
    for idx, bline in enumerate(raw_lines):
        pos += len(bline)
        if off > 0 and idx == 0:
            continue
        out.append((pos, bline.decode("utf-8", errors="ignore").rstrip("\r\n")))
    return sz, out


def read_jsonl_tail_lines(path: Path, max_bytes: int = 131072) -> list[str]:
    """Buyuk .jsonl oturum/transkript dosyalarinin yalnizca son kuyrugunu sinirli bellekle okur."""
    _sz, pairs = read_jsonl_tail_lines_with_offsets(path, max_bytes=max_bytes)
    return [line for _pos, line in pairs]


def _is_plausible_codex_skill_token(token: str) -> bool:
    """Para tutari ($250) ve buyuk harfli ortam degiskenlerini ($HOME, $PATH) yetenek cagrisi saymaz."""
    if not token or not token[0].isalpha():
        return False
    if token.isupper() and any(ch.isalpha() for ch in token):
        return False
    return True


def _parse_event_timestamp(ev: dict) -> float | None:
    raw_ts = ev.get("timestamp")
    if raw_ts is None or isinstance(raw_ts, bool):
        return None
    if isinstance(raw_ts, (int, float)):
        f = float(raw_ts)
        if not math.isfinite(f) or f <= 0.0:
            return None
        return f / 1000.0 if f > 1e11 else f
    if isinstance(raw_ts, str):
        s = raw_ts.strip()
        if not s:
            return None
        try:
            if s.endswith("Z"):
                s = s[:-1] + "+00:00"
            return datetime.fromisoformat(s).timestamp()
        except Exception:
            return None
    return None


def _extract_codex_turn_activity(
    turn_events: list[dict],
    state: dict,
    mtime: float,
    event_offsets: list[int] | None = None,
    clear_watermark: tuple[int, float] | None = None,
) -> bool:
    """Son turdaki Codex olaylarindan yetenek, vekil ve protokolleri guvenli kok sinirlariyla cikarir."""
    completed = False
    ws = str(state.get("workspace") or "")
    ws_root: Path | None = None
    if ws and not is_remote_or_device_path(ws):
        try:
            wp = Path(ws)
            if wp.is_absolute() and not has_reparse_chain(wp, stop_at=HOME) and wp.is_dir():
                ws_root = wp.resolve()
        except Exception:
            ws_root = None

    allowed_roots = list(trusted_global_roots())
    if ws_root is not None:
        allowed_roots.insert(0, ws_root)

    for idx, ev in enumerate(turn_events):
        etype = ev.get("type")
        p = _as_dict(ev.get("payload"))
        ptype = str(p.get("type") or "")

        ev_ts = _parse_event_timestamp(ev)
        if clear_watermark is not None and event_offsets is not None and idx < len(event_offsets):
            cleared_off, clear_ts = clear_watermark
            if event_offsets[idx] <= cleared_off:
                item_ts = min(ev_ts if ev_ts is not None else clear_ts, clear_ts)
            else:
                item_ts = max(ev_ts if ev_ts is not None else mtime, clear_ts + 0.001)
        else:
            item_ts = ev_ts if ev_ts is not None else mtime

        if etype == "event_msg" and ptype == "task_complete":
            completed = True
        elif etype == "event_msg" and ptype == "task_started":
            completed = False

        tool_blob = ""
        is_write_tool = False
        if etype == "response_item":
            tname = str(p.get("name") or "").lower()
            if ptype in ("function_call", "custom_tool_call"):
                raw_args = p.get("arguments") or p.get("input") or ""
                tool_blob = raw_args if isinstance(raw_args, str) else json.dumps(raw_args, ensure_ascii=False)
                is_write_tool = any(k in tname for k in ("write", "edit", "replace", "create", "update", "patch"))
                # Namespaced launch calls count as activity. Listing or waiting for agents does not.
                tool = re.split(r"[.:/]|__", tname)[-1]
                if tool in ("agent", "task", "subagent", "spawn_agent", "spawn_subagent", "run_agent", "run_subagent"):
                    ag_name = ""
                    ag_role = ""
                    try:
                        parsed_args = json.loads(raw_args) if isinstance(raw_args, str) else raw_args
                        if isinstance(parsed_args, dict):
                            ag_name = str(
                                parsed_args.get("agent_type")
                                or parsed_args.get("subagent_type")
                                or parsed_args.get("task_name")
                                or parsed_args.get("name")
                                or ""
                            ).strip()
                            ag_role = str(
                                parsed_args.get("role")
                                or parsed_args.get("task_name")
                                or ag_name
                                or ""
                            ).strip()
                    except Exception:
                        pass
                    final_name = ag_name or str(p.get("name") or "subagent")
                    ag_key = final_name.lower()
                    state["active_agents"][ag_key] = {
                        "type": final_name,
                        "role": (ag_role or final_name)[:60],
                        "status": "active",
                        "ts": item_ts,
                    }
            elif ptype == "message" and str(p.get("role") or "") == "user":
                # Kullanici mesajindaki duz metin dosya adi veya $250/$HOME arac cagrisi sayilmaz.
                msg_blob = json.dumps(p.get("content") or "", ensure_ascii=False)
                for m in re.findall(r"(?:^|[\s\"'])\$([a-zA-Z0-9][a-zA-Z0-9_-]{1,50})\b", msg_blob):
                    if _is_plausible_codex_skill_token(m):
                        state["active_skills"][m] = {
                            "status": "active",
                            "path": m,
                            "source": "prompt",
                            "ts": item_ts,
                        }

        if tool_blob:
            blob_norm = tool_blob[:65536].replace("\\\\", "\\")
            for m in re.findall(r"([A-Za-z]:\\[^\r\n\"'<>|]+?SKILL\.md|/[^\r\n\"'<>|]+?SKILL\.md)", blob_norm, re.IGNORECASE):
                res_sk = resolve_within_roots(m, allowed_roots)
                if res_sk is not None:
                    sk_name, _ = parse_frontmatter(res_sk)
                    if sk_name:
                        state["active_skills"][sk_name] = {"status": "active", "path": str(res_sk), "ts": item_ts}
            for m in re.findall(r"([A-Za-z]:\\[^\r\n\"'<>|]+?\\agents\\[^\r\n\"'<>|]+?\.toml|/[^\r\n\"'<>|]+?/agents/[^\r\n\"'<>|]+?\.toml)", blob_norm, re.IGNORECASE):
                res_ag = resolve_within_roots(m, allowed_roots)
                if res_ag is not None and res_ag.name.lower() != "config.toml":
                    ag_n, _ = parse_toml_agent(res_ag)
                    if ag_n:
                        state["active_agents"][ag_n.lower()] = {
                            "type": ag_n,
                            "role": ag_n,
                            "status": "active",
                            "ts": item_ts,
                        }
            if ws_root is not None:
                md_hits = re.findall(r"[\"']([^\"'\r\n<>|]+\.md)[\"']", blob_norm, re.IGNORECASE)
                md_hits.extend(re.findall(r"([^\r\n\"'<>|\s]+\.md)", blob_norm, re.IGNORECASE))
                for m in md_hits:
                    if is_non_protocol_md(os.path.basename(m).lower()) or is_remote_or_device_path(m):
                        continue
                    cand = os.path.normpath(m if os.path.isabs(m) else os.path.join(str(ws_root), m))
                    res_md = resolve_within_roots(cand, [ws_root])
                    if res_md is not None:
                        try:
                            rel = res_md.relative_to(ws_root).as_posix()
                        except Exception:
                            continue
                        state["active_protocols"][rel.lower()] = {
                            "rel": rel,
                            "name": res_md.name,
                            "action": "updated" if is_write_tool else "read",
                            "status": "active",
                            "path": str(res_md),
                            "ts": item_ts,
                        }
    return completed


def format_limit_window_label(wmin: int, lang: str) -> str:
    """Standart disi kota penceresi surelerini gercek suresiyle (1sa/1h, 1g/1d, 45dk/45m) etiketler."""
    if wmin > 0 and wmin % 1440 == 0:
        days = wmin // 1440
        if lang == "tr":
            return f"{days}g"
        if lang == "fa":
            return f"{days} روز"
        if lang == "ja":
            return f"{days}日"
        return f"{days}d"
    if wmin > 0 and wmin % 60 == 0:
        hours = wmin // 60
        if lang == "tr":
            return f"{hours}sa"
        if lang == "fa":
            return f"{hours} ساعت"
        if lang == "ja":
            return f"{hours}時間"
        return f"{hours}h"
    if wmin > 0:
        if lang == "tr":
            return f"{wmin}dk"
        if lang == "fa":
            return f"{wmin}د"
        if lang == "ja":
            return f"{wmin}分"
        return f"{wmin}m"
    if lang == "tr":
        return "Kota"
    if lang == "fa":
        return "سقف"
    if lang == "ja":
        return "上限"
    return "Limit"


def _extract_codex_usage(events: list[dict]) -> dict:
    """Olay kuyrugundaki son token_count kayitlarindan tip-guvenli token ve kota verisi uretir."""
    latest_info: dict | None = None
    latest_rl: dict | None = None
    for ev in reversed(events):
        if ev.get("type") == "event_msg":
            ep = _as_dict(ev.get("payload"))
            if ep.get("type") == "token_count":
                info_cand = ep.get("info")
                rl_cand = ep.get("rate_limits")
                if latest_info is None and isinstance(info_cand, dict) and info_cand:
                    latest_info = info_cand
                if latest_rl is None and isinstance(rl_cand, dict) and rl_cand:
                    latest_rl = rl_cand
                if latest_info is not None and latest_rl is not None:
                    break

    if latest_info is None and latest_rl is None:
        return {}

    info = _as_dict(latest_info)
    last_u = _as_dict(info.get("last_token_usage"))
    tot_u = _as_dict(info.get("total_token_usage"))
    rl = _as_dict(latest_rl)
    raw_in = max(0, _safe_int_val(last_u.get("input_tokens"), 0))
    cache_in = max(0, _safe_int_val(last_u.get("cached_input_tokens"), 0))
    out_tok = max(0, _safe_int_val(last_u.get("output_tokens"), 0))
    ctx_used = max(0, _safe_int_val(last_u.get("total_tokens"), raw_in + out_tok))

    p5_pct: float | None = None
    p5_rst = None
    p7_pct: float | None = None
    p7_rst = None
    p30_pct: float | None = None
    p30_rst = None
    extra_limits: list[dict] = []
    for slot_name in ("primary", "secondary"):
        slot = rl.get(slot_name)
        if not isinstance(slot, dict) or slot.get("used_percent") is None:
            continue
        pct_f = _safe_float(slot.get("used_percent"), -1.0)
        if pct_f < 0.0:
            continue
        raw_wmin = slot.get("window_minutes")
        if raw_wmin is None:
            wmin = 300 if slot_name == "primary" else 10080
        else:
            wmin = _safe_int_val(raw_wmin, -1)
        rst_v = slot.get("resets_at")
        if 240 <= wmin <= 360:
            p5_pct, p5_rst = pct_f, rst_v
        elif 9000 <= wmin <= 11520:
            p7_pct, p7_rst = pct_f, rst_v
        elif wmin >= 35000:
            p30_pct, p30_rst = pct_f, rst_v
        else:
            extra_limits.append({"window_minutes": max(0, wmin), "pct": pct_f, "reset": rst_v})

    out_usage: dict = {
        "ctx_used": ctx_used,
        "ctx_limit": max(0, _safe_int_val(info.get("model_context_window"), 0)),
        "in_tokens": max(0, raw_in - cache_in),
        "cache_tokens": cache_in,
        "out_tokens": out_tok,
        "session_total": max(0, _safe_int_val(tot_u.get("total_tokens"), 0)),
        "limit_5h_pct": p5_pct,
        "limit_5h_reset": p5_rst,
        "limit_7d_pct": p7_pct,
        "limit_7d_reset": p7_rst,
        "limit_30d_pct": p30_pct,
        "limit_30d_reset": p30_rst,
    }
    if extra_limits:
        out_usage["extra_limits"] = extra_limits
    return out_usage


_CODEX_EVENT_TYPES = {"session_meta", "turn_context", "event_msg", "response_item"}


def read_codex_live_session(
    sess_path: Path,
    mtime: float,
    proj_names: dict[str, str] | None = None,
    clear_watermark: tuple[int, float] | None = None,
) -> dict:
    """En guncel Codex oturumunun sadece ilk satirini ve son 128 KB kuyrugunu okuyarak canli durum cikarir.
    Bos, kesik veya taninmayan JSONL dosyalarinda bos sozluk dondurur."""
    p_map = proj_names or {}

    def resolve_pname(ws_norm: str) -> str:
        return p_map.get(os.path.normcase(ws_norm)) or Path(ws_norm).name or ws_norm

    if is_remote_or_device_path(str(sess_path)) or has_reparse_chain(sess_path, stop_at=HOME):
        return {}
    state: dict = {
        "platform": "codex",
        "running": False,
        "conversation_id": _extract_codex_conv_id(sess_path.stem),
        "workspace": "",
        "project_name": "",
        "model": "",
        "updated_at": _safe_float(mtime, 0.0),
        "active_skills": {},
        "active_agents": {},
        "active_protocols": {},
        "last_event": "codex_session",
    }
    recognized = False
    try:
        with sess_path.open("rb") as f:
            first_raw = f.readline(65536).decode("utf-8", errors="ignore").strip()
        if first_raw:
            try:
                d0 = json.loads(first_raw)
                if isinstance(d0, dict):
                    if d0.get("type") in _CODEX_EVENT_TYPES:
                        recognized = True
                    p0 = _as_dict(d0.get("payload"))
                    id0 = str(p0.get("id") or "").strip()
                    if id0:
                        state["conversation_id"] = id0
                    cwd0 = str(p0.get("cwd") or "").strip()
                    if cwd0 and not is_remote_or_device_path(cwd0):
                        state["workspace"] = os.path.normpath(cwd0)
                        state["project_name"] = resolve_pname(state["workspace"])
            except Exception:
                pass
        file_sz, tail_pairs = read_jsonl_tail_lines_with_offsets(sess_path)
    except Exception:
        return {}

    events: list[dict] = []
    offsets: list[int] = []
    for end_off, ln in tail_pairs:
        ln = ln.strip()
        if not ln:
            continue
        try:
            obj = json.loads(ln)
            if isinstance(obj, dict):
                if obj.get("type") in _CODEX_EVENT_TYPES:
                    recognized = True
                events.append(obj)
                offsets.append(end_off)
        except Exception:
            pass

    if not recognized or not events:
        return {}

    last_turn_idx = 0
    for idx, ev in enumerate(events):
        if ev.get("type") == "turn_context":
            last_turn_idx = idx
            p = _as_dict(ev.get("payload"))
            cwd = str(p.get("cwd") or "").strip()
            if cwd and not is_remote_or_device_path(cwd):
                state["workspace"] = os.path.normpath(cwd)
                state["project_name"] = resolve_pname(state["workspace"])
            model = str(p.get("model") or "").strip()
            if model:
                state["model"] = model

    active_wm = clear_watermark if (clear_watermark is not None and file_sz >= clear_watermark[0]) else None
    completed = _extract_codex_turn_activity(
        events[last_turn_idx:],
        state,
        _safe_float(mtime, 0.0),
        event_offsets=offsets[last_turn_idx:],
        clear_watermark=active_wm,
    )
    usage = _extract_codex_usage(events)
    if usage:
        state["usage"] = usage

    now_ts = datetime.now().timestamp()
    safe_mt = _safe_float(mtime, 0.0)
    is_running = (not completed) and (safe_mt > 0.0) and ((now_ts - safe_mt) < 25.0)
    state["running"] = is_running
    if not is_running:
        for bucket in ("active_skills", "active_agents", "active_protocols"):
            for item in state[bucket].values():
                item["status"] = "recent"
    return state


def measure_ram_bytes() -> dict[str, int]:
    """Windows, Linux ve macOS uzerinde alt islem baslatmadan (sifir subprocess) yerel RAM tuketimini olcer."""
    totals = {"antigravity": 0, "codex": 0, "claude": 0, "self": 0}
    if sys.platform == "win32":
        try:
            import ctypes
            import ctypes.wintypes as wt

            class PROCESSENTRY32W(ctypes.Structure):
                _fields_ = [
                    ("dwSize", wt.DWORD),
                    ("cntUsage", wt.DWORD),
                    ("th32ProcessID", wt.DWORD),
                    ("th32DefaultHeapID", ctypes.c_size_t),
                    ("th32ModuleID", wt.DWORD),
                    ("cntThreads", wt.DWORD),
                    ("th32ParentProcessID", wt.DWORD),
                    ("pcPriClassBase", wt.LONG),
                    ("dwFlags", wt.DWORD),
                    ("szExeFile", wt.WCHAR * 260),
                ]

            class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
                _fields_ = [
                    ("cb", wt.DWORD),
                    ("PageFaultCount", wt.DWORD),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            k32 = ctypes.WinDLL("kernel32", use_last_error=False)
            psapi = ctypes.WinDLL("psapi", use_last_error=False)
            k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
            k32.OpenProcess.restype = wt.HANDLE
            k32.CloseHandle.argtypes = [wt.HANDLE]
            k32.CloseHandle.restype = wt.BOOL
            k32.CreateToolhelp32Snapshot.argtypes = [wt.DWORD, wt.DWORD]
            k32.CreateToolhelp32Snapshot.restype = wt.HANDLE
            k32.Process32FirstW.argtypes = [wt.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
            k32.Process32FirstW.restype = wt.BOOL
            k32.Process32NextW.argtypes = [wt.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
            k32.Process32NextW.restype = wt.BOOL
            psapi.GetProcessMemoryInfo.argtypes = [wt.HANDLE, ctypes.POINTER(PROCESS_MEMORY_COUNTERS), wt.DWORD]
            psapi.GetProcessMemoryInfo.restype = wt.BOOL

            def pid_rss(pid: int) -> int:
                h = k32.OpenProcess(0x1000, False, pid)
                if not h:
                    return 0
                try:
                    pmc = PROCESS_MEMORY_COUNTERS()
                    pmc.cb = ctypes.sizeof(pmc)
                    if psapi.GetProcessMemoryInfo(h, ctypes.byref(pmc), pmc.cb):
                        return int(pmc.WorkingSetSize)
                    return 0
                finally:
                    k32.CloseHandle(h)

            totals["self"] = pid_rss(os.getpid())
            snap = k32.CreateToolhelp32Snapshot(0x00000002, 0)
            invalid_handle = wt.HANDLE(-1).value
            if snap and snap != invalid_handle:
                try:
                    pe = PROCESSENTRY32W()
                    pe.dwSize = ctypes.sizeof(pe)
                    ok = k32.Process32FirstW(snap, ctypes.byref(pe))
                    while ok:
                        exe = pe.szExeFile.lower()
                        if exe.startswith("antigravity"):
                            totals["antigravity"] += pid_rss(pe.th32ProcessID)
                        elif exe.startswith("codex"):
                            totals["codex"] += pid_rss(pe.th32ProcessID)
                        elif exe in ("claude.exe", "claude") or exe.startswith("claude-code"):
                            totals["claude"] += pid_rss(pe.th32ProcessID)
                        ok = k32.Process32NextW(snap, ctypes.byref(pe))
                finally:
                    k32.CloseHandle(snap)
        except Exception:
            pass
    elif sys.platform.startswith("linux"):
        try:
            page_sz = int(os.sysconf("SC_PAGESIZE"))
            proc_root = Path("/proc")

            def linux_rss(pid_dir: Path) -> int:
                parts = (pid_dir / "statm").read_text(encoding="ascii", errors="ignore").split()
                return (int(parts[1]) * page_sz) if len(parts) > 1 else 0

            totals["self"] = linux_rss(proc_root / "self")
            for entry in proc_root.iterdir():
                if not entry.name.isdigit():
                    continue
                try:
                    comm = (entry / "comm").read_text(encoding="utf-8", errors="ignore").strip().lower()
                    if comm.startswith("antigravity"):
                        totals["antigravity"] += linux_rss(entry)
                    elif comm.startswith("codex"):
                        totals["codex"] += linux_rss(entry)
                    elif comm == "claude" or comm.startswith("claude-code"):
                        totals["claude"] += linux_rss(entry)
                    elif comm == "node":
                        with (entry / "cmdline").open("rb") as cf:
                            cmd_b = cf.read(512).lower()
                        if b"claude-code" in cmd_b or b"/claude\x00" in cmd_b:
                            totals["claude"] += linux_rss(entry)
                except Exception:
                    pass
        except Exception:
            pass
    elif sys.platform == "darwin":
        try:
            import ctypes

            libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
            libc.proc_listpids.argtypes = [ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_int]
            libc.proc_listpids.restype = ctypes.c_int
            libc.proc_name.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
            libc.proc_name.restype = ctypes.c_int
            libc.proc_pidinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int]
            libc.proc_pidinfo.restype = ctypes.c_int

            class ProcTaskInfo(ctypes.Structure):
                _fields_ = [
                    ("pti_virtual_size", ctypes.c_uint64),
                    ("pti_resident_size", ctypes.c_uint64),
                    ("pti_total_user", ctypes.c_uint64),
                    ("pti_total_system", ctypes.c_uint64),
                    ("pti_threads_user", ctypes.c_uint64),
                    ("pti_threads_system", ctypes.c_uint64),
                    ("pti_policy", ctypes.c_int32),
                    ("pti_faults", ctypes.c_int32),
                    ("pti_pageins", ctypes.c_int32),
                    ("pti_cow_faults", ctypes.c_int32),
                    ("pti_messages_sent", ctypes.c_int32),
                    ("pti_messages_received", ctypes.c_int32),
                    ("pti_syscalls_mach", ctypes.c_int32),
                    ("pti_syscalls_unix", ctypes.c_int32),
                    ("pti_csw", ctypes.c_int32),
                    ("pti_threadnum", ctypes.c_int32),
                    ("pti_numrunning", ctypes.c_int32),
                    ("pti_priority", ctypes.c_int32),
                ]

            tinfo = ProcTaskInfo()
            tsz = ctypes.sizeof(tinfo)
            if libc.proc_pidinfo(os.getpid(), 4, 0, ctypes.byref(tinfo), tsz) == tsz:
                totals["self"] = int(tinfo.pti_resident_size)

            count_bytes = libc.proc_listpids(1, 0, None, 0)
            if count_bytes > 0:
                n_pids = (count_bytes // ctypes.sizeof(ctypes.c_int)) + 32
                pids = (ctypes.c_int * n_pids)()
                used = libc.proc_listpids(1, 0, ctypes.byref(pids), ctypes.sizeof(pids))
                actual = max(0, used // ctypes.sizeof(ctypes.c_int))
                nbuf = ctypes.create_string_buffer(256)
                for i in range(actual):
                    pid = int(pids[i])
                    if pid <= 0:
                        continue
                    if libc.proc_name(pid, nbuf, 256) <= 0:
                        continue
                    pname = nbuf.value.decode("utf-8", errors="ignore").lower()
                    bucket = ""
                    if pname.startswith("antigravity"):
                        bucket = "antigravity"
                    elif pname.startswith("codex"):
                        bucket = "codex"
                    elif pname == "claude" or pname.startswith("claude-code"):
                        bucket = "claude"
                    if bucket:
                        got = libc.proc_pidinfo(pid, 4, 0, ctypes.byref(tinfo), tsz)
                        if got == tsz:
                            totals[bucket] += int(tinfo.pti_resident_size)
        except Exception:
            pass
        if totals["self"] <= 0:
            try:
                import resource

                totals["self"] = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
            except Exception:
                pass
    return totals


def format_ram_size(num_bytes: int) -> str:
    if num_bytes <= 0:
        return ""
    mb = num_bytes / (1024 * 1024)
    if mb >= 1024:
        return f"{mb / 1024:.1f} GB"
    return f"{max(1, round(mb))} MB"


def format_token_compact(count: int, lang: str) -> str:
    if count >= 1_000_000:
        return f"{count / 1_000_000:.2f}M"
    if count >= 1_000:
        unit = "B" if lang == "tr" else "K"
        val = count / 1_000
        return f"{val:.1f}{unit}" if val < 10 else f"{round(val)}{unit}"
    return str(count)


# 4 dilli arayuz metinleri
I18N: dict[str, dict[str, str]] = {
    "tr": {
        "win_title": "AI İzleme",
        "ready": "Hazır",
        "running": "Çalışıyor...",
        "pin": "Üstte",
        "pin_title": "Üstte Sabitle",
        "pin_tip": "Açıkken kutu diğer tüm pencerelerin önünde durur; kapatınca normal pencere gibi arkaya geçer.",
        "theme_title": "Tema Değiştir",
        "theme_tip": "Koyu ve açık görünüm arasında geçiş yapar.",
        "info_title": "Nasıl Çalışır?",
        "info_tip": "Pencere boyutunu değiştirmeden dil seçiciyi ve kullanım kılavuzunu gösterir.",
        "collapse_title": "Daralt / Aç",
        "collapse_tip": "Kutuyu ince tek şerit hâline getirir veya geri açar.",
        "project_hdr": "PROJE",
        "project_waiting": "Henüz proje açılmadı",
        "project_tip_title": "Aktif Proje Klasörü",
        "project_tip_empty": "Bu platformda bir mesaj gönderdiğinizde aktif proje otomatik görünür.",
        "sec_rules": "KURALLAR",
        "sec_rules_hint": "projeye göre yenilenir",
        "sec_skills": "YETENEKLERİNİZ",
        "sec_skills_hint": "{n} sık kullanılan",
        "sec_agents": "ÖZEL VEKİLLER",
        "sec_agents_hint": "yerleşik ve özel",
        "sec_protocols": "PROJE PROTOKOLLERİ",
        "drawer_label": "{arrow} {plat} Diğer Yetenekler ({n})",
        "drawer_tip_title": "Diğer Sistem ve Eklenti Yetenekleri",
        "drawer_tip": "Sık kullanılmayan yetenekler kategori klasörleri altında saklanır. Birini çağırdığınızda otomatik olarak üstteki ana listeye çıkar; yeni tura geçince geri döner.",
        "search_tip_title": "İsteğe Bağlı Arama",
        "search_tip": "İsterseniz kategori klasörlerinden gezebilir, isterseniz buraya kelime yazarak (ör. pdf, google, video) tüm listede arayabilirsiniz.",
        "search_placeholder": "İsteğe bağlı ara veya aşağıdan kategori seç...",
        "lang_bar_hdr": "ARAYÜZ DİLİ",
        "no_match": "Eşleşen yetenek bulunamadı.",
        "cat_google": "Google Workspace",
        "cat_system": "Antigravity Sistem",
        "cat_codex_system": "Codex Sistem",
        "cat_claude_cmd": "Claude Komutları",
        "cat_gemini_api": "Gemini API",
        "cat_chrome": "Chrome ve Web",
        "cat_scilit": "Bilimsel Literatür",
        "cat_firebase": "Firebase",
        "cat_android": "Android",
        "cat_sdk": "Antigravity SDK",
        "cat_chem": "Kimya",
        "cat_genomics": "Genomik",
        "cat_structbio": "Yapısal Biyoloji",
        "cat_robotics": "Robotik",
        "cat_science": "Bilim Özeti",
        "footer_hint": "Üzerine gel: açıklama  •  Tıkla: kopyala",
        "copied": "Kopyalandı: {v}",
        "clear": "Sıfırla",
        "clear_title": "Işıkları Sıfırla",
        "clear_tip": "Aktif sekmedeki yeşil/mavi vurguları temizler (kurallar aktif kalır).",
        "tag_global": "genel",
        "tag_project_rule": "bu proje",
        "tag_extra_rule": "proje kuralı",
        "tag_missing": "yok",
        "tag_active": "aktif",
        "tag_working": "çalışıyor",
        "tag_recent": "son tur",
        "tag_promo_active": "↑ aktif",
        "tag_promo_recent": "↑ son tur",
        "tag_proj_skill": "proje",
        "tag_custom_agent": "özel vekil",
        "tag_plugin_agent": "eklenti",
        "tag_read": "okundu",
        "tag_updated": "güncellendi",
        "rule_global_desc": "Tüm projelerde geçerli genel çalışma, dil ve yanıt kurallarınız.",
        "rule_agents_desc": "Aktif proje ({proj}) için özel çalışma ve anlatım kuralları.",
        "rule_agents_missing": "Bu proje klasöründe özel bir AGENTS.md dosyası bulunmuyor.",
        "path_label": "Yol",
        "mtime_label": "Son değişiklik",
        "active_role_label": "Aktif görev",
        "promoted_title": "Öne Çıktı",
        "tab_tip": "{plat} durumunu ve listesini gösterir. Yeşil nokta çalışıyor, mavi nokta son turu gösterir.",
        "back_to_list": "← Listeye Dön",
        "info_heading": "Nasıl Çalışır?",
        "info_intro": "Bu kutu, yapay zekâ çalışırken hangi kural, yetenek ve vekillerin devrede olduğunu gözle takip etmeniz için tasarlanmış hafif bir gösterge panelidir.",
        "info_colors_hdr": "RENK ANLAMLARI",
        "info_green": "Yeşil: Şu an aktif olarak devrede veya çalışıyor.",
        "info_blue": "Mavi: Az önceki son turda kullanıldı (yeni mesajda sıfırlanır).",
        "info_yellow": "Sarı: Çekmecedeki bir sistem yeteneği çağrıldığı için öne çıktı.",
        "info_rules_note": "Kural satırlarındaki yeşil, dosyanın bu projede mevcut olduğunu gösterir; yapay zekânın onu o turda okuduğunun kanıtı değildir.",
        "role_defined": "tanımlandı",
        "role_loaded": "yüklendi",
        "info_usage_hdr": "KULLANIM İPUÇLARI",
        "info_u1": "• Fareyle üzerine gelin: Ne işe yaradığını okuyun.",
        "info_u2": "• Satıra tıklayın: Sohbete hazır biçimde kopyalar (/yetenek, @dosya).",
        "info_u3": "• Proje değiştirince kurallar ve protokoller otomatik yenilenir.",
        "info_u4": "• Yeni eklediğiniz yetenek ve özel vekiller otomatik tanınır ve canlı takip edilir.",
        "info_u5": "• Sıfır token tüketir, internete çıkmaz, yalnızca bilgisayarınızda çalışır.",
        "info_credit": "Kamu malıdır. Özgürce kullanabilir, değiştirebilir ve paylaşabilirsiniz. Oktay\u00A0Orhun tarafından Google\u00A0Antigravity ve OpenAI\u00A0Codex ile hazırlanmıştır (v1.0).",
        "cloud_chat_title": "Bulut Sohbeti (ChatGPT)",
        "cloud_chat_desc": "Bu sohbet bilgisayarınızda değil bulutta çalışır. Yerel kurallar, yetenekler ve vekil ışıkları yalnızca yerel Codex oturumlarında etkinleşir.",
        "tag_cloud": "bulut",
        "agent_research_lbl": "research (Araştırma Vekili)",
        "agent_research_desc": "Büyük klasörleri ve belgeleri değişiklik yapmadan (salt okunur) tarar, bilgileri toplayıp özet çıkarır.",
        "agent_browser_lbl": "browser (Tarayıcı Vekili)",
        "agent_browser_desc": "Yerleşik web tarayıcısını açarak sitelerde gezinir, düğmelere tıklar, ekran görüntüsü ve veri alır.",
        "agent_image_lbl": "image-generator (Görsel Vekili)",
        "agent_image_desc": "Verilen tarife göre sıfırdan görsel üretir veya mevcut görselleri düzenler.",
        "agent_self_lbl": "self (Paralel Kopya Vekil)",
        "agent_self_desc": "Ana sohbetin akışını bozmadan ayrı bir çalışma penceresinde paralel görev yürütür.",
        "agent_cx_explorer_lbl": "explorer (Araştırma Vekili)",
        "agent_cx_explorer_desc": "Codex'in yerleşik salt-okunur inceleme vekili; dosyaları değiştirmeden kod ve belge taraması yapar.",
        "agent_cx_worker_lbl": "worker (Uygulama Vekili)",
        "agent_cx_worker_desc": "Codex'in yerleşik üretim vekili; kendisine devredilen odaklı kodlama ve düzenleme işlerini yürütür.",
        "agent_cx_default_lbl": "default (Genel Paralel Vekil)",
        "agent_cx_default_desc": "Codex'in ayrı bağlamda paralel alt görev çalıştıran genel yerleşik vekili.",
        "agent_cl_explore_lbl": "Explore (Hızlı Araştırma Vekili)",
        "agent_cl_explore_desc": "Claude Code'un yerleşik salt-okunur vekili; proje klasörünü hızla tarayıp özet çıkarır.",
        "agent_cl_plan_lbl": "Plan (Planlama Vekili)",
        "agent_cl_plan_desc": "Claude Code'un mimari tasarım ve adım adım uygulama planı hazırlayan yerleşik vekili.",
        "agent_cl_general_lbl": "general-purpose (Genel Görev Vekili)",
        "agent_cl_general_desc": "Claude Code'un çok adımlı karmaşık alt görevleri bağımsız yürüten yerleşik vekili.",
        "ram_closed": "kapalı",
        "ram_tip_title": "Canlı Yerel Bellek (RAM) Kullanımı",
        "ram_tip_body": "Seçili yapay zekâ aracının adıyla eşleşen yerel işlemlerin ve bu izleme penceresinin anlık bellek tüketimini gösterir. Yaklaşık 5 saniyede bir internetsiz ölçülür; farklı adla çalışan yardımcı işlemler sayılmayabilir.",
        "tok_waiting": "Token: yerel oturum verisi bekleniyor",
        "tok_ctx_short": "Bağlam: {used} / {lim} (%{pct})  •  Çıkış: {out}",
        "tok_ctx_nolim": "Oturum: {used} token  •  Çıkış: {out}",
        "tok_codex_bar": "Bağlam: {used} (%{pct})  •  5sa: %{p5}  •  Hafta: %{p7}",
        "tok_codex_bar_5h": "Bağlam: {used} (%{pct})  •  5sa: %{p5}",
        "tok_codex_bar_30d": "Bağlam: %{pct}  •  5sa: %{p5}  •  Hf: %{p7}  •  Ay: %{p30}",
        "tok_tip_title": "Yerel Token ve Limit Durumu",
        "tok_tip_waiting": "Henüz bu platformda yerel token kaydı okunmadı. Bir mesaj gönderdiğinizde otomatik güncellenir.",
        "tok_tip_ctx": "Aktif bağlam doluluğu: {used} / {lim} token (%{pct})\nYeni giriş: {inp}  •  Önbellek okuma: {cache}  •  Son çıkış: {out}",
        "tok_tip_ctx_nolim": "Aktif oturum tokenları: {used}\nYeni giriş: {inp}  •  Önbellek okuma: {cache}  •  Son çıkış: {out}",
        "tok_tip_sess": "Bu oturumda toplam harcanan: {tot} token",
        "tok_tip_5h": "5 saatlik limit: %{pct} dolu{rst}",
        "tok_tip_7d": "Haftalık limit: %{pct} dolu{rst}",
        "tok_tip_30d": "Aylık limit: %{pct} dolu{rst}",
        "tok_tip_reset": " (sıfırlanma: {t})",
        "tok_lim_5h": "5sa: %{p}",
        "tok_lim_7d": "Hafta: %{p}",
        "tok_lim_30d": "Ay: %{p}",
        "tok_ctx_lbl": "Bağlam",
        "tok_tip_custom_lim": "{lbl} limiti: %{pct} dolu{rst}",
        "tok_tip_cloud_note": "Not: Yerel oturum kaydında abonelik kota yüzdesi bulunmuyor; çevrimdışı ilke gereği buluta sorgu gönderilmez.",
        "tag_changed": "! değişti",
        "skill_changed_warn": "Uyarı: Bu yetenek dosyasının içeriği ilk kayıttan bu yana değişti (dosya tarihi değişmemiş olsa bile).",
        "skill_hash_unreadable": "Not: Dosya bütünlüğü doğrulanamadı (çok büyük veya okunamadı).",
        "approve_changes": "Onayla",
        "approve_changes_tip_title": "Değişiklikleri Onayla",
        "approve_changes_tip": "Bu sekmede değişen yetenek dosyalarının mevcut içeriğini (SHA-256) yeni güvenilir temel olarak kaydeder ve uyarıları kapatır.",
    },
    "en": {
        "win_title": "AI Monitor",
        "ready": "Ready",
        "running": "Working...",
        "pin": "Pin",
        "pin_title": "Always on Top",
        "pin_tip": "Keeps this box above all other windows; turn off to let it sit behind normal windows.",
        "theme_title": "Switch Theme",
        "theme_tip": "Toggle between dark and light appearance.",
        "info_title": "How It Works",
        "info_tip": "Shows the language selector and quick guide without changing window size.",
        "collapse_title": "Collapse / Expand",
        "collapse_tip": "Shrinks the box into a thin single bar or restores it.",
        "project_hdr": "PROJECT",
        "project_waiting": "No active project yet",
        "project_tip_title": "Active Project Folder",
        "project_tip_empty": "Updates automatically as soon as you send a message on this platform.",
        "sec_rules": "RULES",
        "sec_rules_hint": "updates per project",
        "sec_skills": "YOUR SKILLS",
        "sec_skills_hint": "{n} pinned front",
        "sec_agents": "CUSTOM AGENTS",
        "sec_agents_hint": "built-in & custom",
        "sec_protocols": "PROJECT PROTOCOLS",
        "drawer_label": "{arrow} Other {plat} Skills ({n})",
        "drawer_tip_title": "Built-in & Plugin Skills",
        "drawer_tip": "Less frequent skills stay organized in categories here. Whenever one is invoked, it automatically moves to the front list and returns here on the next turn.",
        "search_tip_title": "Optional Search",
        "search_tip": "Browse categories below, or type any keyword (e.g. pdf, google, video) to search across all skills.",
        "search_placeholder": "Optional search or pick a category below...",
        "lang_bar_hdr": "LANGUAGE",
        "no_match": "No matching skills found.",
        "cat_google": "Google Workspace",
        "cat_system": "Antigravity System",
        "cat_codex_system": "Codex System",
        "cat_claude_cmd": "Claude Commands",
        "cat_gemini_api": "Gemini API",
        "cat_chrome": "Chrome & Web",
        "cat_scilit": "Scientific Literature",
        "cat_firebase": "Firebase",
        "cat_android": "Android",
        "cat_sdk": "Antigravity SDK",
        "cat_chem": "Chemistry",
        "cat_genomics": "Genomics",
        "cat_structbio": "Structural Biology",
        "cat_robotics": "Robotics",
        "cat_science": "Science Overview",
        "footer_hint": "Hover: details  •  Click: copy",
        "copied": "Copied: {v}",
        "clear": "Clear",
        "clear_title": "Clear Highlights",
        "clear_tip": "Resets green/blue turn highlights on the active tab (rules stay active).",
        "tag_global": "global",
        "tag_project_rule": "project",
        "tag_extra_rule": "extra rule",
        "tag_missing": "none",
        "tag_active": "active",
        "tag_working": "running",
        "tag_recent": "last turn",
        "tag_promo_active": "↑ active",
        "tag_promo_recent": "↑ last turn",
        "tag_proj_skill": "project",
        "tag_custom_agent": "custom",
        "tag_plugin_agent": "plugin",
        "tag_read": "read",
        "tag_updated": "updated",
        "rule_global_desc": "Global workflow, language, and response rules applied across all projects.",
        "rule_agents_desc": "Project-specific workflow and guidance rules for {proj}.",
        "rule_agents_missing": "No project-specific AGENTS.md file exists in this folder.",
        "path_label": "Path",
        "mtime_label": "Last modified",
        "active_role_label": "Active task",
        "promoted_title": "Promoted",
        "tab_tip": "View live status and lists for {plat}. Green dot = running, blue dot = last turn.",
        "back_to_list": "← Back to List",
        "info_heading": "How It Works",
        "info_intro": "A lightweight visual dashboard showing which rules, skills, and agents are active in real time while you work.",
        "info_colors_hdr": "COLOR GUIDE",
        "info_green": "Green: Currently active or running right now.",
        "info_blue": "Blue: Used in the previous turn (clears on next prompt).",
        "info_yellow": "Amber: A drawer skill was invoked and auto-promoted to the front.",
        "info_rules_note": "Green on rule rows means the file exists for this project; it does not prove the AI read it during that turn.",
        "role_defined": "defined",
        "role_loaded": "loaded",
        "info_usage_hdr": "QUICK TIPS",
        "info_u1": "• Hover any row to read what it does.",
        "info_u2": "• Click any row to copy ready-to-use syntax (/skill, @file).",
        "info_u3": "• Switching projects automatically refreshes project rules & protocols.",
        "info_u4": "• Newly added skills and custom agents are automatically discovered and tracked live.",
        "info_u5": "• Consumes zero tokens, makes no network calls, and runs purely locally.",
        "info_credit": "Public domain (The Unlicense). Free to use, modify, and share. Created by Oktay\u00A0Orhun with Google\u00A0Antigravity and OpenAI\u00A0Codex (v1.0).",
        "cloud_chat_title": "Cloud Chat (ChatGPT)",
        "cloud_chat_desc": "This thread runs in the cloud rather than on local files. Local rules, skills, and subagent highlights activate only in local Codex sessions.",
        "tag_cloud": "cloud",
        "agent_research_lbl": "research (Read-only Explorer)",
        "agent_research_desc": "Searches large folders and documents without editing files and returns structured summaries.",
        "agent_browser_lbl": "browser (Web Agent)",
        "agent_browser_desc": "Operates the built-in browser to navigate web apps, click elements, and capture screenshots.",
        "agent_image_lbl": "image-generator (Visual Agent)",
        "agent_image_desc": "Generates new images or edits existing visuals based on your brief.",
        "agent_self_lbl": "self (Parallel Worker)",
        "agent_self_desc": "Runs a separate parallel task in its own context without cluttering your main chat.",
        "agent_cx_explorer_lbl": "explorer (Read-only Explorer)",
        "agent_cx_explorer_desc": "Codex's built-in read-only subagent for codebase and document exploration without file edits.",
        "agent_cx_worker_lbl": "worker (Implementation Worker)",
        "agent_cx_worker_desc": "Codex's built-in execution subagent for focused coding and file modification tasks.",
        "agent_cx_default_lbl": "default (General Subagent)",
        "agent_cx_default_desc": "Codex's general-purpose built-in subagent running delegated tasks in a parallel thread.",
        "agent_cl_explore_lbl": "Explore (Fast Explorer)",
        "agent_cl_explore_desc": "Claude Code's built-in read-only subagent for fast codebase search and summarization.",
        "agent_cl_plan_lbl": "Plan (Architecture Planner)",
        "agent_cl_plan_desc": "Claude Code's built-in planning subagent for designing implementation steps before coding.",
        "agent_cl_general_lbl": "general-purpose (General Worker)",
        "agent_cl_general_desc": "Claude Code's built-in multi-step subagent for complex delegated tasks.",
        "ram_closed": "closed",
        "ram_tip_title": "Live Local Memory (RAM) Usage",
        "ram_tip_body": "Shows current resident memory of local processes matching the selected AI platform's name and of AI Monitor itself, measured locally every ~5 seconds. Helper processes with other names may not be counted.",
        "tok_waiting": "Tokens: waiting for local session data",
        "tok_ctx_short": "Context: {used} / {lim} ({pct}%)  •  Out: {out}",
        "tok_ctx_nolim": "Session Tokens: {used}  •  Out: {out}",
        "tok_codex_bar": "Ctx: {used} ({pct}%)  •  5h: {p5}%  •  7d: {p7}%",
        "tok_codex_bar_5h": "Ctx: {used} ({pct}%)  •  5h: {p5}%",
        "tok_codex_bar_30d": "Ctx: {pct}%  •  5h: {p5}%  •  7d: {p7}%  •  30d: {p30}%",
        "tok_tip_title": "Local Token & Rate-Limit Status",
        "tok_tip_waiting": "No local token record read for this platform yet. Updates automatically once a turn runs.",
        "tok_tip_ctx": "Active context occupancy: {used} / {lim} tokens ({pct}%)\nNew input: {inp}  •  Cache read: {cache}  •  Last output: {out}",
        "tok_tip_ctx_nolim": "Session tokens: {used}\nNew input: {inp}  •  Cache read: {cache}  •  Last output: {out}",
        "tok_tip_sess": "Cumulative tokens in this session: {tot}",
        "tok_tip_5h": "5-hour limit: {pct}% used{rst}",
        "tok_tip_7d": "Weekly limit: {pct}% used{rst}",
        "tok_tip_30d": "Monthly limit: {pct}% used{rst}",
        "tok_tip_reset": " (resets: {t})",
        "tok_lim_5h": "5h: {p}%",
        "tok_lim_7d": "7d: {p}%",
        "tok_lim_30d": "30d: {p}%",
        "tok_ctx_lbl": "Ctx",
        "tok_tip_custom_lim": "{lbl} limit: {pct}% used{rst}",
        "tok_tip_cloud_note": "Note: The local session log contains no subscription quota percentage; by offline design, no cloud requests are made.",
        "tag_changed": "! changed",
        "skill_changed_warn": "Warning: This skill file's content changed since it was first recorded (even if its timestamp did not).",
        "skill_hash_unreadable": "Note: File integrity could not be verified (too large or unreadable).",
        "approve_changes": "Approve",
        "approve_changes_tip_title": "Approve Skill Changes",
        "approve_changes_tip": "Saves the current SHA-256 hashes of changed skill files on this tab as the new trusted baseline and clears alerts.",
    },
    "fa": {
        "win_title": "پایش AI",
        "ready": "آماده",
        "running": "در حال کار...",
        "pin": "سنجاق",
        "pin_title": "ثابت در بالا",
        "pin_tip": "وقتی روشن باشد، این پنجره همیشه روی سایر پنجره‌ها می‌ماند.",
        "theme_title": "تغییر پوسته",
        "theme_tip": "جابه‌جایی بین نمای تیره و روشن.",
        "info_title": "راهنمای کارکرد",
        "info_tip": "انتخاب زبان و راهنما را بدون تغییر اندازه پنجره نشان می‌دهد.",
        "collapse_title": "جمع / باز کردن",
        "collapse_tip": "پنجره را به یک نوار باریک تبدیل یا دوباره باز می‌کند.",
        "project_hdr": "پروژه فعال",
        "project_waiting": "هنوز پروژه‌ای باز نشده است",
        "project_tip_title": "پوشه پروژه فعال",
        "project_tip_empty": "با ارسال اولین پیام در این محیط، پروژه به‌طور خودکار نمایش داده می‌شود.",
        "sec_rules": "قوانین",
        "sec_rules_hint": "به‌روزرسانی با هر پروژه",
        "sec_skills": "مهارت‌های شما",
        "sec_skills_hint": "{n} مهارت اصلی",
        "sec_agents": "کارگزاران ویژه",
        "sec_agents_hint": "داخلی و ویژه",
        "sec_protocols": "پروتکل‌های پروژه",
        "drawer_label": "{arrow} سایر مهارت‌های {plat} ({n})",
        "drawer_tip_title": "سایر مهارت‌های سیستمی و افزونه‌ها",
        "drawer_tip": "مهارت‌های کم‌کاربرد اینجا در دسته‌ها نگهداری می‌شوند. هرگاه یکی فراخوانی شود، خودکار به بالای فهرست می‌آید و در نوبت بعد بازمی‌گردد.",
        "search_tip_title": "جست‌وجوی اختیاری",
        "search_tip": "می‌توانید دسته‌های پایین را باز کنید یا واژه‌ای مانند pdf یا google بنویسید.",
        "search_placeholder": "جست‌وجو یا انتخاب دسته از پایین...",
        "lang_bar_hdr": "زبان رابط کاربری",
        "no_match": "مهارت همسانی پیدا نشد.",
        "cat_google": "Google Workspace",
        "cat_system": "سیستم Antigravity",
        "cat_codex_system": "سیستم Codex",
        "cat_claude_cmd": "فرمان‌های Claude",
        "cat_gemini_api": "Gemini API",
        "cat_chrome": "کروم و وب",
        "cat_scilit": "ادبیات علمی",
        "cat_firebase": "Firebase",
        "cat_android": "اندروید",
        "cat_sdk": "Antigravity SDK",
        "cat_chem": "شیمی",
        "cat_genomics": "ژنومیک",
        "cat_structbio": "زیست‌شناسی ساختاری",
        "cat_robotics": "رباتیک",
        "cat_science": "نمای کلی علم",
        "footer_hint": "اشاره: توضیح  •  کلیک: کپی",
        "copied": "کپی شد: {v}",
        "clear": "بازنشانی",
        "clear_title": "پاک کردن نشانگرها",
        "clear_tip": "نشانگرهای سبز و آبی همین زبانه را پاک می‌کند (قوانین فعال می‌مانند).",
        "tag_global": "عمومی",
        "tag_project_rule": "این پروژه",
        "tag_extra_rule": "قانون پروژه",
        "tag_missing": "ندارد",
        "tag_active": "فعال",
        "tag_working": "در اجرا",
        "tag_recent": "نوبت قبل",
        "tag_promo_active": "↑ فعال",
        "tag_promo_recent": "↑ نوبت قبل",
        "tag_proj_skill": "پروژه",
        "tag_custom_agent": "ویژه",
        "tag_plugin_agent": "افزونه",
        "tag_read": "خوانده شد",
        "tag_updated": "به‌روز شد",
        "rule_global_desc": "قوانین عمومی کار، زبان و پاسخ‌دهی که در همه پروژه‌ها اعمال می‌شود.",
        "rule_agents_desc": "قوانین و دستورالعمل‌های اختصاصی پروژه {proj}.",
        "rule_agents_missing": "در این پوشه فایل AGENTS.md اختصاصی وجود ندارد.",
        "path_label": "مسیر",
        "mtime_label": "آخرین تغییر",
        "active_role_label": "ماموریت فعال",
        "promoted_title": "برجسته‌شده",
        "tab_tip": "نمایش وضعیت و فهرست {plat}. نقطه سبز = در حال اجرا، آبی = نوبت قبل.",
        "back_to_list": "بازگشت به فهرست ←",
        "info_heading": "راهنمای کارکرد",
        "info_intro": "این کادر سبک به شما نشان می‌دهد هنگام کار با هوش مصنوعی، دقیقاً کدام قوانین، مهارت‌ها و کارگزاران فعال هستند.",
        "info_colors_hdr": "معنای رنگ‌ها",
        "info_green": "سبز: هم‌اکنون فعال یا در حال اجراست.",
        "info_blue": "آبی: در نوبت پیشین استفاده شده (در پیام بعدی پاک می‌شود).",
        "info_yellow": "زرد: مهارتی از کشوی پایین فراخوانی شده و به بالا آمده است.",
        "info_rules_note": "سبز بودن ردیف قوانین یعنی فایل در این پروژه وجود دارد؛ دلیلی بر خوانده شدن آن در همان نوبت نیست.",
        "role_defined": "تعریف شد",
        "role_loaded": "بارگذاری شد",
        "info_usage_hdr": "نکات کاربردی",
        "info_u1": "• ماوس را روی هر ردیف نگه دارید تا توضیح آن باز شود.",
        "info_u2": "• با کلیک روی هر ردیف، دستور آماده اجرا کپی می‌شود (/مهارت، @فایل).",
        "info_u3": "• با تغییر پروژه، قوانین و پروتکل‌ها خودکار به‌روز می‌شوند.",
        "info_u4": "• مهارت‌ها و کارگزاران جدیدی که اضافه کنید خودکار شناسایی و پایش می‌شوند.",
        "info_u5": "• هیچ توکنی مصرف نمی‌کند، به اینترنت وصل نمی‌شود و کاملاً محلی است.",
        "info_credit": "این نرم‌افزار در مالکیت عمومی است. استفاده، ویرایش و بازنشر آن آزاد است. تهیه شده توسط Oktay\u00A0Orhun با استفاده از Google\u00A0Antigravity و OpenAI\u00A0Codex (v1.0).",
        "cloud_chat_title": "گفت‌وگوی ابری (ChatGPT)",
        "cloud_chat_desc": "این نشست روی سرور ابری اجرا می‌شود نه در پوشه‌های محلی شما. نشانگرهای قوانین، مهارت‌ها و کارگزاران تنها در نشست‌های محلی Codex فعال می‌شوند.",
        "tag_cloud": "ابری",
        "agent_research_lbl": "research (کارگزار پژوهش)",
        "agent_research_desc": "پوشه‌ها و اسناد بزرگ را بدون تغییر فایل‌ها بررسی کرده و خلاصه دقیق ارائه می‌دهد.",
        "agent_browser_lbl": "browser (کارگزار مرورگر)",
        "agent_browser_desc": "مرورگر داخلی را باز کرده، در صفحات وب پیمایش می‌کند و تصویر یا داده می‌گیرد.",
        "agent_image_lbl": "image-generator (کارگزار تصویر)",
        "agent_image_desc": "بر اساس توضیح شما تصویر تازه می‌سازد یا تصاویر موجود را ویرایش می‌کند.",
        "agent_self_lbl": "self (کارگزار هم‌زمان)",
        "agent_self_desc": "کاری مستقل را به‌صورت موازی در فضایی جدا بدون شلوغ‌کردن گفت‌وگوی اصلی انجام می‌دهد.",
        "agent_cx_explorer_lbl": "explorer (کارگزار کاوشگر)",
        "agent_cx_explorer_desc": "کارگزار داخلی و فقط‌خواندنی Codex برای بررسی سریع کدها و اسناد بدون ویرایش فایل‌ها.",
        "agent_cx_worker_lbl": "worker (کارگزار اجرایی)",
        "agent_cx_worker_desc": "کارگزار داخلی Codex برای انجام وظایف متمرکز کدنویسی و ویرایش فایل‌ها.",
        "agent_cx_default_lbl": "default (کارگزار عمومی)",
        "agent_cx_default_desc": "کارگزار عمومی Codex که وظایف فرعی را به‌صورت موازی در زمینه‌ای جدا اجرا می‌کند.",
        "agent_cl_explore_lbl": "Explore (کاوشگر سریع)",
        "agent_cl_explore_desc": "کارگزار داخلی و فقط‌خواندنی Claude Code برای جست‌وجو و خلاصه‌سازی سریع پروژه.",
        "agent_cl_plan_lbl": "Plan (طراح معماری)",
        "agent_cl_plan_desc": "کارگزار داخلی Claude Code برای طراحی معماری و برنامه گام‌به‌گام پیش از اجرا.",
        "agent_cl_general_lbl": "general-purpose (کارگزار چندمنظوره)",
        "agent_cl_general_desc": "کارگزار داخلی Claude Code برای اجرای مستقل وظایف چندمرحله‌ای.",
        "ram_closed": "بسته",
        "ram_tip_title": "مصرف زنده حافظه محلی (RAM)",
        "ram_tip_body": "حافظه مصرفی پردازش‌های محلی هم‌نام با ابزار انتخاب‌شده و خود پنجره پایش AI را هر حدود ۵ ثانیه به‌صورت محلی نشان می‌دهد؛ پردازش‌های کمکی با نام دیگر ممکن است شمرده نشوند.",
        "tok_waiting": "توکن: در انتظار داده نشست محلی",
        "tok_ctx_short": "زمینه: {used} / {lim} (%{pct})  •  خروجی: {out}",
        "tok_ctx_nolim": "توکن نشست: {used}  •  خروجی: {out}",
        "tok_codex_bar": "زمینه: {used} (%{pct})  •  5 ساعت: %{p5}  •  هفته: %{p7}",
        "tok_codex_bar_5h": "زمینه: {used} (%{pct})  •  5 ساعت: %{p5}",
        "tok_codex_bar_30d": "زمینه: %{pct}  •  5س: %{p5}  •  هفته: %{p7}  •  ماه: %{p30}",
        "tok_tip_title": "وضعیت محلی توکن و سقف مصرف",
        "tok_tip_waiting": "هنوز داده توکن محلی برای این پلتفرم خوانده نشده است. پس از ارسال پیام به‌طور خودکار به‌روز می‌شود.",
        "tok_tip_ctx": "حجم زمینه فعال: {used} از {lim} توکن (%{pct})\nورودی تازه: {inp}  •  خوانش کش: {cache}  •  خروجی آخر: {out}",
        "tok_tip_ctx_nolim": "توکن‌های نشست فعال: {used}\nورودی تازه: {inp}  •  خوانش کش: {cache}  •  خروجی آخر: {out}",
        "tok_tip_sess": "مجموع توکن مصرفی این نشست: {tot}",
        "tok_tip_5h": "سقف 5 ساعته: %{pct} مصرف‌شده{rst}",
        "tok_tip_7d": "سقف هفتگی: %{pct} مصرف‌شده{rst}",
        "tok_tip_30d": "سقف ماهانه: %{pct} مصرف‌شده{rst}",
        "tok_tip_reset": " (بازنشانی: {t})",
        "tok_lim_5h": "5 ساعت: %{p}",
        "tok_lim_7d": "هفته: %{p}",
        "tok_lim_30d": "ماه: %{p}",
        "tok_ctx_lbl": "زمینه",
        "tok_tip_custom_lim": "سقف {lbl}: %{pct} مصرف‌شده{rst}",
        "tok_tip_cloud_note": "نکته: در گزارش نشست محلی درصد سهمیه اشتراک وجود ندارد و برنامه طبق اصل آفلاین هیچ درخواستی به فضای ابری نمی‌فرستد.",
        "tag_changed": "! تغییر کرد",
        "skill_changed_warn": "هشدار: محتوای این فایل مهارت از زمان ثبت اولیه تغییر کرده است (حتی اگر تاریخ فایل تغییر نکرده باشد).",
        "skill_hash_unreadable": "توجه: صحت فایل بررسی نشد (بیش از حد بزرگ یا غیرقابل خواندن).",
        "approve_changes": "تأیید",
        "approve_changes_tip_title": "تأیید تغییرات مهارت‌ها",
        "approve_changes_tip": "اثرانگشت SHA-256 فعلی فایل‌های مهارت تغییریافته در این زبانه را به‌عنوان مبنای جدید ثبت کرده و هشدارها را پاک می‌کند.",
    },
    "ja": {
        "win_title": "AI モニター",
        "ready": "待機中",
        "running": "実行中...",
        "pin": "最前面",
        "pin_title": "常に手前に表示",
        "pin_tip": "オンの間、他のウィンドウより常に手前に固定表示されます。",
        "theme_title": "テーマ切替",
        "theme_tip": "ダーク表示とライト表示を切り替えます。",
        "info_title": "使い方ガイド",
        "info_tip": "ウィンドウの大きさを変えずに言語切替と使い方説明を表示します。",
        "collapse_title": "折りたたみ / 展開",
        "collapse_tip": "細いバー状に折りたたむか、元のサイズに戻します。",
        "project_hdr": "プロジェクト",
        "project_waiting": "プロジェクト待機中",
        "project_tip_title": "現在のプロジェクトフォルダ",
        "project_tip_empty": "この環境でメッセージを送ると現在のプロジェクトが自動表示されます。",
        "sec_rules": "ルール",
        "sec_rules_hint": "プロジェクト連動",
        "sec_skills": "マイスキル",
        "sec_skills_hint": "よく使う {n} 件",
        "sec_agents": "カスタムエージェント",
        "sec_agents_hint": "標準・カスタム",
        "sec_protocols": "プロジェクト規約",
        "drawer_label": "{arrow} その他の {plat} スキル ({n})",
        "drawer_tip_title": "システム・プラグインのスキル",
        "drawer_tip": "普段使わないスキルはカテゴリ別に収納されます。呼び出されると自動で上のリストに表示され、次のターンで戻ります。",
        "search_tip_title": "検索（任意）",
        "search_tip": "下のカテゴリを開いて探すか、pdf・google などの語句で絞り込めます。",
        "search_placeholder": "検索、または下のカテゴリを選択...",
        "lang_bar_hdr": "表示言語",
        "no_match": "一致するスキルがありません。",
        "cat_google": "Google Workspace",
        "cat_system": "Antigravity システム",
        "cat_codex_system": "Codex システム",
        "cat_claude_cmd": "Claude コマンド",
        "cat_gemini_api": "Gemini API",
        "cat_chrome": "Chrome・Web",
        "cat_scilit": "科学文献",
        "cat_firebase": "Firebase",
        "cat_android": "Android",
        "cat_sdk": "Antigravity SDK",
        "cat_chem": "化学",
        "cat_genomics": "ゲノミクス",
        "cat_structbio": "構造生物学",
        "cat_robotics": "ロボティクス",
        "cat_science": "サイエンス概要",
        "footer_hint": "ホバー: 説明  •  クリック: コピー",
        "copied": "コピー済: {v}",
        "clear": "クリア",
        "clear_title": "強調表示をリセット",
        "clear_tip": "現在のタブの緑・青の表示を消去します（ルールは維持されます）。",
        "tag_global": "共通",
        "tag_project_rule": "現在",
        "tag_extra_rule": "追加ルール",
        "tag_missing": "なし",
        "tag_active": "稼働中",
        "tag_working": "実行中",
        "tag_recent": "直前",
        "tag_promo_active": "↑ 稼働中",
        "tag_promo_recent": "↑ 直前",
        "tag_proj_skill": "プロジェクト",
        "tag_custom_agent": "独自",
        "tag_plugin_agent": "連携",
        "tag_read": "読込済",
        "tag_updated": "更新済",
        "rule_global_desc": "すべてのプロジェクトに共通して適用される基本動作・言語・応答ルールです。",
        "rule_agents_desc": "現在のプロジェクト（{proj}）専用の作業ルールです。",
        "rule_agents_missing": "このフォルダには専用の AGENTS.md がありません。",
        "path_label": "パス",
        "mtime_label": "最終更新",
        "active_role_label": "担当タスク",
        "promoted_title": "前面表示",
        "tab_tip": "{plat} の状態と一覧を表示します。緑 = 実行中、青 = 直前ターン。",
        "back_to_list": "← 一覧に戻る",
        "info_heading": "使い方ガイド",
        "info_intro": "AIの作業中に、どのルール・スキル・エージェントが稼働しているかを一目で確認できる軽量モニターです。",
        "info_colors_hdr": "色の意味",
        "info_green": "緑: 現在リアルタイムで稼働・適用中です。",
        "info_blue": "青: 直前のターンで使用されました（次の送信でリセット）。",
        "info_yellow": "黄: 折りたたみ内のスキルが呼ばれ、一時的に上部へ表示中です。",
        "info_rules_note": "ルール行の緑は、このプロジェクトにファイルが存在することを示します。そのターンでAIが読んだ証拠ではありません。",
        "role_defined": "定義",
        "role_loaded": "読込",
        "info_usage_hdr": "基本操作",
        "info_u1": "• 項目にカーソルを合わせると役割の説明が表示されます。",
        "info_u2": "• 項目をクリックすると呼び出し形式でコピーします（/スキル、@ファイル）。",
        "info_u3": "• プロジェクトを切り替えるとルールと規約が自動更新されます。",
        "info_u4": "• 追加したスキルや独自エージェントも自動認識して追跡します。",
        "info_u5": "• トークン消費ゼロ・通信なしで完全にローカル動作します。",
        "info_credit": "パブリックドメインとして公開しており、自由に利用・改変・共有できます。Oktay\u00A0Orhun が Google\u00A0Antigravity と OpenAI\u00A0Codex を用いて制作しました（v1.0）。",
        "cloud_chat_title": "クラウドチャット（ChatGPT）",
        "cloud_chat_desc": "この会話はローカル環境ではなくクラウド上で実行されています。ローカルのルール・スキル・エージェントの点灯表示はローカルの Codex セッション時のみ有効になります。",
        "tag_cloud": "クラウド",
        "agent_research_lbl": "research（調査担当）",
        "agent_research_desc": "ファイルを変更せず（読み取り専用）大量の資料を横断調査して要約します。",
        "agent_browser_lbl": "browser（ブラウザ担当）",
        "agent_browser_desc": "内蔵ブラウザでWebページを操作し、確認やスクリーンショット取得を行います。",
        "agent_image_lbl": "image-generator（画像生成）",
        "agent_image_desc": "指示内容にもとづき新しい画像を生成、または既存画像を編集します。",
        "agent_self_lbl": "self（並列ワーカー）",
        "agent_self_desc": "メインの会話を乱さず別コンテキストで並列タスクを実行します。",
        "agent_cx_explorer_lbl": "explorer（調査エージェント）",
        "agent_cx_explorer_desc": "ファイルを変更せずにコードや文書を横断調査する Codex 標準の読み取り専用エージェントです。",
        "agent_cx_worker_lbl": "worker（実装ワーカー）",
        "agent_cx_worker_desc": "委任された実装・編集タスクを集中的に処理する Codex 標準の作業エージェントです。",
        "agent_cx_default_lbl": "default（汎用サブエージェント）",
        "agent_cx_default_desc": "別スレッドで並列サブタスクを実行する Codex 標準の汎用エージェントです。",
        "agent_cl_explore_lbl": "Explore（高速調査エージェント）",
        "agent_cl_explore_desc": "プロジェクト内を高速に検索・要約する Claude\u00A0Code 標準の読み取り専用エージェントです。",
        "agent_cl_plan_lbl": "Plan（設計・計画エージェント）",
        "agent_cl_plan_desc": "実装前の設計検討と手順計画を行う Claude\u00A0Code 標準の計画エージェントです。",
        "agent_cl_general_lbl": "general-purpose（汎用タスクエージェント）",
        "agent_cl_general_desc": "複数段階の複雑なサブタスクを自律実行する Claude\u00A0Code 標準のエージェントです。",
        "ram_closed": "停止中",
        "ram_tip_title": "ローカルメモリ（RAM）使用量",
        "ram_tip_body": "選択中のAIツール名に一致するローカルプロセスと AI\u00A0モニター自身のメモリ使用量を約5秒ごとにローカル計測します。名前の異なる補助プロセスは含まれない場合があります。",
        "tok_waiting": "トークン: ローカルセッション待機中",
        "tok_ctx_short": "コンテキスト: {used} / {lim} ({pct}%)  •  出力: {out}",
        "tok_ctx_nolim": "セッション: {used}  •  出力: {out}",
        "tok_codex_bar": "コンテキスト: {used} ({pct}%)  •  5時間: {p5}%  •  週: {p7}%",
        "tok_codex_bar_5h": "コンテキスト: {used} ({pct}%)  •  5時間: {p5}%",
        "tok_codex_bar_30d": "コンテキスト: {pct}%  •  5h: {p5}%  •  週: {p7}%  •  月: {p30}%",
        "tok_tip_title": "ローカルトークン・上限ステータス",
        "tok_tip_waiting": "このプラットフォームのローカルトークン履歴はまだ読み込まれていません。会話が始まると自動更新されます。",
        "tok_tip_ctx": "現在のコンテキスト使用量: {used} / {lim} トークン ({pct}%)\n新規入力: {inp}  •  キャッシュ読込: {cache}  •  直近出力: {out}",
        "tok_tip_ctx_nolim": "現在のセッショントークン: {used}\n新規入力: {inp}  •  キャッシュ読込: {cache}  •  直近出力: {out}",
        "tok_tip_sess": "このセッションの累計消費: {tot} トークン",
        "tok_tip_5h": "5時間上限: {pct}% 使用中{rst}",
        "tok_tip_7d": "週間上限: {pct}% 使用中{rst}",
        "tok_tip_30d": "月間上限: {pct}% 使用中{rst}",
        "tok_tip_reset": "（リセット: {t}）",
        "tok_lim_5h": "5時間: {p}%",
        "tok_lim_7d": "週: {p}%",
        "tok_lim_30d": "月: {p}%",
        "tok_ctx_lbl": "コンテキスト",
        "tok_tip_custom_lim": "{lbl}上限: {pct}% 使用中{rst}",
        "tok_tip_cloud_note": "補足: ローカルのセッション記録には利用枠（%）が含まれていません。オフライン設計のため、クラウドへの問い合わせは行いません。",
        "tag_changed": "! 変更あり",
        "skill_changed_warn": "警告: このスキルファイルの内容は初回記録時と異なっています（更新日時が変わっていなくても検出されます）。",
        "skill_hash_unreadable": "注意: ファイルの整合性を検証できませんでした（サイズ超過または読込不可）。",
        "approve_changes": "承認",
        "approve_changes_tip_title": "スキルの変更を承認",
        "approve_changes_tip": "このタブで変更されたスキルファイルの現在の SHA-256 ハッシュを新しい基準として保存し、警告を解除します。",
    },
}

def load_local_skill_overrides() -> dict[str, dict[str, list[str]]]:
    """Reads optional local skill descriptions (~/.ai-monitor/local_descriptions.json).
    Never included in the GitHub repository; exists only on the user's machine."""
    try:
        if has_reparse_chain(BASE_DIR, stop_at=HOME) or has_reparse_chain(LOCAL_OVERRIDES_FILE, stop_at=HOME):
            return {}
        ok_b, raw_b = read_bounded_bytes_exact(LOCAL_OVERRIDES_FILE, MAX_CONFIG_BYTES)
        if ok_b and raw_b:
            raw_txt = raw_b.decode("utf-8-sig", errors="ignore").strip()
            if raw_txt:
                data = json.loads(raw_txt)
                if isinstance(data, dict):
                    return {str(k): v for k, v in data.items() if isinstance(v, dict)}
    except Exception:
        pass
    return {}


def normalize_skill_hash_key(path: Path | str) -> str:
    """Normalizes canonical skill file path as a stable key (case-insensitive on Windows, case-sensitive on POSIX)."""
    s = str(path)
    return os.path.normcase(s) if os.name == "nt" else s


def load_skill_hashes_state_with_bytes() -> tuple[str, dict[str, dict], bytes]:
    """Reads ~/.ai-monitor/skill_hashes.json strictly.
    Returns ('absent'|'ok'|'error', hashes_dict, orig_bytes). Rejects links, duplicate keys, non-finite numbers, >2 MiB, or invalid schema."""
    try:
        if has_reparse_chain(BASE_DIR, stop_at=HOME) or has_reparse_chain(SKILL_HASHES_FILE, stop_at=HOME):
            return "error", {}, b""
        if not SKILL_HASHES_FILE.exists():
            return "absent", {}, b""
        if not SKILL_HASHES_FILE.is_file():
            return "error", {}, b""
        ok_b, raw_b = read_bounded_bytes_exact(SKILL_HASHES_FILE, MAX_CONFIG_BYTES)
        if not ok_b:
            return "error", {}, b""
        raw_txt = raw_b.decode("utf-8-sig")
        if not raw_txt.strip():
            # Mevcut fakat 0 bayt veya bosluklu kayit dosyasi ilk kullanim degildir; gecersiz kayit sayilir
            return "error", {}, raw_b
        data = json.loads(
            raw_txt,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_nonfinite_json_constant,
            parse_float=_parse_finite_json_float,
        )
        if not isinstance(data, dict):
            return "error", {}, raw_b
        if data.get("version") != 1 or not isinstance(data.get("hashes"), dict):
            return "error", {}, raw_b
        cleaned: dict[str, dict] = {}
        for k, v in data["hashes"].items():
            if not isinstance(k, str) or not k or not isinstance(v, dict):
                return "error", {}, raw_b
            sha = v.get("sha256")
            fs = v.get("first_seen")
            if not isinstance(sha, str) or not _SHA256_HEX_RE.match(sha):
                return "error", {}, raw_b
            if isinstance(fs, bool) or not isinstance(fs, (int, float)) or not math.isfinite(float(fs)):
                return "error", {}, raw_b
            cleaned[k] = {"sha256": sha, "first_seen": int(fs)}
        return "ok", cleaned, raw_b
    except Exception:
        return "error", {}, b""


def save_skill_hashes(hashes: dict[str, dict], expected_orig_bytes: bytes) -> bool:
    """Atomically writes ~/.ai-monitor/skill_hashes.json without clobbering links or concurrent edits."""
    try:
        if has_reparse_chain(BASE_DIR, stop_at=HOME) or has_reparse_chain(SKILL_HASHES_FILE, stop_at=HOME):
            return False
        atomic_write_json(
            SKILL_HASHES_FILE,
            {"version": 1, "hashes": hashes},
            expected_orig_bytes=expected_orig_bytes,
        )
        return True
    except Exception:
        return False


def compute_skill_file_integrity(path_str: str, allowed_roots: list[Path]) -> tuple[str, str, str, str]:
    """Hashes a skill file directly from disk content (ignoring mtime to defeat timestomping).
    Returns (status: 'ok'|'unreadable'|'unsafe', key, sha256_hex, mtime_fmt)."""
    if not path_str or is_remote_or_device_path(path_str):
        return "unsafe", "", "", ""
    try:
        cand = Path(path_str)
        if not cand.is_absolute():
            return "unsafe", "", "", ""
    except Exception:
        return "unsafe", "", "", ""

    resolved: Path | None = None
    for root in allowed_roots:
        r_res = _validated_root_dir(root)
        if r_res is None:
            continue
        res = _resolve_inside_boundary(cand, r_res, boundary_raw=root)
        if res is not None:
            resolved = res
            break
    if resolved is None:
        return "unsafe", normalize_skill_hash_key(cand), "", ""

    key = normalize_skill_hash_key(resolved)
    try:
        mtime_str = datetime.fromtimestamp(resolved.stat().st_mtime).strftime("%d.%m %H:%M")
    except Exception:
        mtime_str = ""
    ok_b, raw_b = read_bounded_bytes_exact(resolved, MAX_SKILL_HASH_BYTES)
    if not ok_b:
        return "unreadable", key, "", mtime_str
    return "ok", key, hashlib.sha256(raw_b).hexdigest(), mtime_str


def evaluate_skill_integrity(
    skill_items: list[dict],
    allowed_roots: list[Path],
    persist_new_baselines: bool = True,
    previous_results: dict[str, dict] | None = None,
    block_auto_baseline: bool = False,
) -> dict[str, dict]:
    """Compares discovered skill file contents against ~/.ai-monitor/skill_hashes.json.
    Records first-seen SHA-256 baselines only on a truly absent/valid store; never auto-trusts
    when an existing hash file is empty/corrupt or when any platform holds an active alert."""
    st_h, stored_hashes, orig_b = load_skill_hashes_state_with_bytes()
    prev_map = previous_results if isinstance(previous_results, dict) else {}
    had_prior_alerts = bool(block_auto_baseline) or any(
        isinstance(v, dict) and v.get("changed") for v in prev_map.values()
    )
    writable = (st_h == "ok") or (st_h == "absent" and not had_prior_alerts)
    new_entries: dict[str, dict] = {}
    results: dict[str, dict] = {}
    now_int = int(time.time())

    seen_paths: set[str] = set()
    for item in skill_items:
        raw_path = str(item.get("path") or "")
        if not raw_path:
            continue
        p_norm = normalize_skill_hash_key(raw_path)
        if p_norm in seen_paths:
            continue
        seen_paths.add(p_norm)

        ist, key, digest, mtime_str = compute_skill_file_integrity(raw_path, allowed_roots)
        prev_info = _as_dict(prev_map.get(p_norm) or (prev_map.get(key) if key else None))
        prev_changed = bool(prev_info.get("changed"))

        if st_h == "error" or (st_h == "absent" and had_prior_alerts):
            # Gecerli butunluk kaydi okunamadiysa mevcut uyarilari koru ve otomatik guvenilir temel olusturma
            if ist == "unsafe" and not prev_changed:
                continue
            info = {
                "changed": prev_changed,
                "unreadable": True,
                "sha256": digest if ist == "ok" else "",
                "mtime": mtime_str,
                "key": key,
            }
        elif ist == "ok":
            baseline_entry = stored_hashes.get(key)
            if baseline_entry is None:
                if prev_changed:
                    changed = True
                else:
                    if writable and persist_new_baselines and key not in new_entries:
                        new_entries[key] = {"sha256": digest, "first_seen": now_int}
                    changed = False
            else:
                changed = digest != baseline_entry["sha256"]
            info = {
                "changed": changed,
                "unreadable": False,
                "sha256": digest,
                "mtime": mtime_str,
                "key": key,
            }
        elif ist == "unreadable":
            had_baseline = (key in stored_hashes) or prev_changed
            info = {
                "changed": had_baseline,
                "unreadable": True,
                "sha256": "",
                "mtime": mtime_str,
                "key": key,
            }
        else:
            had_baseline = (bool(key) and (key in stored_hashes)) or prev_changed
            if not had_baseline:
                continue
            info = {
                "changed": True,
                "unreadable": True,
                "sha256": "",
                "mtime": "",
                "key": key,
            }
        results[p_norm] = info
        if key and key != p_norm:
            results[key] = info

    if writable and new_entries:
        merged = dict(stored_hashes)
        merged.update(new_entries)
        save_skill_hashes(merged, orig_b)

    return results


THEMES: dict[str, dict[str, str]] = {
    "dark": {
        "bg": "#161B22",
        "header_bg": "#0D1117",
        "card": "#1F2630",
        "card_hover": "#283240",
        "border": "#30363D",
        "text": "#E6EDF3",
        "muted": "#8B949E",
        "section": "#9FB3C8",
        "active_bg": "#133524",
        "active_fg": "#56D364",
        "active_dot": "#3FB950",
        "recent_bg": "#15283C",
        "recent_fg": "#79C0FF",
        "recent_dot": "#58A6FF",
        "idle_dot": "#484F58",
        "badge_bg": "#1F3A5F",
        "badge_fg": "#A5D6FF",
        "btn_bg": "#21262D",
        "btn_active": "#1F4B35",
        "btn_fg": "#C9D1D9",
        "tip_bg": "#2D333B",
        "tip_fg": "#F0F6FC",
        "tip_border": "#58A6FF",
        "input_bg": "#0D1117",
        "promo_bg": "#2B2412",
        "promo_fg": "#F2CC60",
    },
    "light": {
        "bg": "#F4F5F7",
        "header_bg": "#E9ECEF",
        "card": "#FFFFFF",
        "card_hover": "#EEF2F6",
        "border": "#D0D7DE",
        "text": "#1F2328",
        "muted": "#59636E",
        "section": "#424A53",
        "active_bg": "#DCFCE7",
        "active_fg": "#166534",
        "active_dot": "#16A34A",
        "recent_bg": "#E0F2FE",
        "recent_fg": "#075985",
        "recent_dot": "#0284C7",
        "idle_dot": "#B6BFC9",
        "badge_bg": "#DBEAFE",
        "badge_fg": "#1E40AF",
        "btn_bg": "#FFFFFF",
        "btn_active": "#DCFCE7",
        "btn_fg": "#24292F",
        "tip_bg": "#1F2328",
        "tip_fg": "#F6F8FA",
        "tip_border": "#0969DA",
        "input_bg": "#FFFFFF",
        "promo_bg": "#FEF3C7",
        "promo_fg": "#92400E",
    },
}

CATEGORY_MAP: dict[str, tuple[int, str, str]] = {
    "gdocs": (1, "google", "cat_google"),
    "gdrive": (1, "google", "cat_google"),
    "gsheets": (1, "google", "cat_google"),
    "gslides": (1, "google", "cat_google"),
    "system": (2, "system", "cat_system"),
    "codex-system": (2, "codex-system", "cat_codex_system"),
    "claude-commands": (2, "claude-commands", "cat_claude_cmd"),
    "gemini-api": (3, "gemini-api", "cat_gemini_api"),
    "chrome-devtools-plugin": (4, "chrome", "cat_chrome"),
    "scientific-literature": (5, "scilit", "cat_scilit"),
    "firebase": (6, "firebase", "cat_firebase"),
    "android-cli-plugin": (7, "android", "cat_android"),
    "google-antigravity-sdk": (8, "sdk", "cat_sdk"),
    "chemistry": (9, "chem", "cat_chem"),
    "genomics": (10, "genomics", "cat_genomics"),
    "structural-biology": (11, "structbio", "cat_structbio"),
    "robotics": (12, "robotics", "cat_robotics"),
    "science-overview": (13, "science", "cat_science"),
}


def parse_frontmatter(md_path: Path) -> tuple[str, str]:
    name = ""
    desc = ""
    try:
        if is_remote_or_device_path(str(md_path)):
            raise OSError("remote or device path")
        with md_path.open("r", encoding="utf-8", errors="ignore") as f:
            lines = [f.readline(4096) for _ in range(45)]
        text = "".join(lines)
        fm_match = re.match(r"^\s*---\s*\r?\n(.*?)\r?\n---", text, re.DOTALL)
        if fm_match:
            block = fm_match.group(1)
            m_name = re.search(r"(?m)^\s*name\s*:\s*['\"]?([^'\"\r\n]+)['\"]?\s*$", block)
            if m_name:
                name = m_name.group(1).strip()

            m_desc = re.search(r"(?m)^\s*description\s*:\s*(.*)$", block)
            if m_desc:
                first = m_desc.group(1).strip()
                if first in (">-", ">", "|", "|-", ""):
                    idx = block.find(m_desc.group(0)) + len(m_desc.group(0))
                    rest_lines = block[idx:].splitlines()
                    collected = []
                    for rl in rest_lines:
                        if not rl.strip():
                            if collected:
                                break
                            continue
                        if rl.startswith((" ", "\t")):
                            collected.append(rl.strip())
                        else:
                            break
                    desc = " ".join(collected)
                else:
                    desc = first.strip("'\"")
        else:
            is_skill_or_agent = md_path.stem.lower() in ("skill", "agent")
            body_lines = [ln.strip() for ln in lines if ln.strip()]
            para = []
            heading = ""
            for ln in body_lines:
                if ln.startswith("#"):
                    if not heading:
                        heading = ln.lstrip("#").strip()
                else:
                    para.append(ln)
                    if len(" ".join(para)) > 180:
                        break
            if not is_skill_or_agent and heading and not name:
                name = heading
            elif is_skill_or_agent and heading and not para:
                para.append(heading)
            desc = " ".join(para)[:260]
    except Exception:
        pass

    if not name:
        stem = md_path.stem
        if stem.lower() in ("skill", "agent"):
            parent = md_path.parent.name
            name = md_path.parent.parent.name if parent.lower() in ("skills", "agents") else parent
        else:
            name = stem
    return name, desc


def parse_toml_agent(toml_path: Path) -> tuple[str, str]:
    """OpenAI Codex .toml ozel vekil dosyasindan name ve description okur (64 KB sinirli)."""
    name = ""
    desc = ""
    try:
        raw_text = read_bounded_text(toml_path, 65536)
        if raw_text:
            if tomllib is not None:
                data = tomllib.loads(raw_text)
                if isinstance(data, dict):
                    name = str(data.get("name") or "").strip()
                    desc = str(data.get("description") or "").strip()
                    model = str(data.get("model") or "").strip()
                    if model and desc:
                        desc = f"{desc} ({model})"
                    elif model and not desc:
                        desc = model
            else:
                name = parse_toml_field_fallback(raw_text, "name")
                desc = parse_toml_field_fallback(raw_text, "description")
                model = parse_toml_field_fallback(raw_text, "model")
                if model and desc:
                    desc = f"{desc} ({model})"
                elif model and not desc:
                    desc = model
    except Exception:
        pass
    return name or toml_path.stem, desc[:260]


def _unescape_toml_basic(raw: str) -> str:
    def _repl(match: re.Match[str]) -> str:
        esc = match.group(1)
        simple = {"b": "\b", "t": "\t", "n": "\n", "f": "\f", "r": "\r", '"': '"', "\\": "\\"}
        if esc in simple:
            return simple[esc]
        if esc.startswith(("u", "U")):
            try:
                return chr(int(esc[1:], 16))
            except Exception:
                return match.group(0)
        return match.group(0)

    return re.sub(r'\\([btnfr"\\]|u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8})', _repl, raw)


def parse_toml_field_fallback(raw_text: str, key: str) -> str:
    """Python 3.10 icin ust duzey TOML metin alani okuyucusu (cok satirli ve \\uXXXX destekli)."""
    for pat, unescape in (
        (rf'(?ms)^\s*{re.escape(key)}\s*=\s*"""(.*?)"""', True),
        (rf"(?ms)^\s*{re.escape(key)}\s*=\s*'''(.*?)'''", False),
        (rf'(?m)^\s*{re.escape(key)}\s*=\s*"((?:[^"\\\r\n]|\\.)*)"', True),
        (rf"(?m)^\s*{re.escape(key)}\s*=\s*'([^'\r\n]*)'", False),
    ):
        m = re.search(pat, raw_text)
        if m:
            body = m.group(1)
            if body.startswith("\r\n"):
                body = body[2:]
            elif body.startswith("\n"):
                body = body[1:]
            return (_unescape_toml_basic(body) if unescape else body).strip()
    return ""


def scan_agents_in_dir(
    adir: Path,
    tag: str,
    platform: str = "",
    boundary_root: Path | None = None,
) -> list[dict]:
    found: list[dict] = []
    b_raw = boundary_root if boundary_root is not None else adir
    b_res = _validated_root_dir(b_raw)
    if b_res is None:
        return found
    a_res = _validated_root_dir(adir, stop_at=b_raw)
    if a_res is None:
        return found
    try:
        a_res.relative_to(b_res)
    except Exception:
        return found
    allow_toml = (not platform) or (platform == "codex")
    allow_md = (not platform) or (platform in ("antigravity", "claude"))
    for entry in sorted(adir.iterdir(), key=lambda p: p.name.lower()):
        if is_reparse_or_symlink(entry):
            continue
        if entry.is_file() and entry.suffix.lower() == ".toml":
            if not allow_toml or entry.name.lower() == "config.toml":
                continue
            res_toml = _resolve_inside_boundary(entry, b_res, boundary_raw=b_raw)
            if res_toml is None:
                continue
            aname, adesc = parse_toml_agent(res_toml)
            found.append(
                {
                    "id": aname.lower(),
                    "name": aname,
                    "desc": adesc or str(res_toml),
                    "path": str(res_toml),
                    "tag": tag,
                }
            )
            continue
        if not allow_md:
            continue
        md: Path | None = None
        if entry.is_file() and entry.suffix.lower() == ".md":
            if entry.name.lower() not in ("readme.md", "agents.md", "agents.override.md"):
                md = _resolve_inside_boundary(entry, b_res, boundary_raw=b_raw)
        elif entry.is_dir():
            for cand in ("agent.md", "AGENT.md", "Agent.md"):
                p = entry / cand
                if p.is_file():
                    md = _resolve_inside_boundary(p, b_res, boundary_raw=b_raw)
                    break
        if md is not None:
            aname, adesc = parse_frontmatter(md)
            found.append(
                {
                    "id": aname.lower(),
                    "name": aname,
                    "desc": adesc or str(md),
                    "path": str(md),
                    "tag": tag,
                }
            )
    return found


def scan_skills_in_dir(sdir: Path, boundary_root: Path | None = None) -> list[dict[str, str]]:
    skills: list[dict[str, str]] = []
    b_raw = boundary_root if boundary_root is not None else sdir
    b_res = _validated_root_dir(b_raw)
    if b_res is None:
        return skills
    s_res = _validated_root_dir(sdir, stop_at=b_raw)
    if s_res is None:
        return skills
    try:
        s_res.relative_to(b_res)
    except Exception:
        return skills
    for entry in sorted(sdir.iterdir(), key=lambda p: p.name.lower()):
        if entry.name.startswith(".") or is_reparse_or_symlink(entry):
            continue
        md_cand = entry / "SKILL.md"
        if entry.is_dir() and md_cand.is_file():
            md = _resolve_inside_boundary(md_cand, b_res, boundary_raw=b_raw)
            if md is None:
                continue
            name, raw_desc = parse_frontmatter(md)
            skills.append(
                {
                    "name": name,
                    "folder": entry.name,
                    "raw_desc": raw_desc or str(md),
                    "path": str(md),
                    "source": "personal",
                }
            )
    return skills


def read_plugin_display_name(
    plugin_root: Path,
    fallback: str,
    boundary_root: Path | None = None,
) -> str:
    """Eklenti klasorundeki plugin.json dosyasindan okunabilir adi junction/sinir korumali ceker."""
    b_raw = boundary_root if boundary_root is not None else plugin_root
    b_res = _validated_root_dir(b_raw)
    if b_res is not None and not has_reparse_chain(plugin_root, stop_at=b_raw):
        for rel in (
            ".codex-plugin/plugin.json",
            ".claude-plugin/plugin.json",
            "plugin.json",
        ):
            res_pj = _resolve_inside_boundary(plugin_root / rel, b_res, boundary_raw=b_raw)
            raw_pj = read_bounded_text(res_pj, 262144) if res_pj is not None else ""
            if raw_pj:
                try:
                    d = _as_dict(json.loads(raw_pj))
                    cand = (
                        _as_dict(d.get("interface")).get("displayName")
                        or d.get("displayName")
                        or d.get("display_name")
                        or d.get("name")
                    )
                    if cand and isinstance(cand, str) and not cand.startswith("app-"):
                        cand = cand.strip()
                        if cand.islower() and " " not in cand and len(cand) > 3:
                            cand = cand.title()
                        return cand
                except Exception:
                    pass
    # Opak app-<hex> kimliklerini gizle, icindeki ilk yetenekten sade ad uret
    if fallback.startswith("app-") and len(fallback) > 12:
        if b_res is not None:
            for sk_md in _safe_rglob_files(plugin_root, "SKILL.md", b_raw)[:1]:
                sk_name = sk_md.parent.name.lower()
                for known, pretty in (
                    ("wordpress", "WordPress"),
                    ("spotify", "Spotify"),
                    ("notion", "Notion"),
                    ("figma", "Figma"),
                    ("slack", "Slack"),
                    ("github", "GitHub"),
                    ("linear", "Linear"),
                    ("jira", "Jira"),
                ):
                    if known in sk_name:
                        return pretty
        return "App Plugins"
    return fallback.replace("-", " ").title() if fallback.islower() else fallback


def scan_claude_commands_dir(cmd_dir: Path, boundary_root: Path | None = None) -> list[tuple[str, str, str]]:
    """~/.claude/commands veya <proje>/.claude/commands altindaki komutlari (alt klasorler ad:komut) tarar."""
    items: list[tuple[str, str, str]] = []
    b_raw = boundary_root if boundary_root is not None else cmd_dir
    b_res = _validated_root_dir(b_raw)
    if b_res is None:
        return items
    cmd_res = _validated_root_dir(cmd_dir, stop_at=b_raw)
    if cmd_res is None:
        return items
    try:
        cmd_res.relative_to(b_res)
    except Exception:
        return items
    for md in _safe_rglob_files(cmd_dir, "*.md", b_raw):
        if md.name.lower() == "readme.md":
            continue
        # Cagri adi her zaman dosya adindan (ve alt klasorlerden) gelir; '# Baslik' asla komut adi olmaz
        _title, desc = parse_frontmatter(md)
        try:
            rel_parts = md.relative_to(cmd_res).with_suffix("").parts
            name = ":".join(rel_parts) if rel_parts else md.stem
        except Exception:
            name = md.stem
        items.append((name, desc or str(md), str(md)))
    return items


def version_sort_key(name: str) -> tuple:
    """'1.10' > '1.9' ve '10' > '9' olacak bicimde sayisal surum anahtari uretir."""
    parts = re.split(r"(\d+)", name.lower())
    return tuple((1, int(p), "") if p.isdigit() else (0, 0, p) for p in parts if p != "")


def discover_platform_skills(platform: str) -> tuple[list[dict[str, str]], list[dict[str, str]], dict[str, dict]]:
    """Secili platformun kisisel yeteneklerini, diger (eklenti/sistem) yeteneklerini ve eklenti vekillerini tarar."""
    personal: list[dict[str, str]] = []
    others: dict[str, dict[str, str]] = {}
    plugin_agents: dict[str, dict] = {}

    if platform == "antigravity":
        if _validated_root_dir(GEMINI_CONFIG) is not None:
            personal = scan_skills_in_dir(GEMINI_CONFIG / "skills", boundary_root=GEMINI_CONFIG)
            plugins_dir = GEMINI_CONFIG / "plugins"
            if not has_reparse_chain(plugins_dir, stop_at=GEMINI_CONFIG) and plugins_dir.is_dir():
                for pdir in sorted(plugins_dir.iterdir(), key=lambda p: p.name.lower()):
                    if is_reparse_or_symlink(pdir) or not pdir.is_dir() or pdir.name.startswith("."):
                        continue
                    plugin_name = pdir.name
                    psk_dir = pdir / "skills"
                    if not is_reparse_or_symlink(psk_dir) and psk_dir.is_dir():
                        for md in _safe_rglob_files(psk_dir, "SKILL.md", GEMINI_CONFIG):
                            name, desc = parse_frontmatter(md)
                            others[f"{name.lower()}::{plugin_name.lower()}"] = {
                                "name": name,
                                "group": plugin_name,
                                "desc": desc or str(md),
                                "path": str(md),
                                "source": "other",
                            }
                    ag_dir = pdir / "agents"
                    if not is_reparse_or_symlink(ag_dir) and ag_dir.is_dir():
                        for item in scan_agents_in_dir(ag_dir, tag=plugin_name, platform="antigravity", boundary_root=GEMINI_CONFIG):
                            plugin_agents[item["id"]] = item
        if _validated_root_dir(BUILTIN_SKILLS_DIR) is not None:
            for md in _safe_rglob_files(BUILTIN_SKILLS_DIR, "SKILL.md", BUILTIN_SKILLS_DIR):
                name, desc = parse_frontmatter(md)
                others[f"{name.lower()}::builtin"] = {
                    "name": name,
                    "group": "system",
                    "desc": desc or str(md),
                    "path": str(md),
                    "source": "other",
                }

    elif platform == "codex":
        seen: set[str] = set()
        for sdir, broot in ((CODEX_CONFIG / "skills", CODEX_CONFIG), (HOME / ".agents" / "skills", HOME / ".agents")):
            for item in scan_skills_in_dir(sdir, boundary_root=broot):
                if item["name"].lower() not in seen:
                    seen.add(item["name"].lower())
                    personal.append(item)

        if _validated_root_dir(CODEX_CONFIG) is not None:
            # Codex yerlesik .system yetenekleri kapali cekmeceye (Codex Sistem kategorisi)
            sys_dir = CODEX_CONFIG / "skills" / ".system"
            if not has_reparse_chain(sys_dir, stop_at=CODEX_CONFIG) and sys_dir.is_dir():
                for md in _safe_rglob_files(sys_dir, "SKILL.md", CODEX_CONFIG):
                    name, desc = parse_frontmatter(md)
                    others[f"{name.lower()}::codex-system"] = {
                        "name": name,
                        "group": "codex-system",
                        "desc": desc or str(md),
                        "path": str(md),
                        "source": "other",
                    }

            # Codex plugins/cache/<marketplace>/<plugin>/<version>/skills/<skill>/SKILL.md
            cache_dir = CODEX_CONFIG / "plugins" / "cache"
            if not has_reparse_chain(cache_dir, stop_at=CODEX_CONFIG) and cache_dir.is_dir():
                for mkt in sorted(cache_dir.iterdir(), key=lambda p: p.name.lower()):
                    if is_reparse_or_symlink(mkt) or not mkt.is_dir():
                        continue
                    for plug in sorted(mkt.iterdir(), key=lambda p: p.name.lower()):
                        if is_reparse_or_symlink(plug) or not plug.is_dir():
                            continue
                        ver_dirs = sorted(
                            [d for d in plug.iterdir() if not is_reparse_or_symlink(d) and d.is_dir()],
                            key=lambda p: version_sort_key(p.name),
                        )
                        if not ver_dirs and any(is_reparse_or_symlink(d) for d in plug.iterdir()):
                            continue
                        plug_root = ver_dirs[-1] if ver_dirs else plug
                        disp = read_plugin_display_name(plug_root, plug.name, boundary_root=CODEX_CONFIG)
                        for md in _safe_rglob_files(plug_root, "SKILL.md", CODEX_CONFIG):
                            name, desc = parse_frontmatter(md)
                            others[f"{name.lower()}::{disp.lower()}"] = {
                                "name": name,
                                "group": disp,
                                "desc": desc or str(md),
                                "path": str(md),
                                "source": "other",
                            }
                        for ag_dir in _safe_rglob_dirs(plug_root, "agents", CODEX_CONFIG):
                            for item in scan_agents_in_dir(ag_dir, tag=disp, platform="codex", boundary_root=CODEX_CONFIG):
                                plugin_agents[item["id"]] = item

    elif platform == "claude":
        if _validated_root_dir(CLAUDE_CONFIG) is not None:
            personal = scan_skills_in_dir(CLAUDE_CONFIG / "skills", boundary_root=CLAUDE_CONFIG)

            # Claude ozel komutlari (~/.claude/commands/**/*.md, alt klasorler namespace:ad biciminde)
            for name, desc_txt, md_str in scan_claude_commands_dir(CLAUDE_CONFIG / "commands", boundary_root=CLAUDE_CONFIG):
                others[f"{name.lower()}::claude-commands"] = {
                    "name": name,
                    "group": "claude-commands",
                    "desc": desc_txt,
                    "path": md_str,
                    "source": "other",
                }

            # Claude eklentileri (~/.claude/plugins/**/SKILL.md ve agents/)
            cplug = CLAUDE_CONFIG / "plugins"
            if not has_reparse_chain(cplug, stop_at=CLAUDE_CONFIG) and cplug.is_dir():
                for pdir in sorted(cplug.iterdir(), key=lambda p: p.name.lower()):
                    if is_reparse_or_symlink(pdir) or not pdir.is_dir() or pdir.name.startswith("."):
                        continue
                    roots: list[tuple[Path, str]] = []
                    if pdir.name == "cache":
                        for mkt in sorted(pdir.iterdir(), key=lambda p: p.name.lower()):
                            if not is_reparse_or_symlink(mkt) and mkt.is_dir():
                                for plug in sorted(mkt.iterdir(), key=lambda p: p.name.lower()):
                                    if not is_reparse_or_symlink(plug) and plug.is_dir():
                                        has_direct_manifest = (
                                            (not is_reparse_or_symlink(plug / "plugin.json") and (plug / "plugin.json").is_file())
                                            or (not is_reparse_or_symlink(plug / ".claude-plugin") and (plug / ".claude-plugin").is_dir())
                                            or (not is_reparse_or_symlink(plug / "skills") and (plug / "skills").is_dir())
                                        )
                                        ver_dirs = (
                                            []
                                            if has_direct_manifest
                                            else sorted(
                                                [d for d in plug.iterdir() if not is_reparse_or_symlink(d) and d.is_dir()],
                                                key=lambda p: version_sort_key(p.name),
                                            )
                                        )
                                        if not has_direct_manifest and not ver_dirs and any(is_reparse_or_symlink(d) for d in plug.iterdir()):
                                            continue
                                        roots.append((ver_dirs[-1] if ver_dirs else plug, plug.name))
                    else:
                        roots.append((pdir, pdir.name))
                    for plug_root, raw_name in roots:
                        disp = read_plugin_display_name(plug_root, raw_name, boundary_root=CLAUDE_CONFIG)
                        for md in _safe_rglob_files(plug_root, "SKILL.md", CLAUDE_CONFIG):
                            name, desc = parse_frontmatter(md)
                            others[f"{name.lower()}::{disp.lower()}"] = {
                                "name": name,
                                "group": disp,
                                "desc": desc or str(md),
                                "path": str(md),
                                "source": "other",
                            }
                        for ag_dir in _safe_rglob_dirs(plug_root, "agents", CLAUDE_CONFIG):
                            for item in scan_agents_in_dir(ag_dir, tag=disp, platform="claude", boundary_root=CLAUDE_CONFIG):
                                plugin_agents[item["id"]] = item

    other_list = sorted(others.values(), key=lambda x: (x["name"].lower(), x["group"].lower()))
    return personal, other_list, plugin_agents


# Icerik tabanli protokol algilama icin cok dilli operasyonel anahtar sinyaller
# (Dosya adina degil, dosyanin kendi baslik ve ilk paragraf icerigine bakar)
PROTOCOL_CONTENT_SIGNALS = (
    # Turkce
    "protokol", "ortak hafıza", "ortak hafiza", "görev devir", "gorev devir",
    "denetim notu", "denetim raporu", "karar günlüğü", "karar gunlugu",
    "yol haritası", "yol haritasi", "çalışma ilkeleri", "calisma ilkeleri",
    "proje durumu", "proje yönetimi", "proje yonetimi", "üslup", "uslup",
    "sözlük", "sozluk", "envanter", "klasör rehberi", "klasor rehberi",
    "strateji", "doğrulama", "dogrulama", "mimari", "çerçeve", "cerceve",
    # Ingilizce
    "protocol", "workflow", "roadmap", "decision log", "audit", "checklist",
    "guidelines", "style guide", "runbook", "handoff", "project status",
    "project memory", "governance", "convention", "glossary", "inventory",
    "architecture", "operating procedure", "standard operating",
    # Farsca
    "پروتکل", "قوانین", "وضعیت پروژه", "راهنمای", "ممیزی", "نقشه راه",
    # Japonca
    "プロトコル", "規約", "運用", "進捗", "監査", "チェックリスト", "ガイドライン",
)

SKIP_SCAN_DIRS = {
    ".git", "node_modules", ".venv", "venv", "__pycache__", ".idea", ".vscode",
    "dist", "build", "target", ".next", ".cache", "tmp", "temp",
}


def extract_md_references_from_rule(rule_path: Path, ws_path: Path) -> list[Path]:
    """AGENTS.md / CLAUDE.md / GEMINI.md iceriginde anilan yerel .md protokol dosyalarini bulur."""
    found: list[Path] = []
    content = read_bounded_text(rule_path, 80000)
    if not content:
        return found

    # Backtick ici yollar (`yol/dosya.md`) ve Markdown baglantilari ([...](yol/dosya.md))
    raw_refs: list[str] = []
    raw_refs.extend(re.findall(r"`([^`\r\n]{2,200}\.md)`", content, re.IGNORECASE))
    raw_refs.extend(re.findall(r"\]\(([^)\r\n]{2,200}\.md)\)", content, re.IGNORECASE))

    seen: set[str] = set()
    ws_resolved = _validated_root_dir(ws_path)
    if ws_resolved is None:
        return found

    def inside_ws(p: Path) -> Path | None:
        return _resolve_inside_boundary(p, ws_resolved, boundary_raw=ws_path)

    for ref in raw_refs:
        cleaned = ref.strip().replace("\\", "/")
        # Yalnizca bastaki './' onekini kaldir; '.agents/doc.md' gibi gizli klasorler korunur
        while cleaned.startswith("./"):
            cleaned = cleaned[2:]
        if not cleaned or "://" in cleaned or cleaned.startswith("#"):
            continue
        if os.path.isabs(cleaned) or cleaned.startswith("/") or is_remote_or_device_path(cleaned):
            continue
        if ".." in Path(cleaned).parts:
            continue
        if is_non_protocol_md(os.path.basename(cleaned).lower()):
            continue

        resolved_match: Path | None = inside_ws(ws_path / cleaned)
        if resolved_match is None and "/" not in cleaned:
            # Sadece dosya adi yazildiysa 1 alt klasorde ara
            try:
                for p in ws_path.glob(f"*/{cleaned}"):
                    resolved_match = inside_ws(p)
                    if resolved_match is not None:
                        break
            except Exception:
                resolved_match = None

        if resolved_match is not None:
            key = str(resolved_match).lower()
            if key not in seen:
                seen.add(key)
                found.append(resolved_match)
    return found


def inspect_md_protocol_content(md_path: Path) -> tuple[bool, str, str]:
    """Bir .md dosyasinin ilk 28 satirinin icerigine bakarak protokol/yonetim belgesi olup olmadigini anlar."""
    try:
        with md_path.open("r", encoding="utf-8", errors="ignore") as f:
            lines = [f.readline(4096) for _ in range(28)]
    except Exception:
        return False, md_path.stem, ""

    head_text = "".join(lines)
    head_low = head_text.lower()

    title, desc = parse_frontmatter(md_path)
    summary = desc or title or md_path.stem

    # 1. YAML frontmatter icinde acik protokol/kural/hafiza sinyali
    if re.search(r"(?im)^\s*(type|role|category)\s*:\s*.*(protocol|rule|memory|guide|audit|workflow|status)", head_text):
        return True, title, summary
    if re.search(r"(?im)^\s*(alwaysapply|trigger)\s*:", head_text):
        return True, title, summary

    # 2. Baslik veya ilk paragraf icinde operasyonel/protokol icerik sinyali
    # (Sadece duz hikaye/bolum metinlerini degil, gercek yonetim/kural/durum/protokol belgelerini yakalar)
    score = 0
    first_heading = ""
    for ln in lines[:12]:
        s = ln.strip()
        if s.startswith("#"):
            first_heading = s.lower()
            break

    for sig in PROTOCOL_CONTENT_SIGNALS:
        if sig in first_heading:
            score += 2
        elif sig in head_low:
            score += 1
        if score >= 2:
            return True, title, summary

    return False, title, summary


def discover_content_protocols(ws_path: Path, rule_files: list[Path]) -> list[dict]:
    """Projedeki protokol/yonetim belgelerini dosya adina bagimli olmadan icerik uzerinden kesfeder."""
    found: list[dict] = []
    seen_paths: set[str] = set()
    ws_resolved = _validated_root_dir(ws_path)
    if ws_resolved is None:
        return found

    def add_proto(pf: Path, source_tag: str) -> None:
        try:
            res = pf.resolve()
            rel = res.relative_to(ws_resolved).as_posix()
        except Exception:
            return
        key = str(res).lower()
        if key in seen_paths:
            return
        seen_paths.add(key)
        pf = res
        ws_path_l = ws_resolved
        try:
            mtime = datetime.fromtimestamp(pf.stat().st_mtime).strftime("%d.%m %H:%M")
        except Exception:
            mtime = ""

        title, desc = parse_frontmatter(pf)
        parent_rel = pf.parent.relative_to(ws_path_l).as_posix() if pf.parent != ws_path_l else ""
        found.append(
            {
                "name": pf.name,
                "rel": rel,
                "title": title,
                "desc": desc or title or rel,
                "path": str(pf),
                "folder": parent_rel,
                "mtime": mtime,
                "source": source_tag,
            }
        )

    # Katman 1: AGENTS.md / CLAUDE.md / proje kurallari iceriginde dogrudan referans verilen tum .md dosyalar
    for rf in rule_files:
        for ref_file in extract_md_references_from_rule(rf, ws_path):
            add_proto(ref_file, "rule_ref")

    # Katman 2: Kural dosyasinda gecmese bile iceriginde protokol/yonetim/hafiza sinyali tasiyan .md dosyalar
    # (Kok + en fazla 1 alt klasor derinligi; guvenli dosya siniri ile hizli ve dusuk RAM'li)
    scanned = 0
    max_scan = 65
    candidate_dirs = [ws_path]
    try:
        for child in sorted(ws_path.iterdir(), key=lambda p: p.name.lower()):
            if child.is_dir() and not is_reparse_or_symlink(child):
                clow = child.name.lower()
                if clow in SKIP_SCAN_DIRS or clow.startswith("."):
                    continue
                if any(skip in clow for skip in ("arsiv", "arşiv", "archive", "backup", "yedek")):
                    continue
                candidate_dirs.append(child)
    except Exception:
        pass

    for cdir in candidate_dirs:
        if scanned >= max_scan:
            break
        try:
            entries = sorted(cdir.glob("*.md"), key=lambda p: p.name.lower())
        except Exception:
            continue
        for md in entries:
            if scanned >= max_scan:
                break
            if is_non_protocol_md(md.name.lower()):
                continue
            res_md = _resolve_inside_boundary(md, ws_resolved)
            if res_md is None:
                continue
            key = str(res_md).lower()
            if key in seen_paths:
                continue
            scanned += 1
            is_proto, _t, _d = inspect_md_protocol_content(res_md)
            if is_proto:
                add_proto(res_md, "content")

    return found


def discover_project_items(platform: str, workspace: str, tr_dict: dict[str, str]) -> tuple[list[dict], list[dict], list[dict], list[dict]]:
    rules: list[dict] = []
    proj_skills: list[dict] = []
    custom_agents: list[dict] = []
    protocols: list[dict] = []

    # 1. Platforma ozel genel kural dosyasi
    if platform == "codex":
        g_root = CODEX_CONFIG
        g_file = CODEX_CONFIG / "AGENTS.md"
        g_name = "AGENTS.md"
    elif platform == "claude":
        g_root = CLAUDE_CONFIG
        g_file = CLAUDE_CONFIG / "CLAUDE.md"
        g_name = "CLAUDE.md"
    else:
        g_root = GEMINI_CONFIG
        g_file = GEMINI_CONFIG / "GEMINI.md"
        g_name = "GEMINI.md"

    g_root_res = _validated_root_dir(g_root)
    g_res = _resolve_inside_boundary(g_file, g_root_res, boundary_raw=g_root) if g_root_res is not None else None
    rules.append(
        {
            "name": g_name,
            "copy_target": g_res.as_posix() if g_res is not None else g_file.as_posix(),
            "tag": tr_dict["tag_global"],
            "exists": g_res is not None,
            "desc": tr_dict["rule_global_desc"],
            "path": str(g_res) if g_res is not None else str(g_file),
        }
    )

    # Platforma ozel ek genel kural dosyalari (varsa)
    if platform == "codex" and g_root_res is not None:
        g_ovr_res = _resolve_inside_boundary(CODEX_CONFIG / "AGENTS.override.md", g_root_res, boundary_raw=CODEX_CONFIG)
        if g_ovr_res is not None:
            rules.append(
                {
                    "name": "AGENTS.override.md",
                    "copy_target": g_ovr_res.as_posix(),
                    "tag": tr_dict["tag_global"],
                    "exists": True,
                    "desc": str(g_ovr_res),
                    "path": str(g_ovr_res),
                }
            )
    elif platform == "claude" and g_root_res is not None:
        g_crules = CLAUDE_CONFIG / "rules"
        if not has_reparse_chain(g_crules, stop_at=CLAUDE_CONFIG) and g_crules.is_dir():
            for rf in sorted(g_crules.glob("*.md"), key=lambda p: p.name.lower()):
                res_rf = _resolve_inside_boundary(rf, g_root_res, boundary_raw=CLAUDE_CONFIG)
                if res_rf is not None:
                    rules.append(
                        {
                            "name": res_rf.name,
                            "copy_target": res_rf.as_posix(),
                            "tag": tr_dict["tag_global"],
                            "exists": True,
                            "desc": str(res_rf),
                            "path": str(res_rf),
                        }
                    )

    ws_path: Path | None = None
    ws_resolved: Path | None = None
    if workspace and not is_remote_or_device_path(workspace):
        try:
            cand_ws = Path(workspace)
            if cand_ws.is_absolute():
                res_ws = _validated_root_dir(cand_ws)
                if res_ws is not None:
                    ws_path = cand_ws
                    ws_resolved = res_ws
        except Exception:
            ws_path = None
            ws_resolved = None

    if ws_path and ws_resolved:
        rule_files_for_ref_scan: list[Path] = []
        agents_md = ws_path / "AGENTS.md"
        res_agents_md = _resolve_inside_boundary(agents_md, ws_resolved)
        if res_agents_md is not None:
            rule_files_for_ref_scan.append(res_agents_md)
        rules.append(
            {
                "name": "AGENTS.md",
                "copy_target": "AGENTS.md",
                "tag": tr_dict["tag_project_rule"],
                "exists": res_agents_md is not None,
                "desc": (
                    tr_dict["rule_agents_desc"].format(proj=ws_path.name)
                    if res_agents_md is not None
                    else tr_dict["rule_agents_missing"]
                ),
                "path": str(agents_md),
            }
        )

        # Projede platforma ozel ek kok kural dosyalari (yalnizca aktif sekmeye ait kural dosyasi referans taranir)
        extra_root_rules = (
            ("GEMINI.md", ws_path / "GEMINI.md", "antigravity"),
            ("AGENTS.override.md", ws_path / "AGENTS.override.md", "codex"),
            (".codex/AGENTS.md", ws_path / ".codex" / "AGENTS.md", "codex"),
            ("CLAUDE.md", ws_path / "CLAUDE.md", "claude"),
            (".claude/CLAUDE.md", ws_path / ".claude" / "CLAUDE.md", "claude"),
            ("CLAUDE.local.md", ws_path / "CLAUDE.local.md", "claude"),
        )
        for r_label, r_path, owner_plat in extra_root_rules:
            if platform != owner_plat:
                continue
            res_r = _resolve_inside_boundary(r_path, ws_resolved)
            if res_r is not None:
                rule_files_for_ref_scan.append(res_r)
                rules.append(
                    {
                        "name": r_label,
                        "copy_target": r_label,
                        "tag": tr_dict["tag_project_rule"],
                        "exists": True,
                        "desc": tr_dict["rule_agents_desc"].format(proj=ws_path.name),
                        "path": str(res_r),
                    }
                )

        # Ekstra proje kurallari (yalnizca ilgili platformun okudugu klasorler ve ws_resolved siniri icinde)
        seen_rules: set[str] = set()
        for rel_dir, owners in (
            (".agents/rules", ("antigravity",)),
            (".agent/rules", ("antigravity",)),
            ("_agents/rules", ("antigravity",)),
            ("_agent/rules", ("antigravity",)),
            (".claude/rules", ("claude",)),
        ):
            if platform not in owners:
                continue
            rules_dir = ws_path / rel_dir
            if has_reparse_chain(rules_dir, stop_at=ws_path) or not rules_dir.is_dir():
                continue
            for rf in sorted(rules_dir.glob("*.md")):
                res_rf = _resolve_inside_boundary(rf, ws_resolved, boundary_raw=ws_path)
                if res_rf is not None and res_rf.name.lower() not in seen_rules:
                    seen_rules.add(res_rf.name.lower())
                    rule_files_for_ref_scan.append(res_rf)
                    try:
                        rel_copy = res_rf.relative_to(ws_resolved).as_posix()
                    except Exception:
                        rel_copy = res_rf.name
                    rules.append(
                        {
                            "name": res_rf.name,
                            "copy_target": rel_copy,
                            "tag": tr_dict["tag_extra_rule"],
                            "exists": True,
                            "desc": str(res_rf),
                            "path": str(res_rf),
                        }
                    )

        # Proje ici yetenekler (ve Claude Code proje komutlari) - junction ile proje disina cikis engelli
        seen_psk: set[str] = set()
        for rel_dir, owners in (
            (".agents/skills", ("antigravity", "codex")),
            (".agent/skills", ("antigravity",)),
            ("_agents/skills", ("antigravity",)),
            ("_agent/skills", ("antigravity",)),
            (".codex/skills", ("codex",)),
            (".claude/skills", ("claude",)),
        ):
            if platform not in owners:
                continue
            for sk_item in scan_skills_in_dir(ws_path / rel_dir, boundary_root=ws_resolved):
                if sk_item["name"].lower() not in seen_psk:
                    seen_psk.add(sk_item["name"].lower())
                    sk_item["source"] = "project"
                    proj_skills.append(sk_item)

        if platform == "claude":
            for name, desc_txt, md_str in scan_claude_commands_dir(
                ws_path / ".claude" / "commands", boundary_root=ws_resolved
            ):
                if name.lower() not in seen_psk:
                    seen_psk.add(name.lower())
                    proj_skills.append(
                        {
                            "name": name,
                            "raw_desc": desc_txt,
                            "path": md_str,
                            "source": "project",
                        }
                    )

        # Icerik tabanli proje protokolleri (dosya adina bagimli degil!)
        protocols = discover_content_protocols(ws_path, rule_files_for_ref_scan)

    # Proje + Kisisel Ozel Vekiller (.md ve Codex .toml); her kaynak kendi guvenilen kok siniriyla taranir
    agent_sources: list[tuple[Path, str, Path | None]] = []
    if ws_path and ws_resolved:
        proj_agent_dirs = {
            "antigravity": (".agents/agents", ".agent/agents", "_agents/agents", "_agent/agents"),
            "codex": (".codex/agents",),
            "claude": (".claude/agents",),
        }.get(platform, ())
        for rel in proj_agent_dirs:
            agent_sources.append((ws_path / rel, tr_dict["tag_project_rule"], ws_resolved))

    if platform == "antigravity":
        agent_sources.append((GEMINI_CONFIG / "agents", tr_dict["tag_custom_agent"], GEMINI_CONFIG))
    elif platform == "codex":
        agent_sources.append((CODEX_CONFIG / "agents", tr_dict["tag_custom_agent"], CODEX_CONFIG))
    elif platform == "claude":
        agent_sources.append((CLAUDE_CONFIG / "agents", tr_dict["tag_custom_agent"], CLAUDE_CONFIG))

    seen_agents: set[str] = set()
    for adir, tag, b_root in agent_sources:
        for item in scan_agents_in_dir(adir, tag=tag, platform=platform, boundary_root=b_root):
            if item["id"] not in seen_agents:
                seen_agents.add(item["id"])
                custom_agents.append(item)

    return rules, proj_skills, custom_agents, protocols


def atomic_write_json(target: Path, data: dict, expected_orig_bytes: bytes | None = None) -> bytes:
    """Dosyayi gecici dosya uzerinden fsync ve her denemede surum kontrolu ile atomik yazar."""
    if has_reparse_chain(BASE_DIR, stop_at=HOME) or (target.exists() and is_reparse_or_symlink(target)):
        raise OSError(f"Refusing to write through symlink/junction: {target}")
    text = json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
    encoded = text.encode("utf-8")
    if len(encoded) > MAX_CONFIG_BYTES:
        raise ValueError(f"JSON payload exceeds {MAX_CONFIG_BYTES}-byte limit")
    BASE_DIR.mkdir(parents=True, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=target.stem + "_", suffix=".tmp", dir=str(BASE_DIR))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(encoded)
            f.flush()
            os.fsync(f.fileno())
        last_err: OSError | None = None
        for _ in range(5):
            if expected_orig_bytes is not None:
                if target.exists():
                    ok_cur, cur_bytes = read_bounded_bytes_exact(target, MAX_CONFIG_BYTES + 65536)
                    if not ok_cur or cur_bytes != expected_orig_bytes:
                        raise OSError(f"Concurrent external modification detected on {target}")
                elif expected_orig_bytes != b"":
                    raise OSError(f"Target disappeared before replace: {target}")
            try:
                os.replace(tmp_path, target)
                return encoded
            except PermissionError as exc:
                last_err = exc
                time.sleep(0.02)
        raise last_err or OSError(f"Could not replace {target}")
    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except Exception:
                pass


def ensure_ipc_token() -> str:
    """Yerel UDP kapatma komutu icin kullaniciya ozel rastgele belirteci (~/.ai-monitor/.ipc_token) okur veya olusturur."""
    if has_reparse_chain(BASE_DIR, stop_at=HOME) or has_reparse_chain(IPC_TOKEN_FILE, stop_at=HOME):
        return ""
    ok_b, raw_b = read_bounded_bytes_exact(IPC_TOKEN_FILE, 256)
    raw = raw_b.decode("ascii", errors="ignore").strip() if ok_b else ""
    if len(raw) >= 16 and re.fullmatch(r"[A-Za-z0-9]+", raw):
        return raw
    try:
        if has_reparse_chain(BASE_DIR, stop_at=HOME) or (IPC_TOKEN_FILE.exists() and is_reparse_or_symlink(IPC_TOKEN_FILE)):
            return ""
        BASE_DIR.mkdir(parents=True, exist_ok=True)
        tok = secrets.token_hex(16)
        fd, tmp_path = tempfile.mkstemp(prefix="ipc_", suffix=".tmp", dir=str(BASE_DIR))
        try:
            if sys.platform != "win32":
                try:
                    os.chmod(tmp_path, 0o600)
                except Exception:
                    pass
            with os.fdopen(fd, "w", encoding="ascii", newline="\n") as f:
                f.write(tok + "\n")
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, IPC_TOKEN_FILE)
        finally:
            if os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except Exception:
                    pass
        return tok
    except Exception:
        return ""


def dir_signature() -> tuple[float, ...]:
    groups = (
        (
            GEMINI_CONFIG,
            (
                GEMINI_CONFIG / "GEMINI.md",
                GEMINI_CONFIG / "skills",
                GEMINI_CONFIG / "agents",
                GEMINI_CONFIG / "plugins",
                GEMINI_CONFIG / "hooks.json",
            ),
        ),
        (
            CODEX_CONFIG,
            (
                CODEX_CONFIG / "AGENTS.md",
                CODEX_CONFIG / "AGENTS.override.md",
                CODEX_CONFIG / "skills",
                CODEX_CONFIG / "agents",
                CODEX_CONFIG / "plugins",
                CODEX_CONFIG / "hooks.json",
            ),
        ),
        (
            CLAUDE_CONFIG,
            (
                CLAUDE_CONFIG / "CLAUDE.md",
                CLAUDE_CONFIG / "rules",
                CLAUDE_CONFIG / "skills",
                CLAUDE_CONFIG / "agents",
                CLAUDE_CONFIG / "commands",
                CLAUDE_CONFIG / "plugins",
                CLAUDE_CONFIG / "settings.json",
            ),
        ),
    )
    sig: list[float] = []
    for root_dir, subpaths in groups:
        if _validated_root_dir(root_dir) is None:
            sig.extend(0.0 for _ in subpaths)
            continue
        for p in subpaths:
            try:
                sig.append(p.stat().st_mtime if (not has_reparse_chain(p, stop_at=root_dir) and p.exists()) else 0.0)
            except Exception:
                sig.append(0.0)
    return tuple(sig)


class FlatButton(tk.Label):
    """Windows, macOS Aqua ve Linux'ta koyu/acik tema renklerini birebir koruyan duz dugme."""

    def __init__(
        self,
        parent: tk.Widget,
        text: str,
        command,
        bg: str,
        fg: str,
        active_bg: str,
        active_fg: str,
        font,
        padx: int = 6,
        pady: int = 2,
        anchor: str = "center",
        width: int = 0,
    ):
        kw: dict = {
            "text": text,
            "bg": bg,
            "fg": fg,
            "font": font,
            "padx": padx,
            "pady": pady,
            "anchor": anchor,
            "cursor": "hand2",
            "bd": 0,
            "highlightthickness": 0,
        }
        if width > 0:
            kw["width"] = width
        super().__init__(parent, **kw)
        self._cmd = command
        self._bg = bg
        self._fg = fg
        self._active_bg = active_bg
        self._active_fg = active_fg
        self.bind("<Button-1>", self._on_click, add="+")
        self.bind("<Enter>", self._on_enter, add="+")
        self.bind("<Leave>", self._on_leave, add="+")

    def _on_click(self, _event=None) -> None:
        if callable(self._cmd):
            self._cmd()

    def _on_enter(self, _event=None) -> None:
        try:
            super().configure(bg=self._active_bg, fg=self._active_fg)
        except Exception:
            pass

    def _on_leave(self, _event=None) -> None:
        try:
            super().configure(bg=self._bg, fg=self._fg)
        except Exception:
            pass

    def configure(self, cnf=None, **kw):
        if "bg" in kw:
            self._bg = kw["bg"]
        if "fg" in kw:
            self._fg = kw["fg"]
        return super().configure(cnf, **kw)

    config = configure


class HoverTooltip:
    """Ekranin sag kenarindan tasmayan anlik aciklama balonu."""

    def __init__(self, root: tk.Tk, get_theme, is_rtl_fn=None):
        self.root = root
        self.get_theme = get_theme
        self.is_rtl_fn = is_rtl_fn or (lambda: False)
        self.win: tk.Toplevel | None = None
        self._after_id: str | None = None
        self._text = ""
        self._title = ""

    def bind(self, widget: tk.Widget, title: str, text: str) -> None:
        # Tekrarli render'larda olay sizintisini onlemek icin her widget'a en fazla bir kez baglanir
        widget._tip_data = (title, text)  # type: ignore[attr-defined]
        if getattr(widget, "_tip_bound", False):
            return
        widget._tip_bound = True  # type: ignore[attr-defined]
        widget.bind("<Enter>", lambda e, w=widget: self._on_enter(e, w), add="+")
        widget.bind("<Leave>", lambda _e: self.hide(), add="+")
        widget.bind("<ButtonPress>", lambda _e: self.hide(), add="+")

    def _on_enter(self, event, widget: tk.Widget) -> None:
        title, text = getattr(widget, "_tip_data", ("", ""))
        self.schedule(event, title, text)

    def schedule(self, event, title: str, text: str) -> None:
        self.hide()
        self._title = title
        self._text = text
        x, y = event.x_root, event.y_root
        self._after_id = self.root.after(260, lambda: self.show(x, y))

    def show(self, x: int, y: int) -> None:
        if not self._text:
            return
        th = self.get_theme()
        win = tk.Toplevel(self.root)
        win.wm_overrideredirect(True)
        if sys.platform == "darwin":
            try:
                win.tk.call("::tk::unsupported::MacWindowStyle", "style", win._w, "help", "none")
            except Exception:
                pass
        try:
            win.wm_attributes("-topmost", True)
        except Exception:
            pass
        self.win = win

        frame = tk.Frame(
            win,
            bg=th["tip_bg"],
            highlightbackground=th["tip_border"],
            highlightthickness=1,
            padx=10,
            pady=7,
        )
        frame.pack()

        rtl = bool(self.is_rtl_fn())
        anc = "e" if rtl else "w"
        jst = "right" if rtl else "left"

        if self._title:
            tk.Label(
                frame,
                text=self._title,
                bg=th["tip_bg"],
                fg=th["tip_fg"],
                font=(UI_FONT, 9, "bold"),
                anchor=anc,
                justify=jst,
            ).pack(fill="x", pady=(0, 3))

        tk.Label(
            frame,
            text=self._text,
            bg=th["tip_bg"],
            fg=th["tip_fg"],
            font=(UI_FONT, 8),
            wraplength=275,
            justify=jst,
            anchor=anc,
        ).pack(fill="x")

        win.update_idletasks()
        tw = win.winfo_reqwidth()
        th_px = win.winfo_reqheight()
        sw = self.root.winfo_screenwidth()
        sh = self.root.winfo_screenheight()

        px = x + 14
        if px + tw + 12 > sw:
            px = max(8, x - tw - 14)
        py = y + 14
        if py + th_px + 20 > sh:
            py = max(8, y - th_px - 10)

        win.wm_geometry(f"+{px}+{py}")

    def hide(self) -> None:
        if self._after_id:
            try:
                self.root.after_cancel(self._after_id)
            except Exception:
                pass
            self._after_id = None
        if self.win:
            try:
                self.win.destroy()
            except Exception:
                pass
            self.win = None


class IzlemePanosuApp:
    def __init__(self, root: tk.Tk, wake_sock: socket.socket | None = None):
        self.root = root
        self.wake_sock = wake_sock
        prefs_state, self.prefs = self.load_prefs_state()
        self.prefs_writable: bool = prefs_state != "error"
        saved_theme = str(self.prefs.get("theme", "")).lower()
        self.theme_name = saved_theme if saved_theme in THEMES else "dark"

        # Ilk acilista kayitli dil yoksa sistem dilini otomatik sec (TR/FA/JA/EN)
        saved_lang = str(self.prefs.get("lang", "")).lower()
        self.lang = saved_lang if saved_lang in I18N else detect_system_language()

        self.topmost = bool(self.prefs.get("topmost", True))
        self.collapsed = False
        self.drawer_open_by_plat: dict[str, bool] = {}
        self.expanded_cats: set[str] = set()
        self.info_open = False
        self.saved_height = self._safe_int(self.prefs.get("height"), 640, MIN_OPEN_HEIGHT, 4000)

        self.local_overrides = load_local_skill_overrides()

        self.platforms: list[str] = discover_connected_platforms()
        if "codex" in self.platforms:
            self.codex_project_names, self.codex_pid_map = load_codex_project_maps()
        else:
            self.codex_project_names, self.codex_pid_map = {}, {}
        self.selected_platform: str = self.platforms[0]
        self.states: dict[str, dict] = {}
        self.last_active_ts: float = 0.0

        self.skill_cache: dict[str, tuple[list[dict[str, str]], list[dict[str, str]], dict[str, dict]]] = {}
        self.project_cache: dict[tuple, tuple[list[dict], list[dict], list[dict], list[dict]]] = {}

        self.last_dir_sig = dir_signature()
        self.last_state_sig: tuple = ()
        self.hook_file_cache: dict[str, tuple[float, dict]] = {}
        self.codex_init_scanned: bool = False
        self.codex_sess_path: Path | None = None
        self.codex_sess_mtime: float = 0.0
        self.codex_today_dir_sig: tuple[str, int, int] = ("", 0, 0)
        self.codex_cached_key: tuple[str, float] = ("", 0.0)
        self.codex_cached_state: dict = {}
        self.codex_meta_mtime: float = 0.0
        self.codex_db_mtime: float = 0.0
        self.codex_db_cached_mtime: float = -1.0
        self.codex_db_cached_state: dict = {}
        self.poll_tick = 0
        self.quitting_no_save: bool = False
        self.last_render_sig: str = ""
        self.last_body_sig: str = ""
        self.ram_bytes: dict[str, int] = {"antigravity": 0, "codex": 0, "claude": 0, "self": 0}
        self.usage_cache: dict[tuple[str, str], tuple[float, dict]] = {}
        self.ag_fallback_tr: Path | None = None
        self.ag_next_scan = 0.0
        self.ag_brain_dir_mt: float = -1.0
        self.claude_tr_cache: dict[str, Path] = {}
        self._last_metrics_sig: tuple = ()
        self._copy_after_id: str | None = None
        self.cleared_at_by_plat: dict[str, float] = {}
        self.cleared_codex_offset: dict[str, tuple[int, float]] = {}
        self._sf_mt_cache: dict[str, float] = {}
        self._codex_sig_cache: list[tuple] = []
        self._pending_meta_mt: float = 0.0
        self._codex_tid_scanned: str = ""
        self.project_proto_sig: dict[tuple, tuple] = {}
        self._proj_render_token: int = 0
        self.skill_integrity: dict[str, dict] = {}
        self.skill_integrity_by_plat: dict[str, dict[str, dict]] = {}
        self._integrity_token: int = 0
        self._last_integrity_check_tick: int = -999
        self._last_integrity_scope: tuple[str, str] = ("", "")
        self.min_w: int = 265
        self.ipc_token: str = ensure_ipc_token()
        self._wake_requested: bool = False
        self._quit_requested: bool = False

        self.tooltip = HoverTooltip(self.root, self.th, is_rtl_fn=lambda: self.lang == "fa")

        self.setup_window()
        self.build_chrome()
        try:
            self.load_and_refresh(force=True)
        except Exception:
            pass
        self.start_wake_listener()
        self.schedule_poll()

    def refresh_skill_cache(self) -> None:
        # Tembel yukleme (lazy load): Kapali olan platformun yeteneklerini bosuna RAM'e yukleme
        self.skill_cache = {}

    def current_skills(self) -> tuple[list[dict[str, str]], list[dict[str, str]], dict[str, dict]]:
        if self.selected_platform not in self.skill_cache:
            self.skill_cache[self.selected_platform] = discover_platform_skills(self.selected_platform)
        return self.skill_cache[self.selected_platform]

    def current_state(self) -> dict:
        return self.states.get(self.selected_platform, {})

    def th(self) -> dict[str, str]:
        return THEMES.get(self.theme_name, THEMES["dark"])

    def tr(self, key: str, **kwargs) -> str:
        val = I18N.get(self.lang, I18N["en"]).get(key, I18N["en"].get(key, key))
        return val.format(**kwargs) if kwargs else val

    def builtin_agents_localized(self) -> list[dict[str, str]]:
        if self.selected_platform == "codex":
            return [
                {
                    "id": "explorer",
                    "label": self.tr("agent_cx_explorer_lbl"),
                    "desc": self.tr("agent_cx_explorer_desc"),
                },
                {
                    "id": "worker",
                    "label": self.tr("agent_cx_worker_lbl"),
                    "desc": self.tr("agent_cx_worker_desc"),
                },
                {
                    "id": "default",
                    "label": self.tr("agent_cx_default_lbl"),
                    "desc": self.tr("agent_cx_default_desc"),
                },
            ]
        if self.selected_platform == "claude":
            return [
                {
                    "id": "Explore",
                    "label": self.tr("agent_cl_explore_lbl"),
                    "desc": self.tr("agent_cl_explore_desc"),
                },
                {
                    "id": "Plan",
                    "label": self.tr("agent_cl_plan_lbl"),
                    "desc": self.tr("agent_cl_plan_desc"),
                },
                {
                    "id": "general-purpose",
                    "label": self.tr("agent_cl_general_lbl"),
                    "desc": self.tr("agent_cl_general_desc"),
                },
            ]
        return [
            {
                "id": "research",
                "label": self.tr("agent_research_lbl"),
                "desc": self.tr("agent_research_desc"),
            },
            {
                "id": "browser",
                "label": self.tr("agent_browser_lbl"),
                "desc": self.tr("agent_browser_desc"),
            },
            {
                "id": "image-generator",
                "label": self.tr("agent_image_lbl"),
                "desc": self.tr("agent_image_desc"),
            },
            {
                "id": "self",
                "label": self.tr("agent_self_lbl"),
                "desc": self.tr("agent_self_desc"),
            },
        ]

    @staticmethod
    def _safe_int(val, default: int, lo: int, hi: int) -> int:
        try:
            n = int(val)
        except Exception:
            return default
        return max(lo, min(n, hi))

    def load_prefs_state_with_bytes(self) -> tuple[str, dict, bytes]:
        """Returns ('absent'|'ok'|'error', data, raw_bytes). Rejects symlink/junction chains, duplicate keys, Infinity/NaN/1e400, >2 MiB."""
        try:
            if has_reparse_chain(BASE_DIR, stop_at=HOME) or has_reparse_chain(PREFS_FILE, stop_at=HOME):
                return "error", {}, b""
            if not PREFS_FILE.exists():
                return "absent", {}, b""
            if not PREFS_FILE.is_file():
                return "error", {}, b""
            ok_b, raw_b = read_bounded_bytes_exact(PREFS_FILE, MAX_CONFIG_BYTES)
            if not ok_b:
                return "error", {}, b""
            raw_txt = raw_b.decode("utf-8-sig")
            if not raw_txt.strip():
                return "absent", {}, raw_b
            data = json.loads(
                raw_txt,
                object_pairs_hook=_reject_duplicate_json_keys,
                parse_constant=_reject_nonfinite_json_constant,
                parse_float=_parse_finite_json_float,
            )
            if isinstance(data, dict):
                return "ok", data, raw_b
            return "error", {}, raw_b
        except Exception:
            return "error", {}, b""

    def load_prefs_state(self) -> tuple[str, dict]:
        st, data, _raw = self.load_prefs_state_with_bytes()
        return st, data

    def load_prefs(self) -> dict:
        _st, data = self.load_prefs_state()
        return data

    def save_prefs(self, save_lang: bool = False) -> None:
        if not getattr(self, "prefs_writable", True):
            return
        try:
            if not self.collapsed:
                cur_h = self.root.winfo_height()
                if cur_h >= MIN_OPEN_HEIGHT:
                    self.saved_height = cur_h
            st_cur, data, orig_b = self.load_prefs_state_with_bytes()
            if st_cur == "error":
                # Mevcut ayar dosyasi bozuk, yinelenen anahtarli, 1e400 veya >2 MiB ise uzerine yazip veri kaybettirme
                self.prefs_writable = False
                _safe_stderr_write(f"AI Monitor: skipping preference save on unreadable/invalid {PREFS_FILE}\n")
                return
            data.update(
                {
                    "theme": self.theme_name,
                    "topmost": self.topmost,
                    "width": max(self.min_w, self.root.winfo_width()),
                    "height": self.saved_height,
                    "x": self.root.winfo_x(),
                    "y": self.root.winfo_y(),
                }
            )
            if save_lang:
                data["lang"] = self.lang
            atomic_write_json(PREFS_FILE, data, expected_orig_bytes=orig_b)
        except Exception as exc:
            _safe_stderr_write(f"AI Monitor: preference save skipped due to concurrent edit or error ({exc})\n")

    def set_topmost(self, flag: bool) -> None:
        try:
            self.root.attributes("-topmost", flag)
        except Exception:
            pass

    def compute_widths(self) -> tuple[int, int]:
        """Yazi tipi olcumune gore DPI ve dil duyarli en kucuk/varsayilan pencere genisligini hesaplar."""
        try:
            f7 = tkfont.Font(root=self.root, family=UI_FONT, size=7)
            f8 = tkfont.Font(root=self.root, family=UI_FONT, size=8)
            f8b = tkfont.Font(root=self.root, family=UI_FONT, size=8, weight="bold")
            tabs_w = sum(f8b.measure(PLATFORM_LABELS[p]) + 48 for p in self.platforms) + 20
            hdr_w = (
                f8.measure(self.tr("running"))
                + f8.measure(self.tr("pin"))
                + f8b.measure("?") + f8.measure("☀") + f8b.measure("–")
                + 120
            )
            foot_w = f7.measure(self.tr("footer_hint")) + f7.measure(self.tr("clear")) + 44
            proj_w = f8b.measure(self.tr("project_waiting")) + 40
            need = max(tabs_w, hdr_w, foot_w, proj_w)
        except Exception:
            need = 265
        min_w = max(265, min(need, 560))
        return min_w, max(308, min_w + 24)

    def wrap_px(self) -> int:
        try:
            w = int(self.root.winfo_width())
        except Exception:
            w = 0
        if w < 100:
            w = self.min_w + 40
        return max(200, w - 64)

    def setup_window(self) -> None:
        self.root.title(self.tr("win_title"))
        self.set_topmost(self.topmost)
        self.min_w, default_w = self.compute_widths()
        self.root.minsize(self.min_w, MIN_OPEN_HEIGHT)

        sw = max(640, self.root.winfo_screenwidth())
        sh = max(480, self.root.winfo_screenheight())
        w = self._safe_int(self.prefs.get("width"), default_w, self.min_w, sw)
        h = self._safe_int(self.prefs.get("height"), 640, MIN_OPEN_HEIGHT, max(MIN_OPEN_HEIGHT, sh - 90))
        self.saved_height = h

        x = self._safe_int(self.prefs.get("x"), sw - w - 18, 0, max(0, sw - 120))
        y = self._safe_int(self.prefs.get("y"), 54, 0, max(0, sh - 80))

        self.root.geometry(f"{w}x{h}+{x}+{y}")
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
        # Genel fare tekerlegi baglari surec boyunca yalnizca bir kez kurulur (tema/dil degisiminde Tcl komutu birikmez)
        self.root.bind_all("<MouseWheel>", self._on_mousewheel)
        self.root.bind_all("<Button-4>", self._on_button4)
        self.root.bind_all("<Button-5>", self._on_button5)

    def _on_button4(self, _event=None) -> None:
        self._scroll_units(-1)

    def _on_button5(self, _event=None) -> None:
        self._scroll_units(1)

    def build_chrome(self) -> None:
        th = self.th()
        self.root.title(self.tr("win_title"))
        self.root.configure(bg=th["bg"])
        is_rtl = self.lang == "fa"

        # 1. Ust Baslik Cubugu (ferah tek satir; sag dugme grubu once yerlesir ki daraltma tusu asla kesilmesin)
        self.header = tk.Frame(self.root, bg=th["header_bg"], padx=7, pady=6)
        self.header.pack(fill="x")

        right_hdr = tk.Frame(self.header, bg=th["header_bg"])
        right_hdr.pack(side="left" if is_rtl else "right")

        self.btn_info = FlatButton(
            right_hdr,
            text="?",
            command=self.toggle_info,
            bg=th["btn_active"] if self.info_open else th["btn_bg"],
            fg=th["active_fg"] if self.info_open else th["btn_fg"],
            active_bg=th["card_hover"],
            active_fg=th["text"],
            font=(UI_FONT, 8, "bold"),
            padx=6,
            pady=2,
        )
        self.btn_info.pack(side="left", padx=(0, 4))
        self.tooltip.bind(self.btn_info, self.tr("info_title"), self.tr("info_tip"))

        self.btn_pin = FlatButton(
            right_hdr,
            text=self.tr("pin"),
            command=self.toggle_topmost,
            bg=th["btn_active"] if self.topmost else th["btn_bg"],
            fg=th["active_fg"] if self.topmost else th["btn_fg"],
            active_bg=th["card_hover"],
            active_fg=th["text"],
            font=(UI_FONT, 8),
            padx=6,
            pady=2,
        )
        self.btn_pin.pack(side="left", padx=(0, 4))
        self.tooltip.bind(self.btn_pin, self.tr("pin_title"), self.tr("pin_tip"))

        self.btn_theme = FlatButton(
            right_hdr,
            text="☀" if self.theme_name == "dark" else "☾",
            command=self.toggle_theme,
            bg=th["btn_bg"],
            fg=th["btn_fg"],
            active_bg=th["card_hover"],
            active_fg=th["text"],
            font=(UI_FONT, 8),
            padx=2,
            pady=2,
            width=2,
        )
        self.btn_theme.pack(side="left", padx=(0, 4))
        self.tooltip.bind(self.btn_theme, self.tr("theme_title"), self.tr("theme_tip"))

        self.btn_collapse = FlatButton(
            right_hdr,
            text="–",
            command=self.toggle_collapse,
            bg=th["btn_bg"],
            fg=th["btn_fg"],
            active_bg=th["card_hover"],
            active_fg=th["text"],
            font=(UI_FONT, 9, "bold"),
            padx=2,
            pady=1,
            width=2,
        )
        self.btn_collapse.pack(side="left")
        self.tooltip.bind(self.btn_collapse, self.tr("collapse_title"), self.tr("collapse_tip"))

        left_hdr = tk.Frame(self.header, bg=th["header_bg"])
        left_hdr.pack(side="right" if is_rtl else "left", fill="x", expand=True)

        self.status_dot = tk.Label(
            left_hdr,
            text="●",
            bg=th["header_bg"],
            fg=th["idle_dot"],
            font=(UI_FONT, 10),
        )
        self.status_dot.pack(side="left", padx=(0, 5))

        self.platform_badge = tk.Label(
            left_hdr,
            text=PLATFORM_LABELS.get(self.selected_platform, "Antigravity"),
            bg=th["badge_bg"],
            fg=th["badge_fg"],
            font=(UI_FONT, 8, "bold"),
            padx=6,
            pady=2,
        )
        self.platform_badge.pack(side="left")

        self.status_lbl = tk.Label(
            left_hdr,
            text=self.tr("ready"),
            bg=th["header_bg"],
            fg=th["muted"],
            font=(UI_FONT, 8),
            padx=6,
        )
        self.status_lbl.pack(side="left")

        # 2. Ayri Platform Sekmeleri Satiri (yalnizca 2+ platform bagliysa gorunur; ust satiri sikistirmaz)
        self.platform_tabs_wrap = tk.Frame(self.root, bg=th["bg"], padx=6)

        # 3. Aktif Proje Seridi (veya ? acikken Dil Secim Seridi)
        self.top_slot = tk.Frame(self.root, bg=th["bg"])
        self.top_slot.pack(fill="x", padx=6, pady=(6, 4))

        self.proj_bar = tk.Frame(
            self.top_slot,
            bg=th["card"],
            highlightbackground=th["border"],
            highlightthickness=1,
            padx=8,
            pady=5,
        )

        bar_anc = "e" if is_rtl else "w"

        self.proj_title_lbl = tk.Label(
            self.proj_bar,
            text=self.tr("project_hdr"),
            bg=th["card"],
            fg=th["muted"],
            font=(UI_FONT, 7, "bold"),
            anchor=bar_anc,
        )
        self.proj_title_lbl.pack(fill="x")

        self.proj_name_lbl = tk.Label(
            self.proj_bar,
            text=self.tr("project_waiting"),
            bg=th["card"],
            fg=th["text"],
            font=(UI_FONT, 9, "bold"),
            anchor=bar_anc,
        )
        self.proj_name_lbl.pack(fill="x")

        self.lang_bar = tk.Frame(
            self.top_slot,
            bg=th["card"],
            highlightbackground=th["border"],
            highlightthickness=1,
            padx=8,
            pady=6,
        )

        tk.Label(
            self.lang_bar,
            text=self.tr("lang_bar_hdr"),
            bg=th["card"],
            fg=th["muted"],
            font=(UI_FONT, 7, "bold"),
            anchor=bar_anc,
        ).pack(fill="x", pady=(0, 4))

        lang_row = tk.Frame(self.lang_bar, bg=th["card"])
        lang_row.pack(fill="x")
        for code in LANG_ORDER:
            active = code == self.lang
            b = FlatButton(
                lang_row,
                text=LANG_NAMES[code],
                command=lambda c=code: self.set_language(c),
                bg=th["badge_bg"] if active else th["btn_bg"],
                fg=th["badge_fg"] if active else th["btn_fg"],
                active_bg=th["card_hover"],
                active_fg=th["text"],
                font=(UI_FONT, 8, "bold" if active else "normal"),
                padx=5,
                pady=3,
            )
            b.pack(side="right" if is_rtl else "left", expand=True, fill="x", padx=2)

        if self.info_open:
            self.lang_bar.pack(fill="x")
        else:
            self.proj_bar.pack(fill="x")

        # 5. En Alt Bilgi Cubugu + Hemen Ustundeki Sabit Yerel Token/Limit ve RAM Seritleri
        # (Tkinter'da side='bottom' olanlar body_wrap'tan once yerlestirilir ki pencere kuculse bile kesilmesin)
        self.footer = tk.Frame(self.root, bg=th["header_bg"], padx=8, pady=4)
        self.footer.pack(fill="x", side="bottom")

        self.btn_clear = FlatButton(
            self.footer,
            text=self.tr("clear"),
            command=self.clear_highlights,
            bg=th["btn_bg"],
            fg=th["muted"],
            active_bg=th["card_hover"],
            active_fg=th["text"],
            font=(UI_FONT, 7),
            padx=5,
            pady=2,
        )
        self.btn_clear.pack(side="left" if is_rtl else "right")
        self.tooltip.bind(self.btn_clear, self.tr("clear_title"), self.tr("clear_tip"))

        self.footer_lbl = tk.Label(
            self.footer,
            text=self.tr("footer_hint"),
            bg=th["header_bg"],
            fg=th["muted"],
            font=(UI_FONT, 7),
            anchor=bar_anc,
        )
        self.footer_lbl.pack(side="right" if is_rtl else "left", fill="x", expand=True)

        self.metrics_bar = tk.Frame(self.root, bg=th["card"])
        self.metrics_bar.pack(fill="x", side="bottom")

        tk.Frame(self.metrics_bar, bg=th["border"], height=1).pack(fill="x")

        self.tok_row = tk.Frame(self.metrics_bar, bg=th["card"], padx=8, pady=3)
        self.tok_row.pack(fill="x")

        self.lbl_tokens = tk.Label(
            self.tok_row,
            text=self.tr("tok_waiting"),
            bg=th["card"],
            fg=th["muted"],
            font=(UI_FONT, 7),
            anchor=bar_anc,
        )
        self.lbl_tokens.pack(fill="x")

        tk.Frame(self.metrics_bar, bg=th["border"], height=1).pack(fill="x")

        self.ram_row = tk.Frame(self.metrics_bar, bg=th["header_bg"], padx=8, pady=3)
        self.ram_row.pack(fill="x")

        self.lbl_ram_plat = tk.Label(
            self.ram_row,
            text="",
            bg=th["header_bg"],
            fg=th["text"],
            font=(UI_FONT, 7, "bold"),
            anchor="e" if is_rtl else "w",
        )
        self.lbl_ram_plat.pack(side="right" if is_rtl else "left")

        self.lbl_ram_self = tk.Label(
            self.ram_row,
            text="",
            bg=th["header_bg"],
            fg=th["muted"],
            font=(UI_FONT, 7),
            anchor="w" if is_rtl else "e",
        )
        self.lbl_ram_self.pack(side="left" if is_rtl else "right")

        tk.Frame(self.metrics_bar, bg=th["border"], height=1).pack(fill="x")

        # 4. Kaydirilabilir Ana Govde
        self.body_wrap = tk.Frame(self.root, bg=th["bg"])
        self.body_wrap.pack(fill="both", expand=True)

        self.canvas = tk.Canvas(
            self.body_wrap,
            bg=th["bg"],
            highlightthickness=0,
            bd=0,
        )
        self.scrollbar = tk.Scrollbar(
            self.body_wrap,
            orient="vertical",
            command=self.canvas.yview,
        )
        self.inner = tk.Frame(self.canvas, bg=th["bg"], padx=6, pady=2)
        self.inner_win = self.canvas.create_window((0, 0), window=self.inner, anchor="nw")

        self.canvas.configure(yscrollcommand=self.scrollbar.set)
        self.canvas.pack(side="left", fill="both", expand=True)
        self.scrollbar.pack(side="right", fill="y")

        self.inner.bind("<Configure>", self._on_inner_configure)
        self.canvas.bind("<Configure>", self._on_canvas_configure)

        self.search_var = tk.StringVar(value="")
        self.search_var.trace_add("write", self.on_search_change)

    def _on_inner_configure(self, _event=None) -> None:
        self.canvas.configure(scrollregion=self.canvas.bbox("all"))

    def _on_canvas_configure(self, event) -> None:
        self.canvas.itemconfigure(self.inner_win, width=event.width)

    def _scroll_units(self, units: int) -> None:
        if self.collapsed or not hasattr(self, "canvas"):
            return
        try:
            first, last = self.canvas.yview()
        except Exception:
            return
        if first <= 0.0 and last >= 1.0:
            return
        self.canvas.yview_scroll(units, "units")

    def _on_mousewheel(self, event) -> None:
        if not self.collapsed and event.delta:
            if sys.platform == "darwin":
                step = -1 if event.delta > 0 else 1
            elif abs(event.delta) < 120:
                step = -1 if event.delta > 0 else 1
            else:
                step = int(-1 * (event.delta / 120))
            if step:
                self._scroll_units(step)

    def is_drawer_open(self, plat: str | None = None) -> bool:
        return bool(self.drawer_open_by_plat.get(plat or self.selected_platform, False))

    def rebuild_ui(self) -> None:
        self.tooltip.hide()
        for child in self.root.winfo_children():
            child.destroy()
        self._last_metrics_sig = ()
        self.build_chrome()
        if self.collapsed:
            self.platform_tabs_wrap.pack_forget()
            self.top_slot.pack_forget()
            self.body_wrap.pack_forget()
            self.metrics_bar.pack_forget()
            self.footer.pack_forget()
            self.btn_collapse.configure(text="+")
            self.root.minsize(self.min_w, COLLAPSED_HEIGHT)
        else:
            self.root.minsize(self.min_w, MIN_OPEN_HEIGHT)
        self.last_render_sig = ""
        self.last_body_sig = ""
        self.render_all()

    def select_platform(self, plat: str) -> None:
        if plat in self.platforms and plat != self.selected_platform:
            self.selected_platform = plat
            self.expanded_cats.clear()
            self.search_var.set("")
            self.verify_current_platform_skills(force_disk=True)
            self.last_render_sig = ""
            self.last_body_sig = ""
            self.render_all()

    def _integrity_roots_for_workspace(self, workspace: str) -> list[Path]:
        roots = trusted_global_roots()
        if workspace and not is_remote_or_device_path(workspace):
            try:
                ws_p = Path(workspace)
                if ws_p.is_absolute():
                    ws_res = _validated_root_dir(ws_p)
                    if ws_res is not None and ws_res not in roots:
                        roots.append(ws_res)
            except Exception:
                pass
        return roots

    def _collect_platform_skills_for_integrity(self) -> tuple[list[dict], list[Path]]:
        plat = self.selected_platform
        st = self.current_state()
        workspace = "" if st.get("cloud_chat") else str(st.get("workspace") or "")
        personal, others, _pa = self.current_skills()
        tr_dict = I18N.get(self.lang, I18N["en"])
        _rules, proj_skills, _agents, _protos = self.get_project_items_cached(plat, workspace, tr_dict)
        return [*personal, *proj_skills, *others], self._integrity_roots_for_workspace(workspace)

    def _current_integrity_scope(self) -> tuple[str, str]:
        plat = self.selected_platform
        st = self.current_state()
        ws = "" if st.get("cloud_chat") else str(st.get("workspace") or "")
        return (plat, os.path.normcase(ws) if os.name == "nt" else ws)

    def verify_current_platform_skills(self, force_disk: bool = False, reset_prior_alerts: bool = False) -> bool:
        """Hashes the selected platform's discovered skills directly from disk content (ignoring mtime)."""
        scope = self._current_integrity_scope()
        if (
            not force_disk
            and scope == getattr(self, "_last_integrity_scope", ("", ""))
            and (getattr(self, "poll_tick", 0) - getattr(self, "_last_integrity_check_tick", -999)) < SKILL_INTEGRITY_POLL_TICKS
        ):
            return False
        items, roots = self._collect_platform_skills_for_integrity()
        plat = self.selected_platform
        by_plat = getattr(self, "skill_integrity_by_plat", None)
        if not isinstance(by_plat, dict):
            by_plat = {}
            self.skill_integrity_by_plat = by_plat
        old_map = by_plat.get(plat, getattr(self, "skill_integrity", {}) if getattr(self, "_last_integrity_scope", ("", ""))[0] == plat else {})
        prev_for_eval = {} if reset_prior_alerts else old_map
        any_platform_alert = (not reset_prior_alerts) and any(
            isinstance(v, dict) and v.get("changed")
            for p_map in by_plat.values()
            if isinstance(p_map, dict)
            for v in p_map.values()
        )
        new_map = evaluate_skill_integrity(
            items,
            roots,
            persist_new_baselines=True,
            previous_results=prev_for_eval,
            block_auto_baseline=any_platform_alert,
        )
        old_sig = sorted((k, bool(v.get("changed")), bool(v.get("unreadable")), str(v.get("mtime") or "")) for k, v in old_map.items())
        new_sig = sorted((k, bool(v.get("changed")), bool(v.get("unreadable")), str(v.get("mtime") or "")) for k, v in new_map.items())
        by_plat[plat] = new_map
        self.skill_integrity = new_map
        self._last_integrity_check_tick = getattr(self, "poll_tick", 0)
        self._last_integrity_scope = scope
        if new_sig != old_sig:
            self._integrity_token = getattr(self, "_integrity_token", 0) + 1
            return True
        return False

    def skill_integrity_for(self, item: dict) -> dict:
        raw_path = str(item.get("path") or "")
        if not raw_path:
            return {}
        return getattr(self, "skill_integrity", {}).get(normalize_skill_hash_key(raw_path), {})

    def format_skill_tooltip(self, base_desc: str, item: dict) -> str:
        info = self.skill_integrity_for(item)
        parts = [base_desc] if base_desc else []
        meta_lines: list[str] = []
        mtime_str = str(info.get("mtime") or "")
        if mtime_str:
            meta_lines.append(f"{self.tr('mtime_label')}: {mtime_str}")
        if info.get("changed"):
            meta_lines.append(self.tr("skill_changed_warn"))
        if info.get("unreadable"):
            meta_lines.append(self.tr("skill_hash_unreadable"))
        if meta_lines:
            parts.append("\n".join(meta_lines))
        return "\n\n".join(parts)

    def approve_changed_skills(self) -> bool:
        """Records fresh SHA-256 hashes for changed, readable skills on the active tab as the new trusted baseline."""
        st_h, stored_hashes, orig_b = load_skill_hashes_state_with_bytes()
        if st_h == "error":
            return False
        items, roots = self._collect_platform_skills_for_integrity()
        updated = dict(stored_hashes)
        changed_any = False
        now_int = int(time.time())
        for item in items:
            cur_info = self.skill_integrity_for(item)
            if not cur_info.get("changed"):
                continue
            raw_path = str(item.get("path") or "")
            ist, key, digest, _mt = compute_skill_file_integrity(raw_path, roots)
            if ist == "ok" and key and digest:
                updated[key] = {"sha256": digest, "first_seen": now_int}
                changed_any = True
        if not changed_any:
            return False
        if not save_skill_hashes(updated, orig_b):
            return False
        self.verify_current_platform_skills(force_disk=True, reset_prior_alerts=True)
        self.last_render_sig = ""
        self.last_body_sig = ""
        self.render_all()
        return True

    def set_language(self, code: str) -> None:
        if code in I18N and code != self.lang:
            self.lang = code
            self.rebuild_ui()
            self.save_prefs(save_lang=True)

    def toggle_info(self) -> None:
        if self.collapsed:
            self.toggle_collapse()
        self.info_open = not self.info_open
        th = self.th()
        self.btn_info.configure(
            bg=th["btn_active"] if self.info_open else th["btn_bg"],
            fg=th["active_fg"] if self.info_open else th["btn_fg"],
        )
        if self.info_open:
            self.proj_bar.pack_forget()
            self.lang_bar.pack(fill="x")
        else:
            self.lang_bar.pack_forget()
            self.proj_bar.pack(fill="x")
        self.canvas.yview_moveto(0.0)
        self.last_render_sig = ""
        self.last_body_sig = ""
        self.render_all()

    def toggle_topmost(self) -> None:
        self.topmost = not self.topmost
        self.set_topmost(self.topmost)
        th = self.th()
        self.btn_pin.configure(
            bg=th["btn_active"] if self.topmost else th["btn_bg"],
            fg=th["active_fg"] if self.topmost else th["btn_fg"],
        )
        self.save_prefs()

    def toggle_theme(self) -> None:
        self.theme_name = "light" if self.theme_name == "dark" else "dark"
        self.rebuild_ui()
        self.save_prefs()

    def toggle_collapse(self) -> None:
        self.tooltip.hide()
        try:
            if self.root.state() == "zoomed":
                self.root.state("normal")
                self.root.update_idletasks()
        except Exception:
            pass
        w = max(self.min_w, self.root.winfo_width())
        if not self.collapsed:
            cur_h = self.root.winfo_height()
            if cur_h >= MIN_OPEN_HEIGHT:
                self.saved_height = cur_h
            self.platform_tabs_wrap.pack_forget()
            self.top_slot.pack_forget()
            self.body_wrap.pack_forget()
            self.metrics_bar.pack_forget()
            self.footer.pack_forget()
            self.btn_collapse.configure(text="+")
            self.collapsed = True
            self.render_platform_tabs()
            self.root.update_idletasks()
            ch = max(COLLAPSED_HEIGHT, self.header.winfo_reqheight() + 2)
            self.root.minsize(self.min_w, ch)
            self.root.geometry(f"{w}x{ch}")
            self.root.update_idletasks()
        else:
            self.collapsed = False
            self.btn_collapse.configure(text="–")
            self.root.minsize(self.min_w, MIN_OPEN_HEIGHT)
            self.top_slot.pack(fill="x", padx=6, pady=(6, 4))
            self.footer.pack(fill="x", side="bottom")
            self.metrics_bar.pack(fill="x", side="bottom")
            self.body_wrap.pack(fill="both", expand=True)
            self._last_metrics_sig = ()
            self.last_render_sig = ""
            self.last_body_sig = ""
            self.render_all()
            self.root.update_idletasks()
            self.root.geometry(f"{w}x{self.saved_height}")
            self.root.update_idletasks()

    def copy_text(self, value: str) -> None:
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(value)
            if self._copy_after_id:
                try:
                    self.root.after_cancel(self._copy_after_id)
                except Exception:
                    pass
                self._copy_after_id = None
            self.footer_lbl.configure(
                text=self.tr("copied", v=value),
                fg=self.th()["active_fg"],
            )

            def _restore_hint() -> None:
                self._copy_after_id = None
                try:
                    if self.footer_lbl.winfo_exists():
                        self.footer_lbl.configure(
                            text=self.tr("footer_hint"),
                            fg=self.th()["muted"],
                        )
                except Exception:
                    pass

            self._copy_after_id = self.root.after(1800, _restore_hint)
        except Exception:
            pass

    @staticmethod
    def _clear_scope_key(plat: str, st: dict) -> str:
        cid = str(_as_dict(st).get("conversation_id") or "").strip()
        return f"{plat}:{cid}"

    def apply_clear_mask(self, plat: str, st: dict) -> dict:
        """Sifirla dugmesinden sonra gelen yeni olaylar disindaki vurgulari ilgili konusma bazinda gizler."""
        if not st:
            return st
        cut = max(
            self.cleared_at_by_plat.get(self._clear_scope_key(plat, st), 0.0),
            self.cleared_at_by_plat.get(f"{plat}:", 0.0) if not st.get("conversation_id") else 0.0,
        )
        if cut <= 0.0:
            return st
        out = dict(st)
        for b in ("active_skills", "active_agents", "active_protocols"):
            bucket = _as_dict(out.get(b))
            out[b] = {
                k: v for k, v in bucket.items()
                if isinstance(v, dict) and _safe_float(v.get("ts"), 0.0) > cut
            }
        if _safe_float(out.get("updated_at"), 0.0) <= cut:
            out["running"] = False
        return out

    def clear_highlights(self) -> None:
        plat = self.selected_platform
        cur_st = dict(self.current_state())
        now_ts = datetime.now().timestamp()
        self.cleared_at_by_plat[self._clear_scope_key(plat, cur_st)] = now_ts
        if plat == "codex" and not cur_st.get("cloud_chat") and self.codex_sess_path is not None:
            try:
                if (
                    not is_remote_or_device_path(str(self.codex_sess_path))
                    and not has_reparse_chain(self.codex_sess_path, stop_at=HOME)
                    and self.codex_sess_path.is_file()
                ):
                    cur_sz = self.codex_sess_path.stat().st_size
                    if not hasattr(self, "cleared_codex_offset"):
                        self.cleared_codex_offset = {}
                    self.cleared_codex_offset[os.path.normcase(str(self.codex_sess_path))] = (cur_sz, now_ts)
                    self.codex_cached_key = ("", 0.0)
            except Exception:
                pass
        self.states[plat] = self.apply_clear_mask(plat, cur_st)
        # Bulut gorunumu temizlenirken yerel kanca durum dosyasina dokunulmaz; kilit alinamazsa kilitsiz yazilmaz.
        sf = state_file_for(plat)
        try:
            if (
                not cur_st.get("cloud_chat")
                and not has_reparse_chain(BASE_DIR, stop_at=HOME)
                and not has_reparse_chain(sf, stop_at=HOME)
                and sf.is_file()
            ):
                with platform_state_lock(plat) as locked:
                    if locked:
                        raw = self.read_json(sf)
                        cur_cid = str(cur_st.get("conversation_id") or "").strip()
                        raw_cid = str(raw.get("conversation_id") or "").strip()
                        if raw and cur_cid and raw_cid and cur_cid == raw_cid:
                            clean = {k: raw[k] for k in ALLOWED_STATE_KEYS if k in raw}
                            for b in ("active_skills", "active_agents", "active_protocols"):
                                bucket = _as_dict(clean.get(b))
                                clean[b] = {
                                    k: v
                                    for k, v in bucket.items()
                                    if isinstance(v, dict) and _safe_float(v.get("ts"), 0.0) > now_ts
                                }
                            clean["running"] = bool(clean.get("running")) and (
                                _safe_float(clean.get("updated_at"), 0.0) > now_ts
                            )
                            atomic_write_json(sf, clean)
                            if (
                                clean["running"]
                                or clean["active_skills"]
                                or clean["active_agents"]
                                or clean["active_protocols"]
                            ):
                                self.states[plat] = self.apply_clear_mask(plat, clean)
                self.hook_file_cache.pop(plat, None)
        except Exception:
            pass
        self.last_render_sig = ""
        self.last_body_sig = ""
        self.render_all()

    def read_json(self, path: Path) -> dict:
        try:
            raw_txt = read_bounded_text(path, 524288)
            if raw_txt.strip():
                data = json.loads(raw_txt)
                if isinstance(data, dict):
                    return data
        except Exception:
            pass
        return {}

    @staticmethod
    def _hook_is_fresh(updated_at: object, now_ts: float) -> bool:
        ts = _safe_float(updated_at)
        return ts > 0 and 0 <= now_ts - ts < HOOK_RUNNING_TIMEOUT_SEC

    @staticmethod
    def apply_hook_staleness(raw_st: dict, now_ts: float) -> dict:
        """Stop olayi gelmeden yarida kesilen turlarda 'Calisiyor...' isiginin sonsuza dek takili kalmasini onler."""
        raw_st = _as_dict(raw_st)
        if not raw_st or not raw_st.get("running"):
            return dict(raw_st)
        if IzlemePanosuApp._hook_is_fresh(raw_st.get("updated_at"), now_ts):
            return dict(raw_st)
        st = dict(raw_st)
        st["running"] = False
        for b in ("active_skills", "active_agents", "active_protocols"):
            orig_bucket = st.get(b)
            if isinstance(orig_bucket, dict):
                new_bucket = {}
                for k, it in orig_bucket.items():
                    if isinstance(it, dict) and it.get("status") == "active":
                        cp = dict(it)
                        cp["status"] = "recent"
                        new_bucket[k] = cp
                    else:
                        new_bucket[k] = it
                st[b] = new_bucket
        return st

    def state_files_signature(self) -> tuple:
        """Bosta yalnizca hafif zaman damgasi kontrolu yapar; secili olmayan platformlar 3 turda bir denetlenir."""
        now_dt = datetime.now()
        now_ts = now_dt.timestamp()
        sel = self.selected_platform
        throttle = (self.poll_tick % 3) != 0
        items: list[tuple] = []
        base_safe = _state_base_is_safe()
        for p in PLATFORM_ORDER:
            if base_safe and throttle and p != sel and p in self._sf_mt_cache:
                mt = self._sf_mt_cache[p]
            else:
                mt = _state_file_mtime(state_file_for(p), base_safe=base_safe)
                if mt is None:
                    self.hook_file_cache.pop(p, None)
                    mt = 0.0
                self._sf_mt_cache[p] = mt
            items.append((p, mt))
            cached = self.hook_file_cache.get(p)
            if cached is not None and _as_dict(cached[1]).get("running"):
                items.append((f"{p}_fresh", self._hook_is_fresh(cached[1].get("updated_at"), now_ts)))
        la = _state_file_mtime(LAST_ACTIVE_FILE, base_safe=base_safe)
        items.append(("last_active", la or 0.0))

        if "codex" in self.platforms:
            if throttle and sel != "codex" and self._codex_sig_cache:
                items.extend(self._codex_sig_cache)
            else:
                cx_items = self._codex_signature_items(now_dt, now_ts)
                self._codex_sig_cache = cx_items
                items.extend(cx_items)
        return tuple(items)

    def _codex_signature_items(self, now_dt: datetime, now_ts: float) -> list[tuple]:
        cx_items: list[tuple] = []
        if _validated_root_dir(CODEX_CONFIG) is None:
            self.codex_init_scanned = False
            self.codex_sess_path = None
            self.codex_sess_mtime = 0.0
            self.codex_db_mtime = 0.0
            self._pending_meta_mt = 0.0
            return [("codex_live", (None, 0.0)), ("codex_fresh", False), ("codex_db", 0.0), ("codex_meta", 0.0)]
        sessions = CODEX_CONFIG / "sessions"
        sess_res = _validated_root_dir(sessions, stop_at=CODEX_CONFIG)
        today_dir = sessions / f"{now_dt.year:04d}" / f"{now_dt.month:02d}" / f"{now_dt.day:02d}"
        root_mt = day_mt = 0
        try:
            if sess_res is not None:
                root_mt = sessions.stat().st_mtime_ns
                if not has_reparse_chain(today_dir, stop_at=sessions):
                    day_mt = today_dir.stat().st_mtime_ns
        except OSError:
            pass
        td_sig = (str(today_dir), root_mt, day_mt)

        db_tid = (
            str(self.codex_db_cached_state.get("thread_id") or "").strip()
            if not self.codex_db_cached_state.get("cloud_chat")
            else ""
        )
        # A cached path may have become a junction since discovery. Recheck before even polling mtime.
        current = self.codex_sess_path
        current_mt = 0.0
        if current is not None and sess_res is not None:
            current = _resolve_inside_boundary(current, sess_res, boundary_raw=sessions)
            if current is not None:
                try:
                    current_mt = current.stat().st_mtime
                except OSError:
                    current = None
        changed = (
            not self.codex_init_scanned or td_sig != self.codex_today_dir_sig
            or db_tid != self._codex_tid_scanned or current != self.codex_sess_path
        )
        preferred = current is not None and bool(db_tid) and _extract_codex_conv_id(current.stem) == db_tid
        # Edits to other files don't bump the directory mtime. Check recent files when no exact ID is pinned.
        periodic = not preferred and self.poll_tick % 6 == 0 and self.ram_bytes.get("codex", 0) > 0
        if sess_res is None:
            current, current_mt = None, 0.0
        elif changed or periodic:
            # A missing thread needn't walk the whole archive on every recent-file scan.
            current, current_mt = find_newest_codex_session(db_tid, search_archive=changed or self.poll_tick % 60 == 0)
        self.codex_init_scanned = sess_res is not None
        self.codex_today_dir_sig = td_sig
        self._codex_tid_scanned = db_tid
        self.codex_sess_path, self.codex_sess_mtime = current, current_mt

        cx_items.append(("codex_live", (current, current_mt)))
        cx_items.append(("codex_fresh", (now_ts - self.codex_sess_mtime) < 25.0))

        db_mt = 0.0
        for dbf in (CODEX_CONFIG / "sqlite" / "codex.db", CODEX_CONFIG / "sqlite" / "codex.db-wal"):
            try:
                if not has_reparse_chain(dbf, stop_at=CODEX_CONFIG) and dbf.is_file():
                    db_mt = max(db_mt, dbf.stat().st_mtime)
            except Exception:
                pass
        self.codex_db_mtime = db_mt
        cx_items.append(("codex_db", round(db_mt, 2)))
        if self.codex_db_cached_state.get("running"):
            db_upd = _safe_float(self.codex_db_cached_state.get("updated_at"), 0.0)
            cx_items.append(("codex_db_fresh", (now_ts - db_upd) < 25.0))

        meta_mt = 0.0
        for mf in (
            CODEX_CONFIG / ".codex-global-state.sqlite",
            CODEX_CONFIG / ".codex-global-state.sqlite-wal",
            CODEX_CONFIG / ".codex-global-state.json",
        ):
            try:
                if not has_reparse_chain(mf, stop_at=CODEX_CONFIG) and mf.is_file():
                    meta_mt = max(meta_mt, mf.stat().st_mtime)
            except Exception:
                pass
        self._pending_meta_mt = meta_mt
        cx_items.append(("codex_meta", round(meta_mt, 2)))
        return cx_items

    def read_hook_state_cached(self, plat: str) -> dict:
        """Kapali/degismemis platformun durum_<p>.json dosyasini diskten bosuna tekrar okumaz."""
        sf = state_file_for(plat)
        mt = _state_file_mtime(sf, base_safe=_state_base_is_safe())
        if mt is None:
            self.hook_file_cache.pop(plat, None)
            return {}
        cached = self.hook_file_cache.get(plat)
        if cached is not None and cached[0] == mt:
            return cached[1]
        data = self.read_json(sf)
        self.hook_file_cache[plat] = (mt, data)
        return data

    def _forget_antigravity_usage(self) -> None:
        self.ag_fallback_tr = None
        self.ag_next_scan = 0.0
        self.ag_brain_dir_mt = -1.0
        for key in list(self.usage_cache):
            if key[0] == "antigravity":
                del self.usage_cache[key]

    def read_antigravity_usage_cached(self, st_data: dict) -> dict:
        """Antigravity (App, CLI veya IDE) aktif sohbetinin yerel transcript.jsonl son 128 KB kuyrugundan token durumunu okur."""
        st_data = _as_dict(st_data)
        tr_path: Path | None = None
        gem_root = HOME / ".gemini"
        raw_tp = str(st_data.get("transcript_path") or "").strip()
        gem_res = _validated_root_dir(gem_root)
        if gem_res is None:
            self._forget_antigravity_usage()
            return {}
        if raw_tp and not is_remote_or_device_path(raw_tp):
            cand_p = Path(raw_tp)
            res_tp = _resolve_inside_boundary(cand_p, gem_res, boundary_raw=gem_root)
            if res_tp is not None and res_tp.suffix.lower() == ".jsonl":
                tr_path = res_tp
        cid = str(st_data.get("conversation_id") or "").strip()
        if tr_path is None and cid:
            if re.fullmatch(r"[A-Za-z0-9_-]{4,120}", cid):
                for prod in ("antigravity", "antigravity-cli", "antigravity-ide"):
                    p_dir = gem_root / prod / "brain" / cid
                    cand = p_dir / ".system_generated" / "logs" / "transcript.jsonl"
                    res_c = _resolve_inside_boundary(cand, gem_res, boundary_raw=gem_root)
                    if res_c is not None:
                        tr_path = res_c
                        break
        elif tr_path is None and not raw_tp:
            # A cached name can point elsewhere after a directory is replaced.
            # Revalidate before stat() and even on a would-be usage cache hit.
            if self.ag_fallback_tr is not None:
                tr_path = _resolve_inside_boundary(self.ag_fallback_tr, gem_res, boundary_raw=gem_root)
                if tr_path is None:
                    self._forget_antigravity_usage()
                    return {}
            brain_safe = not has_reparse_chain(AG_BRAIN_DIR, stop_at=gem_root) and AG_BRAIN_DIR.is_dir()
            if not brain_safe:
                if tr_path is not None:
                    self._forget_antigravity_usage()
                return {}
            try:
                brain_mt = AG_BRAIN_DIR.stat().st_mtime
            except OSError:
                brain_mt = 0.0
            now_mono = time.monotonic()
            prev_brain_mt = getattr(self, "ag_brain_dir_mt", -1.0)
            need_scan = (
                tr_path is None
                or now_mono >= self.ag_next_scan
                or (brain_mt > 0.0 and brain_mt != prev_brain_mt)
            )
            if need_scan:
                self.ag_next_scan = now_mono + 5.0
                self.ag_brain_dir_mt = brain_mt
                best_p: Path | None = None
                best_mt = 0.0
                try:
                    for sub in AG_BRAIN_DIR.iterdir():
                        if is_reparse_or_symlink(sub) or not sub.is_dir() or sub.name.startswith("."):
                            continue
                        cand = sub / ".system_generated" / "logs" / "transcript.jsonl"
                        res_c = _resolve_inside_boundary(cand, gem_res, boundary_raw=gem_root)
                        if res_c is not None:
                            mt = res_c.stat().st_mtime
                            if mt > best_mt:
                                best_mt = mt
                                best_p = res_c
                except Exception:
                    pass
                self.ag_fallback_tr = best_p
                tr_path = best_p
        if tr_path is None:
            return {}
        try:
            mt = tr_path.stat().st_mtime
        except OSError:
            self._forget_antigravity_usage()
            return {}
        # Yalnizca model adi acikca Gemini olarak dogrulandiginda 1M baglam siniri kullanilir
        model_low = str(st_data.get("model") or "").strip().lower()
        ck = ("antigravity", f"{tr_path}|{model_low}")
        cached = self.usage_cache.get(ck)
        if cached is not None and cached[0] == mt:
            return cached[1]
        usage: dict = {}
        try:
            tail_lines = read_jsonl_tail_lines(tr_path)
            detected_model = model_low
            if not detected_model:
                for ln in reversed(tail_lines):
                    if "model" not in ln.lower():
                        continue
                    try:
                        dm = json.loads(ln)
                        if isinstance(dm, dict):
                            cand_m = str(dm.get("model") or dm.get("modelName") or "").strip().lower()
                            if cand_m and cand_m != "auto":
                                detected_model = cand_m
                                break
                    except Exception:
                        continue
            ctx_limit = 1_048_576 if ("gemini" in detected_model) else 0
            for ln in reversed(tail_lines):
                ln = ln.strip()
                if not ln or "token" not in ln:
                    continue
                try:
                    d = json.loads(ln)
                except Exception:
                    continue
                if isinstance(d, dict) and ("input_tokens" in d or "cache_read_tokens" in d or "output_tokens" in d):
                    new_in = max(0, _safe_int_val(d.get("input_tokens"), 0))
                    cache_in = max(0, _safe_int_val(d.get("cache_read_tokens"), 0))
                    out_tok = max(0, _safe_int_val(d.get("output_tokens"), 0))
                    explicit_lim = max(0, _safe_int_val(d.get("context_window"), 0))
                    usage = {
                        "ctx_used": new_in + cache_in,
                        "ctx_limit": explicit_lim or ctx_limit,
                        "in_tokens": new_in,
                        "cache_tokens": cache_in,
                        "out_tokens": out_tok,
                        "session_total": 0,
                    }
                    break
        except Exception:
            pass
        if len(self.usage_cache) > 12:
            self.usage_cache.clear()
        self.usage_cache[ck] = (mt, usage)
        return usage

    def read_claude_usage_cached(self, st_data: dict) -> dict:
        """Claude Code aktif oturumunun yerel .jsonl son 128 KB kuyrugundan token durumunu okur."""
        st_data = _as_dict(st_data)
        tr_path: Path | None = None
        raw_tp = str(st_data.get("transcript_path") or "").strip()
        cl_res = _validated_root_dir(CLAUDE_CONFIG)
        if cl_res is None:
            return {}
        if raw_tp and not is_remote_or_device_path(raw_tp):
            res_tp = _resolve_inside_boundary(Path(raw_tp), cl_res, boundary_raw=CLAUDE_CONFIG)
            if res_tp is not None and res_tp.suffix.lower() == ".jsonl":
                tr_path = res_tp
        if tr_path is None:
            cid = str(st_data.get("conversation_id") or "").strip()
            if cid and re.fullmatch(r"[A-Za-z0-9_-]{4,120}", cid):
                cached_tp = self.claude_tr_cache.get(cid)
                if cached_tp is not None and _resolve_inside_boundary(cached_tp, cl_res, boundary_raw=CLAUDE_CONFIG) is not None:
                    tr_path = cached_tp
                else:
                    proj_root = CLAUDE_CONFIG / "projects"
                    if not has_reparse_chain(proj_root, stop_at=CLAUDE_CONFIG) and proj_root.is_dir():
                        try:
                            for psub in proj_root.iterdir():
                                if is_reparse_or_symlink(psub) or not psub.is_dir():
                                    continue
                                hit = _resolve_inside_boundary(psub / f"{cid}.jsonl", cl_res, boundary_raw=CLAUDE_CONFIG)
                                if hit is not None:
                                    if len(self.claude_tr_cache) >= 16:
                                        self.claude_tr_cache.clear()
                                    self.claude_tr_cache[cid] = hit
                                    tr_path = hit
                                    break
                        except Exception:
                            pass
        if tr_path is None:
            return {}
        try:
            mt = tr_path.stat().st_mtime
        except Exception:
            return {}
        ck = ("claude", str(tr_path))
        cached = self.usage_cache.get(ck)
        if cached is not None and cached[0] == mt:
            return cached[1]
        usage: dict = {}
        try:
            for ln in reversed(read_jsonl_tail_lines(tr_path)):
                ln = ln.strip()
                if not ln or "usage" not in ln:
                    continue
                try:
                    d = json.loads(ln)
                except Exception:
                    continue
                if not isinstance(d, dict):
                    continue
                msg = d.get("message")
                u = (msg.get("usage") if isinstance(msg, dict) else None) or d.get("usage")
                if isinstance(u, dict) and ("input_tokens" in u or "output_tokens" in u):
                    in_raw = max(0, _safe_int_val(u.get("input_tokens"), 0))
                    c_create = max(0, _safe_int_val(u.get("cache_creation_input_tokens"), 0))
                    c_read = max(0, _safe_int_val(u.get("cache_read_input_tokens"), 0))
                    out_tok = max(0, _safe_int_val(u.get("output_tokens"), 0))
                    new_in = in_raw + c_create
                    usage = {
                        "ctx_used": new_in + c_read + out_tok,
                        "ctx_limit": max(0, _safe_int_val(u.get("context_window"), 0)),
                        "in_tokens": new_in,
                        "cache_tokens": c_read,
                        "out_tokens": out_tok,
                        "session_total": 0,
                    }
                    break
        except Exception:
            pass
        if len(self.usage_cache) > 12:
            self.usage_cache.clear()
        self.usage_cache[ck] = (mt, usage)
        return usage

    def format_reset_ts(self, ts_val) -> str:
        ts_f = _safe_float(ts_val, 0.0)
        if ts_f <= 0.0:
            return ""
        try:
            if ts_f > 1e11:
                ts_f = ts_f / 1000.0
            dt = datetime.fromtimestamp(ts_f)
            now = datetime.now()
            fmt = "%H:%M" if dt.date() == now.date() else "%d.%m %H:%M"
            return self.tr("tok_tip_reset", t=dt.strftime(fmt))
        except Exception:
            return ""

    def update_metrics_bar(self) -> None:
        """Alt sabit Token/Limit ve RAM seritlerini yalnizca metin degistiginde titresimsiz gunceller."""
        if self.collapsed or not hasattr(self, "lbl_tokens"):
            return
        th = self.th()
        plat = self.selected_platform
        st_data = self.current_state()

        plat_label = PLATFORM_LABELS.get(plat, plat.title())
        plat_b = _safe_int_val(self.ram_bytes.get(plat, 0), 0)
        self_b = _safe_int_val(self.ram_bytes.get("self", 0), 0)
        plat_ram_txt = format_ram_size(plat_b) or self.tr("ram_closed")
        self_ram_txt = format_ram_size(self_b) or "-"
        plat_str = f"{plat_label}: {plat_ram_txt}"
        self_str = f"{self.tr('win_title')}: {self_ram_txt}"
        plat_fg = th["text"] if plat_b > 0 else th["muted"]

        if plat == "codex":
            usage = _as_dict(st_data.get("usage"))
        elif plat == "claude":
            usage = self.read_claude_usage_cached(st_data)
        else:
            usage = self.read_antigravity_usage_cached(st_data)

        if not usage:
            tok_str = self.tr("tok_waiting")
            tok_tip = self.tr("tok_tip_waiting")
            tok_fg = th["muted"]
        else:
            ctx_used = max(0, _safe_int_val(usage.get("ctx_used"), 0))
            ctx_lim = max(0, _safe_int_val(usage.get("ctx_limit"), 0))
            in_tok = max(0, _safe_int_val(usage.get("in_tokens"), 0))
            cache_tok = max(0, _safe_int_val(usage.get("cache_tokens"), 0))
            out_tok = max(0, _safe_int_val(usage.get("out_tokens"), 0))
            sess_tot = max(0, _safe_int_val(usage.get("session_total"), 0))

            def _pct_or_none(v):
                if v is None:
                    return None
                f = _safe_float(v, -1.0)
                return f if f >= 0.0 else None

            p5 = _pct_or_none(usage.get("limit_5h_pct"))
            p7 = _pct_or_none(usage.get("limit_7d_pct"))
            p30 = _pct_or_none(usage.get("limit_30d_pct"))
            raw_extra = usage.get("extra_limits")
            extra_limits: list[tuple[int, float, object]] = []
            if isinstance(raw_extra, list):
                for item in raw_extra:
                    if isinstance(item, dict):
                        epct = _pct_or_none(item.get("pct"))
                        if epct is not None:
                            ewmin = max(0, _safe_int_val(item.get("window_minutes"), 0))
                            extra_limits.append((ewmin, epct, item.get("reset")))
            pct = min(100, round((ctx_used * 100) / ctx_lim)) if ctx_lim > 0 else 0

            used_s = format_token_compact(ctx_used, self.lang)
            lim_s = format_token_compact(ctx_lim, self.lang) if ctx_lim > 0 else ""
            out_s = format_token_compact(out_tok, self.lang)
            in_s = format_token_compact(in_tok, self.lang)
            cache_s = format_token_compact(cache_tok, self.lang)
            limits_only = ctx_used == 0 and ctx_lim == 0 and out_tok == 0

            limit_badges: list[str] = []
            if p5 is not None:
                limit_badges.append(self.tr("tok_lim_5h", p=round(p5)))
            if p7 is not None:
                limit_badges.append(self.tr("tok_lim_7d", p=round(p7)))
            if p30 is not None:
                limit_badges.append(self.tr("tok_lim_30d", p=round(p30)))
            for ewmin, epct, _erst in extra_limits:
                elbl = format_limit_window_label(ewmin, self.lang)
                if self.lang in ("tr", "fa"):
                    limit_badges.append(f"{elbl}: %{round(epct)}")
                else:
                    limit_badges.append(f"{elbl}: {round(epct)}%")

            if plat == "codex" and limit_badges:
                if limits_only:
                    tok_str = "  •  ".join(limit_badges)
                elif ctx_lim > 0:
                    if (
                        p5 is not None
                        and p7 is not None
                        and p30 is not None
                        and not extra_limits
                    ):
                        tok_str = self.tr(
                            "tok_codex_bar_30d",
                            pct=pct,
                            p5=round(p5),
                            p7=round(p7),
                            p30=round(p30),
                        )
                    else:
                        ctx_lbl = self.tr("tok_ctx_lbl")
                        ctx_part = (
                            f"{ctx_lbl}: {used_s} (%{pct})"
                            if self.lang in ("tr", "fa")
                            else f"{ctx_lbl}: {used_s} ({pct}%)"
                        )
                        tok_str = "  •  ".join([ctx_part, *limit_badges])
                else:
                    ctx_part = f"{self.tr('tok_ctx_lbl')}: {used_s}"
                    tok_str = "  •  ".join([ctx_part, *limit_badges])
            elif ctx_lim > 0:
                tok_str = self.tr("tok_ctx_short", used=used_s, lim=lim_s, pct=pct, out=out_s)
            else:
                tok_str = self.tr("tok_ctx_nolim", used=used_s, out=out_s)

            is_warn = (
                (ctx_lim > 0 and pct >= 78)
                or (p5 is not None and p5 >= 80)
                or (p7 is not None and p7 >= 80)
                or (p30 is not None and p30 >= 80)
                or any(epct >= 80 for _ew, epct, _er in extra_limits)
            )
            tok_fg = th["promo_fg"] if is_warn else th["section"]

            tip_lines: list[str] = []
            if limits_only:
                pass
            elif ctx_lim > 0:
                tip_lines.append(
                    self.tr(
                        "tok_tip_ctx",
                        used=f"{ctx_used:,}",
                        lim=f"{ctx_lim:,}",
                        pct=pct,
                        inp=in_s,
                        cache=cache_s,
                        out=out_s,
                    )
                )
            else:
                tip_lines.append(
                    self.tr("tok_tip_ctx_nolim", used=f"{ctx_used:,}", inp=in_s, cache=cache_s, out=out_s)
                )
            if sess_tot > 0:
                tip_lines.append(self.tr("tok_tip_sess", tot=f"{sess_tot:,}"))
            if p5 is not None:
                tip_lines.append(
                    self.tr("tok_tip_5h", pct=round(p5), rst=self.format_reset_ts(usage.get("limit_5h_reset")))
                )
            if p7 is not None:
                tip_lines.append(
                    self.tr("tok_tip_7d", pct=round(p7), rst=self.format_reset_ts(usage.get("limit_7d_reset")))
                )
            if p30 is not None:
                tip_lines.append(
                    self.tr(
                        "tok_tip_30d", pct=round(p30), rst=self.format_reset_ts(usage.get("limit_30d_reset"))
                    )
                )
            for ewmin, epct, erst in extra_limits:
                tip_lines.append(
                    self.tr(
                        "tok_tip_custom_lim",
                        lbl=format_limit_window_label(ewmin, self.lang),
                        pct=round(epct),
                        rst=self.format_reset_ts(erst),
                    )
                )
            if not limit_badges:
                tip_lines.append(self.tr("tok_tip_cloud_note"))
            tok_tip = "\n".join(tip_lines)

        msig = (plat_str, plat_fg, self_str, tok_str, tok_fg, tok_tip, self.lang, self.theme_name)
        if msig == self._last_metrics_sig:
            return
        self._last_metrics_sig = msig

        self.lbl_ram_plat.configure(text=plat_str, fg=plat_fg)
        self.lbl_ram_self.configure(text=self_str)
        self.lbl_tokens.configure(text=tok_str, fg=tok_fg)

        ram_tip_title = self.tr("ram_tip_title")
        ram_tip_body = self.tr("ram_tip_body")
        for w in (self.ram_row, self.lbl_ram_plat, self.lbl_ram_self):
            self.tooltip.bind(w, ram_tip_title, ram_tip_body)
        tok_tip_title = self.tr("tok_tip_title")
        for w in (self.tok_row, self.lbl_tokens):
            self.tooltip.bind(w, tok_tip_title, tok_tip)

    def load_and_refresh(self, force: bool = False) -> None:
        self.poll_tick += 1
        dirs_changed = False
        ram_refreshed = False
        if force or (self.poll_tick % 6 == 0):
            self.ram_bytes = measure_ram_bytes()
            ram_refreshed = True
            cur_dir_sig = dir_signature()
            new_plats = discover_connected_platforms()
            if cur_dir_sig != self.last_dir_sig or new_plats != self.platforms:
                self.last_dir_sig = cur_dir_sig
                self.platforms = new_plats
                if self.selected_platform not in self.platforms:
                    self.selected_platform = self.platforms[0]
                if "codex" in self.platforms:
                    self.codex_project_names, self.codex_pid_map = load_codex_project_maps()
                self.refresh_skill_cache()
                self.project_cache.clear()
                self.project_proto_sig.clear()
                dirs_changed = True
            elif not force and self.project_files_changed():
                # Proje veya genel kural/vekil/protokol dosyalari degistiyse listeyi hemen yenile
                self._proj_render_token += 1
                dirs_changed = True

        st_sig = self.state_files_signature()
        integrity_changed = False
        if not force and not dirs_changed and st_sig == self.last_state_sig:
            if (self.poll_tick - self._last_integrity_check_tick) >= SKILL_INTEGRITY_POLL_TICKS:
                integrity_changed = self.verify_current_platform_skills(force_disk=True)
            if not integrity_changed:
                if ram_refreshed or (self.poll_tick % 2 == 0):
                    self.update_metrics_bar()
                return
        self.last_state_sig = st_sig

        now_ts = datetime.now().timestamp()
        if "codex" in self.platforms:
            # Proje adi/klasor degistiyse .codex-global-state.sqlite'tan guncelle; kaybolduysa temizle
            if self._pending_meta_mt != self.codex_meta_mtime:
                self.codex_meta_mtime = self._pending_meta_mt
                if self._pending_meta_mt <= 0.0:
                    self.codex_project_names, self.codex_pid_map = {}, {}
                else:
                    self.codex_project_names, self.codex_pid_map = load_codex_project_maps()

            # codex.db yalnizca gercekten degistiginde salt-okunur sorgulanir; kaybolursa/baglantiya donerse onbellek temizlenir
            if self.codex_db_mtime <= 0.0:
                if self.codex_db_cached_mtime != -1.0 or self.codex_db_cached_state:
                    self.codex_db_cached_mtime = -1.0
                    self.codex_db_cached_state = {}
            elif self.codex_db_mtime != self.codex_db_cached_mtime:
                self.codex_db_cached_mtime = self.codex_db_mtime
                self.codex_db_cached_state = read_codex_sqlite_activity(
                    self.codex_project_names, self.codex_pid_map
                )
            elif self.codex_db_cached_state.get("running"):
                db_upd = _safe_float(self.codex_db_cached_state.get("updated_at"), 0.0)
                if (now_ts - db_upd) >= 25.0:
                    self.codex_db_cached_state = dict(self.codex_db_cached_state)
                    self.codex_db_cached_state["running"] = False

        for p in self.platforms:
            hook_st = self.apply_hook_staleness(self.read_hook_state_cached(p), now_ts)
            if p == "codex":
                hook_st = self.merge_codex_state(hook_st, now_ts)
            self.states[p] = self.apply_clear_mask(p, hook_st)

        # Yeni bir tur hangi platformda basladiysa o sekmeye otomatik gec
        la_data = self.read_json(LAST_ACTIVE_FILE) if _state_base_is_safe() else {}
        la_ts = _safe_float(la_data.get("ts"), 0.0)
        la_plat = str(la_data.get("platform", "")).lower()

        if "codex" in self.platforms:
            cx_st = self.states.get("codex", {})
            # Codex'e yalnizca gercekten yeni bir tur calisiyorsa gec (acilista pasif dosya dokunusu sayilmaz)
            if cx_st.get("running"):
                codex_latest_ts = max(
                    self.codex_sess_mtime,
                    _safe_float(self.codex_db_cached_state.get("updated_at"), 0.0),
                )
                if codex_latest_ts > la_ts:
                    la_ts = codex_latest_ts
                    la_plat = "codex"

        if la_ts > self.last_active_ts and la_plat in self.platforms:
            self.last_active_ts = la_ts
            self.selected_platform = la_plat

        if force or dirs_changed or (self._current_integrity_scope() != self._last_integrity_scope):
            if self.verify_current_platform_skills(force_disk=True):
                integrity_changed = True

        # Sadece ekrandaki gorunumu gercekten degistiren alanlardan imza uret (sifir titreme!)
        def visual_state(s: dict) -> dict:
            return {
                "r": bool(s.get("running", False)),
                "w": str(s.get("workspace") or ""),
                "pn": str(s.get("project_name") or ""),
                "cc": bool(s.get("cloud_chat", False)),
                "ct": str(s.get("cloud_title") or ""),
                "sk": {str(k): v.get("status") for k, v in _as_dict(s.get("active_skills")).items() if isinstance(v, dict)},
                "ag": {str(k): (v.get("status"), str(v.get("role", ""))) for k, v in _as_dict(s.get("active_agents")).items() if isinstance(v, dict)},
                "pr": {str(k): (v.get("status"), str(v.get("action", ""))) for k, v in _as_dict(s.get("active_protocols")).items() if isinstance(v, dict)},
            }

        visual_map = {p: visual_state(self.states.get(p, {})) for p in self.platforms}
        sig = json.dumps(
            {
                "plats": self.platforms,
                "sel": self.selected_platform,
                "v": visual_map,
                "d": self.is_drawer_open(),
                "i": self.info_open,
                "l": self.lang,
                "t": self.theme_name,
                "ds": self.last_dir_sig,
                "pm": self._proj_render_token,
                "ic": self._integrity_token,
            },
            sort_keys=True,
            ensure_ascii=False,
            default=str,
        )
        if force or dirs_changed or integrity_changed or sig != self.last_render_sig:
            self.last_render_sig = sig
            self.render_all()
        else:
            self.update_metrics_bar()

    def merge_codex_state(self, hook_st: dict, now_ts: float) -> dict:
        """Kanca durumu, yerel rollout-*.jsonl oturumu ve codex.db bulut sohbetini tek gorunumde birlestirir."""
        hook_st = dict(hook_st)
        if self.codex_sess_path is None or self.codex_sess_mtime <= 0.0:
            self.codex_cached_key = ("", 0.0)
            self.codex_cached_state = {}
        else:
            hook_ts = _safe_float(hook_st.get("updated_at"), 0.0)
            hook_id = _extract_codex_conv_id(hook_st.get("conversation_id"))
            if self.codex_sess_mtime > hook_ts or hook_id:
                try:
                    sess_sz = self.codex_sess_path.stat().st_size
                except OSError:
                    sess_sz = -1
                clear_wm = getattr(self, "cleared_codex_offset", {}).get(os.path.normcase(str(self.codex_sess_path)))
                cache_key = (str(self.codex_sess_path), self.codex_sess_mtime, sess_sz, clear_wm)
                if cache_key != self.codex_cached_key:
                    if clear_wm is not None:
                        self.codex_cached_state = read_codex_live_session(
                            self.codex_sess_path,
                            self.codex_sess_mtime,
                            self.codex_project_names,
                            clear_watermark=clear_wm,
                        )
                    else:
                        self.codex_cached_state = read_codex_live_session(
                            self.codex_sess_path,
                            self.codex_sess_mtime,
                            self.codex_project_names,
                        )
                    self.codex_cached_key = cache_key
                elif self.codex_cached_state.get("running") and (now_ts - self.codex_sess_mtime >= 25.0):
                    # Dosya degismediyse diskten tekrar okuma; yalnizca 25 sn tazelik durumunu guncelle
                    refreshed = dict(self.codex_cached_state)
                    refreshed["running"] = False
                    for b in ("active_skills", "active_agents", "active_protocols"):
                        new_bucket = {}
                        for k, it in _as_dict(refreshed.get(b)).items():
                            if isinstance(it, dict) and it.get("status") == "active":
                                it = dict(it)
                                it["status"] = "recent"
                            new_bucket[k] = it
                        refreshed[b] = new_bucket
                    self.codex_cached_state = refreshed
                if self.codex_cached_state:
                    if self.codex_sess_mtime > hook_ts:
                        hook_st = dict(self.codex_cached_state)
                    elif not hook_st.get("cloud_chat") and hook_id == _extract_codex_conv_id(self.codex_cached_state.get("conversation_id")):
                        # Stop gibi yeni kancalar etkinlik durumunu belirler, kullanimi yalnizca ayni oturumdan al.
                        usage = _as_dict(self.codex_cached_state.get("usage"))
                        if usage:
                            hook_st["usage"] = usage

        ws_val = str(hook_st.get("workspace") or "")
        if ws_val:
            mapped = self.codex_project_names.get(os.path.normcase(os.path.normpath(ws_val)))
            if mapped:
                hook_st["project_name"] = mapped

        # Bulutta calisan ChatGPT sohbeti yerel oturumdan daha yeniyse veya aktifse onu yansit
        db_st = self.codex_db_cached_state
        if db_st:
            db_ts = _safe_float(db_st.get("updated_at"), 0.0)
            local_ts = max(self.codex_sess_mtime, _safe_float(hook_st.get("updated_at"), 0.0))
            if db_st.get("cloud_chat") and (db_st.get("running") or db_ts > local_ts):
                cloud_st = dict(db_st)
                cloud_st.pop("usage", None)
                # Bulut sohbetine eski yerel oturumun baglam/token sayisi tasinmaz; yalnizca hesap duzeyi kota yuzdeleri
                saved_usage = _as_dict(hook_st.get("usage")) or _as_dict(self.codex_cached_state.get("usage"))
                lim_only = {
                    k: saved_usage.get(k)
                    for k in (
                        "limit_5h_pct", "limit_5h_reset",
                        "limit_7d_pct", "limit_7d_reset",
                        "limit_30d_pct", "limit_30d_reset",
                        "extra_limits",
                    )
                    if saved_usage.get(k) is not None
                }
                if lim_only:
                    cloud_st["usage"] = lim_only
                hook_st = cloud_st
            elif (not db_st.get("cloud_chat")) and db_st.get("running") and (db_ts >= local_ts - 5.0):
                db_tid = _extract_codex_conv_id(str(db_st.get("thread_id") or db_st.get("conversation_id") or ""))
                hk_cid = _extract_codex_conv_id(str(hook_st.get("conversation_id") or ""))
                if db_tid and hk_cid and db_tid == hk_cid:
                    hook_st = dict(hook_st)
                    hook_st["running"] = True
        return hook_st

    def schedule_poll(self) -> None:
        """Tek bir bozuk kayit yenileme dongusunu asla durdurmaz; pencere yasadigi surece sonraki tur kurulur."""
        try:
            self.load_and_refresh(force=False)
        except Exception:
            pass
        finally:
            try:
                if self.root.winfo_exists():
                    self.root.after(900, self.schedule_poll)
            except Exception:
                pass

    def localize_role(self, role) -> str:
        r = str(role or "")
        key = {
            "defined": "role_defined", "tanimlandi": "role_defined",
            "loaded": "role_loaded", "yuklendi": "role_loaded",
        }.get(r.strip().lower())
        return self.tr(key) if key else r

    def render_platform_tabs(self) -> None:
        """2+ platform bagliysa ust satirin altinda ferah tam genislikli sekme satiri cizer."""
        th = self.th()
        for child in self.platform_tabs_wrap.winfo_children():
            child.destroy()

        if len(self.platforms) <= 1 or self.collapsed:
            self.platform_tabs_wrap.pack_forget()
            if not self.platform_badge.winfo_ismapped():
                self.platform_badge.pack(side="left", before=self.status_lbl)
            return

        # Coklu platformda basliktaki tekil rozeti gizle ki tekrara ve sikismaya dusmesin
        self.platform_badge.pack_forget()
        self.platform_tabs_wrap.pack(fill="x", after=self.header, pady=(5, 0))

        bar = tk.Frame(self.platform_tabs_wrap, bg=th["bg"])
        bar.pack(fill="x")

        for p in self.platforms:
            pst = self.states.get(p, {})
            is_sel = p == self.selected_platform
            is_run = bool(pst.get("running", False))
            has_recent = bool(pst.get("active_skills") or pst.get("active_agents") or pst.get("active_protocols"))

            dot_c = th["active_dot"] if is_run else (th["recent_dot"] if has_recent else th["idle_dot"])
            bg = th["badge_bg"] if is_sel else th["btn_bg"]
            fg = th["badge_fg"] if is_sel else th["muted"]

            tab = tk.Frame(
                bar,
                bg=bg,
                highlightbackground=th["tip_border"] if is_sel else th["border"],
                highlightthickness=1,
                padx=6,
                pady=3,
                cursor="hand2",
            )
            tab.pack(side="right" if self.lang == "fa" else "left", expand=True, fill="x", padx=2)

            dot = tk.Label(tab, text="●", bg=bg, fg=dot_c, font=(UI_FONT, 8), cursor="hand2")
            dot.pack(side="left", padx=(2, 4))

            lbl = tk.Label(
                tab,
                text=PLATFORM_LABELS.get(p, p.title()),
                bg=bg,
                fg=fg,
                font=(UI_FONT, 8, "bold" if is_sel else "normal"),
                cursor="hand2",
            )
            lbl.pack(side="left")

            tip_text = self.tr("tab_tip", plat=PLATFORM_FULL.get(p, p.title()))
            for w in (tab, dot, lbl):
                w.bind("<Button-1>", lambda _e, pl=p: self.select_platform(pl), add="+")
                self.tooltip.bind(w, PLATFORM_FULL.get(p, p.title()), tip_text)

    def add_section_header(
        self,
        title: str,
        right_hint: str = "",
        action_text: str = "",
        action_cmd=None,
        action_tip_title: str = "",
        action_tip: str = "",
    ) -> None:
        th = self.th()
        is_rtl = self.lang == "fa"
        row = tk.Frame(self.inner, bg=th["bg"])
        row.pack(fill="x", pady=(8, 3))
        tk.Label(
            row,
            text=title,
            bg=th["bg"],
            fg=th["section"],
            font=(UI_FONT, 8, "bold"),
            anchor="e" if is_rtl else "w",
        ).pack(side="right" if is_rtl else "left")
        if action_text and action_cmd is not None:
            act_btn = FlatButton(
                row,
                text=action_text,
                command=action_cmd,
                bg=th["promo_bg"],
                fg=th["promo_fg"],
                active_bg=th["card_hover"],
                active_fg=th["text"],
                font=(UI_FONT, 7, "bold"),
                padx=6,
                pady=1,
            )
            act_btn.pack(side="left" if is_rtl else "right", padx=(0, 6) if is_rtl else (6, 0))
            if action_tip:
                self.tooltip.bind(act_btn, action_tip_title or action_text, action_tip)
        if right_hint:
            tk.Label(
                row,
                text=right_hint,
                bg=th["bg"],
                fg=th["muted"],
                font=(UI_FONT, 7),
                anchor="w" if is_rtl else "e",
            ).pack(side="left" if is_rtl else "right")

    def add_item_row(
        self,
        parent: tk.Widget,
        label: str,
        tooltip_title: str,
        tooltip_desc: str,
        copy_val: str = "",
        status: str = "idle",
        badge: str = "",
    ) -> None:
        th = self.th()
        if status == "active":
            bg, fg, dot_c = th["active_bg"], th["active_fg"], th["active_dot"]
            font = (UI_FONT, 9, "bold")
        elif status == "promo":
            bg, fg, dot_c = th["promo_bg"], th["promo_fg"], th["active_dot"]
            font = (UI_FONT, 9, "bold")
        elif status == "recent":
            bg, fg, dot_c = th["recent_bg"], th["recent_fg"], th["recent_dot"]
            font = (UI_FONT, 9, "bold")
        elif status == "missing":
            bg, fg, dot_c = th["card"], th["muted"], th["idle_dot"]
            font = (UI_FONT, 8)
        else:
            bg, fg, dot_c = th["card"], th["text"], th["idle_dot"]
            font = (UI_FONT, 9)

        row = tk.Frame(
            parent,
            bg=bg,
            highlightbackground=th["border"],
            highlightthickness=1,
            padx=7,
            pady=4,
            cursor="hand2" if copy_val else "arrow",
        )
        row.pack(fill="x", pady=1)

        is_rtl = self.lang == "fa"
        dot = tk.Label(row, text="●", bg=bg, fg=dot_c, font=(UI_FONT, 8))
        if is_rtl:
            dot.pack(side="right", padx=(6, 0))
        else:
            dot.pack(side="left", padx=(0, 6))

        badge_lbl = None
        if badge:
            badge_lbl = tk.Label(
                row,
                text=badge,
                bg=bg,
                fg=th["muted"] if status == "idle" else fg,
                font=(UI_FONT, 7),
                anchor="w" if is_rtl else "e",
            )
            if is_rtl:
                badge_lbl.pack(side="left", padx=(0, 4))
            else:
                badge_lbl.pack(side="right", padx=(4, 0))

        lbl = tk.Label(
            row,
            text=label,
            bg=bg,
            fg=fg,
            font=font,
            anchor="e" if is_rtl else "w",
        )
        lbl.pack(side="right" if is_rtl else "left", fill="x", expand=True)

        widgets = [row, dot, lbl] + ([badge_lbl] if badge_lbl else [])

        for w in widgets:
            self.tooltip.bind(w, tooltip_title, tooltip_desc)
            if copy_val:
                w.bind("<Button-1>", lambda _e, v=copy_val: self.copy_text(v), add="+")
            if status == "idle":
                w.bind(
                    "<Enter>",
                    lambda _e, ws=widgets, c=th["card_hover"]: self._set_bg(ws, c),
                    add="+",
                )
                w.bind(
                    "<Leave>",
                    lambda _e, ws=widgets, c=bg: self._set_bg(ws, c),
                    add="+",
                )

    @staticmethod
    def _set_bg(widgets: list[tk.Widget], color: str) -> None:
        for w in widgets:
            try:
                w.configure(bg=color)
            except Exception:
                pass

    def toggle_drawer(self) -> None:
        self.drawer_open_by_plat[self.selected_platform] = not self.is_drawer_open()
        self.last_render_sig = ""
        self.last_body_sig = ""
        self.render_all()

    def on_search_change(self, *_args) -> None:
        if self.is_drawer_open() and not self.info_open:
            self.render_drawer_items()

    def render_info_view(self) -> None:
        th = self.th()
        is_rtl = self.lang == "fa"
        anc = "e" if is_rtl else "w"
        jst = "right" if is_rtl else "left"

        card = tk.Frame(
            self.inner,
            bg=th["card"],
            highlightbackground=th["border"],
            highlightthickness=1,
            padx=10,
            pady=10,
        )
        card.pack(fill="x", pady=(6, 6))

        tk.Label(
            card,
            text=self.tr("info_heading"),
            bg=th["card"],
            fg=th["text"],
            font=(UI_FONT, 11, "bold"),
            anchor=anc,
            justify=jst,
        ).pack(fill="x", pady=(0, 6))

        tk.Label(
            card,
            text=self.tr("info_intro"),
            bg=th["card"],
            fg=th["muted"],
            font=(UI_FONT, 9),
            wraplength=self.wrap_px(),
            anchor=anc,
            justify=jst,
        ).pack(fill="x", pady=(0, 10))

        tk.Label(
            card,
            text=self.tr("info_colors_hdr"),
            bg=th["card"],
            fg=th["section"],
            font=(UI_FONT, 9, "bold"),
            anchor=anc,
        ).pack(fill="x", pady=(0, 4))

        for dot_c, key in (
            (th["active_dot"], "info_green"),
            (th["recent_dot"], "info_blue"),
            (th["promo_fg"], "info_yellow"),
        ):
            r = tk.Frame(card, bg=th["card"])
            r.pack(fill="x", pady=2)
            dot_side = "right" if is_rtl else "left"
            tk.Label(r, text="●", bg=th["card"], fg=dot_c, font=(UI_FONT, 10)).pack(
                side=dot_side, padx=(6, 0) if is_rtl else (0, 6), anchor="n"
            )
            tk.Label(
                r,
                text=self.tr(key),
                bg=th["card"],
                fg=th["text"],
                font=(UI_FONT, 9),
                wraplength=max(180, self.wrap_px() - 24),
                anchor=anc,
                justify=jst,
            ).pack(side=dot_side, fill="x", expand=True)

        tk.Label(
            card,
            text=self.tr("info_rules_note"),
            bg=th["card"],
            fg=th["muted"],
            font=(UI_FONT, 8),
            wraplength=self.wrap_px(),
            anchor=anc,
            justify=jst,
        ).pack(fill="x", pady=(4, 0))

        tk.Label(
            card,
            text=self.tr("info_usage_hdr"),
            bg=th["card"],
            fg=th["section"],
            font=(UI_FONT, 9, "bold"),
            anchor=anc,
        ).pack(fill="x", pady=(10, 4))

        for key in ("info_u1", "info_u2", "info_u3", "info_u4", "info_u5"):
            tk.Label(
                card,
                text=self.tr(key),
                bg=th["card"],
                fg=th["text"],
                font=(UI_FONT, 9),
                wraplength=self.wrap_px(),
                anchor=anc,
                justify=jst,
            ).pack(fill="x", pady=2)

        tk.Frame(card, bg=th["border"], height=1).pack(fill="x", pady=(10, 6))
        tk.Label(
            card,
            text=self.tr("info_credit"),
            bg=th["card"],
            fg=th["muted"],
            font=(UI_FONT, 8),
            wraplength=self.wrap_px(),
            anchor=anc,
            justify=jst,
        ).pack(fill="x")

        FlatButton(
            self.inner,
            text=self.tr("back_to_list"),
            command=self.toggle_info,
            bg=th["badge_bg"],
            fg=th["badge_fg"],
            active_bg=th["card_hover"],
            active_fg=th["text"],
            font=(UI_FONT, 9, "bold"),
            padx=8,
            pady=6,
        ).pack(fill="x", pady=(4, 8))

    @staticmethod
    def _global_proj_sig(plat: str) -> tuple:
        if plat == "codex":
            root = CODEX_CONFIG
            watch_files = (CODEX_CONFIG / "AGENTS.md", CODEX_CONFIG / "AGENTS.override.md")
            watch_dirs = (CODEX_CONFIG / "agents",)
        elif plat == "claude":
            root = CLAUDE_CONFIG
            watch_files = (CLAUDE_CONFIG / "CLAUDE.md",)
            watch_dirs = (CLAUDE_CONFIG / "rules", CLAUDE_CONFIG / "agents")
        else:
            root = GEMINI_CONFIG
            watch_files = (GEMINI_CONFIG / "GEMINI.md",)
            watch_dirs = (GEMINI_CONFIG / "agents",)
        if _validated_root_dir(root) is None:
            return ()
        parts: list = []
        for fp in watch_files:
            try:
                if not has_reparse_chain(fp, stop_at=root) and fp.is_file():
                    st = fp.stat()
                    parts.append((fp.name, int(st.st_mtime_ns), int(st.st_size)))
                else:
                    parts.append((fp.name, 0, 0))
            except Exception:
                parts.append((fp.name, 0, 0))
        for dp in watch_dirs:
            try:
                if not has_reparse_chain(dp, stop_at=root) and dp.is_dir():
                    d_st = dp.stat()
                    entries = sorted(
                        (e.name, int(e.stat(follow_symlinks=False).st_mtime_ns))
                        for e in os.scandir(dp)
                        if not e.is_symlink()
                    )
                    parts.append((dp.name, int(d_st.st_mtime_ns), tuple(entries)))
                else:
                    parts.append((dp.name, 0, ()))
            except Exception:
                parts.append((dp.name, 0, ()))
        return tuple(parts)

    def _project_key(self, plat: str, workspace: str) -> tuple:
        ws_mtime = 0.0
        if workspace and not is_remote_or_device_path(workspace) and os.path.isdir(workspace):
            ws_p = Path(workspace)
            if not has_reparse_chain(ws_p, stop_at=HOME):
                watch_items = (
                    "AGENTS.md", "AGENTS.override.md", "GEMINI.md",
                    "CLAUDE.md", "CLAUDE.local.md",
                    ".codex/AGENTS.md", ".claude/CLAUDE.md",
                    ".codex/agents", ".claude/agents", ".agents/agents",
                    ".codex/skills", ".claude/skills", ".agents/skills",
                    ".agents/rules", ".claude/rules", ".claude/commands",
                )
                for rel in watch_items:
                    fp = ws_p / rel
                    try:
                        if not has_reparse_chain(fp, stop_at=ws_p) and fp.exists():
                            ws_mtime += fp.stat().st_mtime
                    except Exception:
                        pass
                try:
                    ws_mtime += ws_p.stat().st_mtime
                except Exception:
                    pass
        return (plat, os.path.normcase(workspace), self.lang, round(ws_mtime, 1), self._global_proj_sig(plat))

    @staticmethod
    def _proto_sig(protocols: list[dict]) -> tuple:
        sig = []
        for pr in protocols:
            try:
                sig.append(round(Path(pr["path"]).stat().st_mtime, 1))
            except Exception:
                sig.append(0.0)
        return tuple(sig)

    def project_files_changed(self) -> bool:
        """Secili platformun genel/proje kural, vekil veya protokol dosyalari degisti mi? (6 turda bir)"""
        st = self.current_state()
        if st.get("cloud_chat") or self.info_open:
            return False
        ws = str(st.get("workspace") or "")
        key = self._project_key(self.selected_platform, ws)
        if key not in self.project_cache:
            return True
        return self._proto_sig(self.project_cache[key][3]) != self.project_proto_sig.get(key)

    def get_project_items_cached(self, plat: str, workspace: str, tr_dict: dict[str, str]):
        """Proje protokollerini ve ozel vekilleri yalnizca ilgili dosya/klasor degistiginde yeniden tarar."""
        key = self._project_key(plat, workspace)
        cached = self.project_cache.get(key)
        if cached is not None and self._proto_sig(cached[3]) == self.project_proto_sig.get(key):
            return cached
        # Bellegi sisirmemek icin en fazla 6 proje onbellegi tut
        if len(self.project_cache) >= 6:
            self.project_cache.clear()
            self.project_proto_sig.clear()
        items = discover_project_items(plat, workspace, tr_dict)
        self.project_cache[key] = items
        self.project_proto_sig[key] = self._proto_sig(items[3])
        return items

    def render_all(self) -> None:
        th = self.th()
        tr_dict = I18N.get(self.lang, I18N["en"])
        plat = self.selected_platform
        st_data = self.current_state()

        self.render_platform_tabs()

        # Ust durum gostergesi aktif secili sekmeyi yansitir (diger sekmelerin canli noktasi kendi sekmesinde gorunur)
        cur_running = bool(st_data.get("running", False))
        workspace = str(st_data.get("workspace") or "")
        is_cloud_chat = bool(st_data.get("cloud_chat", False))
        cloud_title = str(st_data.get("cloud_title") or "")
        proj_name = str(st_data.get("project_name") or (Path(workspace).name if workspace else ""))

        self.platform_badge.configure(text=PLATFORM_LABELS.get(plat, plat.title()))
        if cur_running:
            self.status_dot.configure(fg=th["active_dot"])
            self.status_lbl.configure(text=self.tr("running"), fg=th["active_fg"])
        else:
            self.status_dot.configure(fg=th["idle_dot"])
            self.status_lbl.configure(text=self.tr("ready"), fg=th["muted"])

        self.proj_name_lbl.configure(text=proj_name or self.tr("project_waiting"))
        if is_cloud_chat:
            proj_tip = (
                f"{self.tr('cloud_chat_title')}: {proj_name}"
                + (f" ({cloud_title})" if cloud_title and cloud_title != proj_name else "")
                + f"\n\n{self.tr('cloud_chat_desc')}"
            )
        else:
            proj_tip = workspace or self.tr("project_tip_empty")
        self.tooltip.bind(self.proj_bar, self.tr("project_tip_title"), proj_tip)
        self.tooltip.bind(self.proj_name_lbl, self.tr("project_tip_title"), proj_tip)
        self.update_metrics_bar()

        # Yalnizca ustteki 'Calisiyor/Hazir' noktasi degistiyse ic listeyi bosuna yikip yeniden cizme!
        drawer_open = self.is_drawer_open(plat)
        body_sig = json.dumps(
            {
                "plat": plat,
                "w": workspace,
                "cc": is_cloud_chat,
                "ct": cloud_title,
                "sk": {str(k): v.get("status") for k, v in _as_dict(st_data.get("active_skills")).items() if isinstance(v, dict)},
                "ag": {str(k): (v.get("status"), str(v.get("role", ""))) for k, v in _as_dict(st_data.get("active_agents")).items() if isinstance(v, dict)},
                "pr": {str(k): (v.get("status"), str(v.get("action", ""))) for k, v in _as_dict(st_data.get("active_protocols")).items() if isinstance(v, dict)},
                "d": drawer_open,
                "i": self.info_open,
                "l": self.lang,
                "t": self.theme_name,
                "ds": self.last_dir_sig,
                "pm": self._proj_render_token,
                "ic": self._integrity_token,
            },
            sort_keys=True,
            ensure_ascii=False,
            default=str,
        )
        if body_sig == self.last_body_sig:
            return
        self.last_body_sig = body_sig

        for child in self.inner.winfo_children():
            child.destroy()

        if self.info_open:
            self.render_info_view()
            self.inner.update_idletasks()
            self._on_inner_configure()
            return

        if is_cloud_chat:
            is_rtl = self.lang == "fa"
            anc = "e" if is_rtl else "w"
            jst = "right" if is_rtl else "left"
            ccard = tk.Frame(
                self.inner,
                bg=th["promo_bg"],
                highlightbackground=th["promo_fg"],
                highlightthickness=1,
                padx=8,
                pady=6,
            )
            ccard.pack(fill="x", pady=(6, 4))
            tk.Label(
                ccard,
                text=self.tr("cloud_chat_title") + (f": {cloud_title}" if cloud_title else ""),
                bg=th["promo_bg"],
                fg=th["promo_fg"],
                font=(UI_FONT, 8, "bold"),
                anchor=anc,
                justify=jst,
                wraplength=self.wrap_px(),
            ).pack(fill="x", pady=(0, 2))
            tk.Label(
                ccard,
                text=self.tr("cloud_chat_desc"),
                bg=th["promo_bg"],
                fg=th["text"],
                font=(UI_FONT, 8),
                anchor=anc,
                justify=jst,
                wraplength=self.wrap_px(),
            ).pack(fill="x")

        personal_skills, other_skills, plugin_agents = self.current_skills()
        other_by_name = {item["name"].lower(): item for item in other_skills}
        rules, proj_skills, custom_agents, protocols = self.get_project_items_cached(plat, workspace, tr_dict)

        active_skills_raw = _as_dict(st_data.get("active_skills"))
        raw_sk_map = {str(k).lower(): v for k, v in active_skills_raw.items() if isinstance(v, dict)}
        all_known_sk = (
            {s["name"].lower() for s in personal_skills}
            | {s["name"].lower() for s in proj_skills}
            | set(other_by_name.keys())
        )
        active_skills: dict[str, dict] = {}
        for k_low, v in raw_sk_map.items():
            if k_low not in all_known_sk and ":" in k_low and k_low.split(":")[-1] in all_known_sk:
                active_skills[k_low.split(":")[-1]] = v
            else:
                active_skills[k_low] = v
        active_agents_raw = _as_dict(st_data.get("active_agents"))
        active_agents = {str(k).lower(): v for k, v in active_agents_raw.items() if isinstance(v, dict)}
        active_protocols_raw = _as_dict(st_data.get("active_protocols"))
        active_protocols = {str(k).lower(): v for k, v in active_protocols_raw.items() if isinstance(v, dict)}

        # --- 1. KURALLAR ---
        self.add_section_header(self.tr("sec_rules"), self.tr("sec_rules_hint"))
        for r in rules:
            if not r["exists"]:
                continue
            if is_cloud_chat:
                st = "missing"
                badge = self.tr("tag_cloud")
            else:
                st = "active"
                badge = r["tag"]
            self.add_item_row(
                self.inner,
                label=r["name"],
                tooltip_title=f"{r['name']} ({r['tag']})",
                tooltip_desc=f"{r['desc']}\n\n{self.tr('path_label')}: {r['path']}",
                copy_val=format_copy_value("rule", r.get("copy_target", r["name"]), plat),
                status=st,
                badge=badge,
            )

        # --- 2. YETENEKLERINIZ ---
        front_names = {s["name"].lower() for s in personal_skills} | {
            s["name"].lower() for s in proj_skills
        }

        promoted: list[tuple[dict[str, str], str]] = []
        promoted_paths: set[str] = set()
        for sk_low, info in active_skills.items():
            if sk_low not in front_names:
                meta = other_by_name.get(sk_low)
                if meta:
                    promoted.append((meta, str(info.get("status", "recent"))))
                    if meta.get("path"):
                        promoted_paths.add(normalize_skill_hash_key(meta["path"]))
                elif info.get("source") != "prompt":
                    promoted.append(
                        (
                            {
                                "name": sk_low,
                                "group": "system",
                                "desc": str(info.get("path", sk_low)),
                            },
                            str(info.get("status", "recent")),
                        )
                    )

        # Cekmecedeki bir yetenek sessizce degistiyse kullanicinin gozunden kacmamasi icin one cikar
        front_paths = {
            normalize_skill_hash_key(s.get("path", ""))
            for s in (*personal_skills, *proj_skills)
            if s.get("path")
        }
        for item in other_skills:
            if self.skill_integrity_for(item).get("changed"):
                ipk = normalize_skill_hash_key(item.get("path", ""))
                if ipk and ipk not in front_paths and ipk not in promoted_paths:
                    promoted.append((item, "changed"))
                    promoted_paths.add(ipk)

        changed_any_on_plat = any(
            self.skill_integrity_for(item).get("changed")
            for item in (*personal_skills, *proj_skills, *other_skills)
        )
        total_front = len(personal_skills) + len(proj_skills)
        self.add_section_header(
            self.tr("sec_skills"),
            self.tr("sec_skills_hint", n=total_front),
            action_text=self.tr("approve_changes") if changed_any_on_plat else "",
            action_cmd=self.approve_changed_skills if changed_any_on_plat else None,
            action_tip_title=self.tr("approve_changes_tip_title"),
            action_tip=self.tr("approve_changes_tip"),
        )

        for meta, st_val in promoted:
            is_ch = bool(self.skill_integrity_for(meta).get("changed"))
            if st_val == "changed":
                badge = self.tr("tag_changed")
                row_st = "promo"
            else:
                base_badge = self.tr("tag_promo_active") if st_val == "active" else self.tr("tag_promo_recent")
                badge = f"{base_badge} · {self.tr('tag_changed')}" if is_ch else base_badge
                row_st = "active" if st_val == "active" else "promo"
            self.add_item_row(
                self.inner,
                label=meta["name"],
                tooltip_title=f"{meta['name']} ({self.tr('promoted_title')} - {meta.get('group', 'system')})",
                tooltip_desc=self.format_skill_tooltip(meta.get("desc", ""), meta),
                copy_val=format_copy_value("skill", meta["name"], plat),
                status=row_st,
                badge=badge,
            )

        for s in proj_skills:
            info = active_skills.get(s["name"].lower())
            st = info.get("status", "idle") if info else "idle"
            is_ch = bool(self.skill_integrity_for(s).get("changed"))
            base_badge = (
                self.tr("tag_working")
                if st == "active"
                else (self.tr("tag_recent") if st == "recent" else self.tr("tag_proj_skill"))
            )
            if is_ch:
                row_st = st if st in ("active", "recent") else "promo"
                badge = f"{base_badge} · {self.tr('tag_changed')}" if st in ("active", "recent") else self.tr("tag_changed")
            else:
                row_st = st
                badge = base_badge
            self.add_item_row(
                self.inner,
                label=s["name"],
                tooltip_title=f"{s['name']} ({self.tr('tag_proj_skill')})",
                tooltip_desc=self.format_skill_tooltip(s["raw_desc"], s),
                copy_val=format_copy_value("skill", s["name"], plat),
                status=row_st,
                badge=badge,
            )

        ordered_personal = sorted(
            personal_skills,
            key=lambda s: (
                0
                if (active_skills.get(s["name"].lower(), {}).get("status") == "active")
                else (
                    1
                    if (active_skills.get(s["name"].lower(), {}).get("status") == "recent")
                    else (2 if self.skill_integrity_for(s).get("changed") else 3)
                ),
                s["name"].lower(),
            ),
        )
        for s in ordered_personal:
            info = _as_dict(active_skills.get(s["name"].lower()))
            st = str(info.get("status") or "idle") if info else "idle"
            is_ch = bool(self.skill_integrity_for(s).get("changed"))
            base_badge = (
                self.tr("tag_active")
                if st == "active"
                else (self.tr("tag_recent") if st == "recent" else "")
            )
            if is_ch:
                row_st = st if st in ("active", "recent") else "promo"
                badge = f"{base_badge} · {self.tr('tag_changed')}" if base_badge else self.tr("tag_changed")
            else:
                row_st = st
                badge = base_badge
            lang_ov = _as_dict(_as_dict(self.local_overrides).get(self.lang))
            ov = lang_ov.get(s["name"]) or lang_ov.get(s.get("folder", ""))
            if isinstance(ov, list) and len(ov) >= 2 and isinstance(ov[1], str) and ov[1].strip():
                ov_title = str(ov[0]).strip() if isinstance(ov[0], str) else ""
                tip_t = f"{s['name']} - {ov_title}" if ov_title else s["name"]
                tip_d = ov[1]
            else:
                tip_t = s["name"]
                tip_d = str(s.get("raw_desc") or "")
            self.add_item_row(
                self.inner,
                label=s["name"],
                tooltip_title=tip_t,
                tooltip_desc=self.format_skill_tooltip(tip_d, s),
                copy_val=format_copy_value("skill", s["name"], plat),
                status=row_st,
                badge=badge,
            )

        # Diger Yetenekler Cekmecesi (varsa)
        if other_skills:
            is_rtl = self.lang == "fa"
            arrow = "▾" if drawer_open else ("◂" if is_rtl else "▸")
            drawer_btn = FlatButton(
                self.inner,
                text=self.tr(
                    "drawer_label",
                    arrow=arrow,
                    plat=PLATFORM_LABELS.get(plat, plat.title()),
                    n=len(other_skills),
                ),
                command=self.toggle_drawer,
                bg=th["btn_bg"],
                fg=th["muted"],
                active_bg=th["card_hover"],
                active_fg=th["text"],
                font=(UI_FONT, 8),
                anchor="e" if is_rtl else "w",
                padx=8,
                pady=5,
            )
            drawer_btn.pack(fill="x", pady=(4, 2))
            self.tooltip.bind(drawer_btn, self.tr("drawer_tip_title"), self.tr("drawer_tip"))

            if drawer_open:
                drawer_box = tk.Frame(
                    self.inner,
                    bg=th["bg"],
                    highlightbackground=th["border"],
                    highlightthickness=1,
                    padx=4,
                    pady=4,
                )
                drawer_box.pack(fill="x", pady=(0, 4))

                tk.Label(
                    drawer_box,
                    text=self.tr("search_placeholder"),
                    bg=th["bg"],
                    fg=th["muted"],
                    font=(UI_FONT, 7),
                    anchor="e" if is_rtl else "w",
                ).pack(fill="x", pady=(0, 2))

                search_entry = tk.Entry(
                    drawer_box,
                    textvariable=self.search_var,
                    bg=th["input_bg"],
                    fg=th["text"],
                    insertbackground=th["text"],
                    relief="flat",
                    justify="right" if is_rtl else "left",
                    font=(UI_FONT, 8),
                )
                search_entry.pack(fill="x", ipady=3, pady=(0, 4))
                self.tooltip.bind(search_entry, self.tr("search_tip_title"), self.tr("search_tip"))

                self.drawer_list_frame = tk.Frame(drawer_box, bg=th["bg"])
                self.drawer_list_frame.pack(fill="x")
                self.render_drawer_items()

        # --- 3. OZEL VEKILLER ---
        all_agents: list[dict] = []
        for ca in custom_agents:
            all_agents.append(
                {
                    "id": ca["id"],
                    "label": ca["name"],
                    "desc": f"{ca['desc']}\n\n{self.tr('path_label')}: {ca['path']}",
                    "default_badge": ca["tag"],
                }
            )
        for ba in self.builtin_agents_localized():
            all_agents.append(
                {
                    "id": ba["id"],
                    "label": ba["label"],
                    "desc": ba["desc"],
                    "default_badge": "",
                }
            )

        known_agent_ids = {a["id"].lower() for a in all_agents}
        for ak, ainfo in active_agents.items():
            if ak not in known_agent_ids and isinstance(ainfo, dict):
                p_meta = _as_dict(plugin_agents.get(ak))
                raw_type = ainfo.get("type")
                lbl_str = raw_type.strip() if isinstance(raw_type, str) and raw_type.strip() else str(ak)
                raw_desc = ainfo.get("desc")
                desc_str = raw_desc.strip() if isinstance(raw_desc, str) and raw_desc.strip() else ""
                p_desc = str(p_meta.get("desc") or "").strip()
                raw_role = ainfo.get("role")
                role_str = raw_role if isinstance(raw_role, str) and raw_role.strip() else str(ak)
                all_agents.insert(
                    0,
                    {
                        "id": str(ak),
                        "label": lbl_str,
                        "desc": (
                            desc_str
                            or p_desc
                            or f"{self.tr('active_role_label')}: {self.localize_role(role_str)}"
                        ),
                        "default_badge": self.tr("tag_plugin_agent") if p_meta else self.tr("tag_custom_agent"),
                    },
                )

        if all_agents:
            all_agents.sort(
                key=lambda a: (
                    0
                    if (str(_as_dict(active_agents.get(a["id"].lower())).get("status") or "") == "active")
                    else (
                        1
                        if (str(_as_dict(active_agents.get(a["id"].lower())).get("status") or "") == "recent")
                        else 2
                    )
                )
            )
            self.add_section_header(self.tr("sec_agents"), self.tr("sec_agents_hint"))
            for ag in all_agents:
                info = _as_dict(active_agents.get(ag["id"].lower()))
                st = str(info.get("status") or "idle") if info else "idle"
                role_extra = ""
                raw_role_val = info.get("role") if info else None
                if isinstance(raw_role_val, str) and raw_role_val.strip():
                    role_extra = f"\n\n{self.tr('active_role_label')}: {self.localize_role(raw_role_val)}"
                badge = (
                    self.tr("tag_working")
                    if st == "active"
                    else (self.tr("tag_recent") if st == "recent" else str(ag.get("default_badge") or ""))
                )
                self.add_item_row(
                    self.inner,
                    label=str(ag.get("label") or ag["id"]),
                    tooltip_title=str(ag.get("label") or ag["id"]),
                    tooltip_desc=str(ag.get("desc") or "") + role_extra,
                    copy_val=format_copy_value("agent", ag["id"], plat),
                    status=st,
                    badge=badge,
                )

        # --- 4. PROJE PROTOKOLLERI (icerik tabanli, isimden bagimsiz) ---
        if protocols:
            base_counts: dict[str, int] = {}
            for pr in protocols:
                bn = pr["name"].lower()
                base_counts[bn] = base_counts.get(bn, 0) + 1

            def proto_match(pr: dict):
                return self._match_protocol(pr, active_protocols, base_counts)

            ordered_protocols = sorted(
                protocols,
                key=lambda pr: (
                    0
                    if (proto_match(pr) and proto_match(pr).get("status") == "active")
                    else (
                        1
                        if (proto_match(pr) and proto_match(pr).get("status") == "recent")
                        else 2
                    )
                ),
            )

            self.add_section_header(self.tr("sec_protocols"), f"{len(ordered_protocols)}")
            for pr in ordered_protocols:
                info = proto_match(pr)
                st = info.get("status", "idle") if info else "idle"
                if info:
                    act = str(info.get("action", "read"))
                    badge = self.tr("tag_updated") if act in ("updated", "guncellendi") else self.tr("tag_read")
                else:
                    badge = pr["mtime"]
                rel = pr.get("rel", pr["name"])
                tip_title = pr.get("title") or pr["name"]
                tip_body = f"{pr['desc']}\n\n{self.tr('path_label')}: {rel}\n{self.tr('mtime_label')}: {pr['mtime']}"
                self.add_item_row(
                    self.inner,
                    label=pr["name"],
                    tooltip_title=tip_title,
                    tooltip_desc=tip_body,
                    copy_val=format_copy_value("protocol", rel, plat),
                    status=st,
                    badge=badge,
                )

        self.inner.update_idletasks()
        self._on_inner_configure()

    @staticmethod
    def _match_protocol(pr: dict, active_protocols: dict, base_counts: dict[str, int]):
        """Matches exact relative path first; uses legacy bare-name fallback ONLY when unique."""
        rel_k = pr.get("rel", pr["name"]).lower()
        direct = active_protocols.get(rel_k)
        if direct is not None:
            return direct
        bn = pr["name"].lower()
        if base_counts.get(bn, 0) == 1:
            cand = active_protocols.get(bn)
            if isinstance(cand, dict) and "/" not in str(cand.get("rel") or ""):
                return cand
        return None

    def toggle_category(self, cat_id: str) -> None:
        if cat_id in self.expanded_cats:
            self.expanded_cats.remove(cat_id)
        else:
            self.expanded_cats.add(cat_id)
        self.render_drawer_items()

    def render_drawer_items(self) -> None:
        if not hasattr(self, "drawer_list_frame"):
            return
        try:
            for child in self.drawer_list_frame.winfo_children():
                child.destroy()
        except Exception:
            return

        th = self.th()
        plat = self.selected_platform
        _personal, other_skills, _pa = self.current_skills()
        q = self.search_var.get().strip().lower()
        active_skills_raw = _as_dict(self.current_state().get("active_skills"))
        active_names = {str(k).lower() for k in active_skills_raw.keys()} | {
            str(k).lower().split(":")[-1] for k in active_skills_raw.keys() if ":" in str(k)
        }

        if q:
            matches = [
                item
                for item in other_skills
                if item["name"].lower() not in active_names
                and (
                    q in item["name"].lower()
                    or q in item["group"].lower()
                    or q in item["desc"].lower()
                )
            ]
            if not matches:
                tk.Label(
                    self.drawer_list_frame,
                    text=self.tr("no_match"),
                    bg=th["bg"],
                    fg=th["muted"],
                    font=(UI_FONT, 8),
                    pady=6,
                ).pack(fill="x")
            else:
                for item in matches:
                    is_ch = bool(self.skill_integrity_for(item).get("changed"))
                    self.add_item_row(
                        self.drawer_list_frame,
                        label=item["name"],
                        tooltip_title=f"{item['name']} ({item['group']})",
                        tooltip_desc=self.format_skill_tooltip(item["desc"][:320], item),
                        copy_val=format_copy_value("skill", item["name"], plat),
                        status="promo" if is_ch else "idle",
                        badge=self.tr("tag_changed") if is_ch else item["group"],
                    )
            self.inner.update_idletasks()
            self._on_inner_configure()
            return

        grouped: dict[str, tuple[int, str, list[dict[str, str]]]] = {}
        for item in other_skills:
            if item["name"].lower() in active_names:
                continue
            grp = item["group"]
            if grp in CATEGORY_MAP:
                order, cat_id, i18n_key = CATEGORY_MAP[grp]
                cat_title = self.tr(i18n_key)
            else:
                order, cat_id, cat_title = 99, grp.lower(), grp
            if cat_id not in grouped:
                grouped[cat_id] = (order, cat_title, [])
            grouped[cat_id][2].append(item)

        is_rtl = self.lang == "fa"
        for cat_id, (_order, cat_title, items) in sorted(
            grouped.items(), key=lambda kv: (kv[1][0], kv[1][1].lower())
        ):
            is_open = cat_id in self.expanded_cats
            arr = "▾" if is_open else ("◂" if is_rtl else "▸")
            cat_btn = FlatButton(
                self.drawer_list_frame,
                text=f"{cat_title} ({len(items)}) {arr}" if is_rtl else f"{arr} {cat_title} ({len(items)})",
                command=lambda cid=cat_id: self.toggle_category(cid),
                bg=th["card"] if is_open else th["btn_bg"],
                fg=th["text"] if is_open else th["muted"],
                active_bg=th["card_hover"],
                active_fg=th["text"],
                font=(UI_FONT, 8, "bold" if is_open else "normal"),
                anchor="e" if is_rtl else "w",
                padx=7,
                pady=4,
            )
            cat_btn.pack(fill="x", pady=1)

            if is_open:
                sub = tk.Frame(self.drawer_list_frame, bg=th["bg"])
                sub.pack(fill="x", padx=(0, 8) if is_rtl else (8, 0), pady=(0, 3))
                for item in items:
                    is_ch = bool(self.skill_integrity_for(item).get("changed"))
                    self.add_item_row(
                        sub,
                        label=item["name"],
                        tooltip_title=f"{item['name']} ({cat_title})",
                        tooltip_desc=self.format_skill_tooltip(item["desc"][:320], item),
                        copy_val=format_copy_value("skill", item["name"], plat),
                        status="promo" if is_ch else "idle",
                        badge=self.tr("tag_changed") if is_ch else "",
                    )

        self.inner.update_idletasks()
        self._on_inner_configure()

    def start_wake_listener(self) -> None:
        if self.wake_sock is None:
            return

        def listen():
            while True:
                sock_ref = self.wake_sock
                if sock_ref is None:
                    break
                try:
                    data, addr = sock_ref.recvfrom(128)
                except ConnectionResetError:
                    # Windows UDP (WSAECONNRESET): onceki gonderici soketi kapattiysa dinleyiciyi kirma
                    continue
                except OSError:
                    break
                except Exception:
                    continue

                if data in (b"WAKE", b"AI_MONITOR_WAKE", b"AI_IZLEME_WAKE"):
                    try:
                        sock_ref.sendto(b"AI_MONITOR_ACK", addr)
                    except Exception:
                        pass
                    self._wake_requested = True
                else:
                    # Kapatma komutu YALNIZCA gecerli (>=16 karakter) .ipc_token dogrulandiginda kabul edilir
                    cur_tok = str(getattr(self, "ipc_token", "") or "").strip()
                    if len(cur_tok) >= 16 and data == f"AI_MONITOR_QUIT:{cur_tok}".encode("ascii"):
                        try:
                            sock_ref.sendto(b"AI_MONITOR_BYE", addr)
                        except Exception:
                            pass
                        self._quit_requested = True
                        break

        t = threading.Thread(target=listen, daemon=True)
        t.start()
        self._poll_ipc_flags()

    def _poll_ipc_flags(self) -> None:
        """Arka plan UDP is parcacigindan Tcl/Tk cagrisi yapmadan ana is parcaciginda uyanma/kapanma bayraklarini isler."""
        try:
            if self._quit_requested:
                self._quit_requested = False
                self.quit_without_save()
                return
            if self._wake_requested:
                self._wake_requested = False
                self.bring_to_front()
        except Exception:
            pass
        try:
            if self.wake_sock is not None and self.root.winfo_exists():
                self.root.after(150, self._poll_ipc_flags)
        except Exception:
            pass

    def bring_to_front(self) -> None:
        if self.collapsed:
            self.toggle_collapse()
        self.root.deiconify()
        self.root.lift()
        self.set_topmost(True)
        if not self.topmost:
            self.root.after(200, lambda: self.set_topmost(False))

    def _close_wake_socket(self) -> None:
        if self.wake_sock is not None:
            try:
                self.wake_sock.close()
            except Exception:
                pass
            self.wake_sock = None

    def quit_without_save(self) -> None:
        """Kaldirma (uninstall) veya guncelleme sirasinda ayar dosyasi yazmadan temizce kapanir."""
        self.quitting_no_save = True
        self._close_wake_socket()
        try:
            self.root.destroy()
        except Exception:
            pass

    def on_close(self) -> None:
        try:
            if not self.quitting_no_save and BASE_DIR.is_dir():
                self.save_prefs()
        except Exception as exc:
            _safe_stderr_write(f"AI Monitor: error during close save ({exc})\n")
        finally:
            self._close_wake_socket()
            try:
                self.root.destroy()
            except Exception:
                pass


def acquire_single_instance_socket() -> tuple[bool, socket.socket | None]:
    """Windows, macOS ve Linux'ta calisan tek-ornek kilidi.
    Donus: (baslatilsin_mi, wake_sock). Port baska bir uygulama tarafindan tutuluyorsa sessizce kapanmaz."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.bind(("127.0.0.1", WAKE_PORT))
        return True, sock
    except OSError:
        acked = False
        try:
            sock.settimeout(0.25)
            sock.sendto(b"AI_MONITOR_WAKE", ("127.0.0.1", WAKE_PORT))
            reply, _ = sock.recvfrom(64)
            if reply in (b"AI_MONITOR_ACK", b"AI_IZLEME_ACK"):
                acked = True
        except Exception:
            acked = False
        try:
            sock.close()
        except Exception:
            pass
        # Yalnizca gercekten baska bir AI Izleme penceresi cevap verdiyse cik
        return (not acked), None


def main() -> None:
    should_start, wake_sock = acquire_single_instance_socket()
    if not should_start:
        return
    root = tk.Tk()
    IzlemePanosuApp(root, wake_sock=wake_sock)
    root.mainloop()


if __name__ == "__main__":
    main()
