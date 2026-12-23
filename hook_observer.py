#!/usr/bin/env python3
"""
AI Monitor - Lifecycle Hook Observer (v1.0)
Writes Google Antigravity, OpenAI Codex, and Anthropic Claude Code lifecycle events
to isolated per-platform state files (~/.ai-monitor/state_<platform>.json).

- Short-lived per-platform lockfile prevents concurrent hook events from clobbering state.
- Enforces trusted local directory roots and bounded reads before memory allocation.
- Cross-platform (Windows, macOS, Linux), zero tokens, zero network calls, fail-open (exit 0).
"""

from __future__ import annotations

from contextlib import contextmanager
import json
import math
import os
import re
import secrets
import stat
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import unquote, urlparse

try:
    import tomllib
except ImportError:
    tomllib = None  # type: ignore[assignment]

HOME = Path.home()
BASE_DIR = HOME / ".ai-monitor"
LAST_ACTIVE_FILE = BASE_DIR / "last_active.json"
MAX_STATE_BYTES = 512 * 1024

SKIP_MD_BASES = {
    "skill.md",
    "agent.md",
    "gemini.md",
    "agents.md",
    "agents.override.md",
    "claude.md",
    "claude.local.md",
    "readme.md",
    "license.md",
}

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


def safe_platform_name(platform: str) -> str:
    return re.sub(r"[^a-z0-9_-]", "", (platform or "antigravity").lower()) or "antigravity"


def state_file_for(platform: str) -> Path:
    return BASE_DIR / f"state_{safe_platform_name(platform)}.json"


def lock_file_for(platform: str) -> Path:
    return BASE_DIR / f".lock_{safe_platform_name(platform)}"


def is_remote_or_device_path(raw: str) -> bool:
    s = raw.strip()
    if not s:
        return True
    if s.startswith(("\\\\", "//")):
        return True
    base = os.path.basename(s.replace("\\", "/")).split(".")[0].lower()
    return base in WINDOWS_DEVICE_NAMES


def normalize_path(raw: str) -> str:
    if not raw or not isinstance(raw, str):
        return ""
    s = raw.strip().strip('"').strip("'")
    if not s or len(s) > 1024:
        return ""
    if s.lower().startswith("file://"):
        parsed = urlparse(s)
        if parsed.netloc and parsed.netloc.lower() != "localhost":
            return ""
        p = unquote(parsed.path)
        if len(p) >= 3 and p[0] == "/" and p[2] == ":":
            p = p[1:]
        s = p
    if is_remote_or_device_path(s):
        return ""
    try:
        return os.path.normpath(s)
    except Exception:
        return ""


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


def trusted_global_roots() -> list[Path]:
    roots: list[Path] = []
    candidates = [
        HOME / ".gemini",
        HOME / ".codex",
        HOME / ".claude",
        HOME / ".agents",
    ]
    for env_key in ("CODEX_HOME", "CLAUDE_CONFIG_DIR"):
        env_val = os.environ.get(env_key, "").strip()
        if env_val:
            ep = Path(env_val).expanduser()
            if ep.is_absolute() and not is_remote_or_device_path(str(ep)) and not has_reparse_chain(ep, stop_at=HOME):
                candidates.append(ep)
    for c in candidates:
        try:
            if c.exists() and not is_remote_or_device_path(str(c)) and not has_reparse_chain(c, stop_at=HOME):
                roots.append(c.resolve())
        except Exception:
            pass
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


def is_reparse_or_symlink(path: Path) -> bool:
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


def read_bounded_bytes(path: Path, max_bytes: int) -> bytes:
    try:
        if is_remote_or_device_path(str(path)) or has_reparse_chain(path, stop_at=HOME):
            return b""
        with path.open("rb") as f:
            return f.read(max_bytes)
    except Exception:
        return b""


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
def platform_state_lock(platform: str, timeout_sec: float = 0.45):
    """Short-lived exclusive file lock; never steals a live holder's lock or unlinks another owner's file."""
    lock_p = lock_file_for(platform)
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


def extract_strings(obj, out: list[str], depth: int = 0) -> None:
    if depth > 6 or obj is None or len(out) >= 120:
        return
    if isinstance(obj, str):
        if 2 <= len(obj) <= 1024:
            out.append(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            extract_strings(v, out, depth + 1)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            extract_strings(v, out, depth + 1)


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
    """Python 3.10 fallback for top-level TOML string fields (supports multiline and \\uXXXX escapes)."""
    pat_mlb = re.compile(rf'(?ms)^\s*{re.escape(key)}\s*=\s*"""(.*?)"""')
    m = pat_mlb.search(raw_text)
    if m:
        body = m.group(1)
        if body.startswith("\r\n"):
            body = body[2:]
        elif body.startswith("\n"):
            body = body[1:]
        return _unescape_toml_basic(body).strip()

    pat_mll = re.compile(rf"(?ms)^\s*{re.escape(key)}\s*=\s*'''(.*?)'''")
    m = pat_mll.search(raw_text)
    if m:
        body = m.group(1)
        if body.startswith("\r\n"):
            body = body[2:]
        elif body.startswith("\n"):
            body = body[1:]
        return body.strip()

    pat_sb = re.compile(rf'(?m)^\s*{re.escape(key)}\s*=\s*"((?:[^"\\\r\n]|\\.)*)"')
    m = pat_sb.search(raw_text)
    if m:
        return _unescape_toml_basic(m.group(1)).strip()

    pat_sl = re.compile(rf"(?m)^\s*{re.escape(key)}\s*=\s*'([^'\r\n]*)'")
    m = pat_sl.search(raw_text)
    if m:
        return m.group(1).strip()
    return ""


def parse_md_name(resolved_path: Path) -> str:
    try:
        raw_bytes = read_bounded_bytes(resolved_path, 32768)
        if raw_bytes:
            head = raw_bytes.decode("utf-8", errors="ignore")
            if resolved_path.suffix.lower() == ".toml":
                if tomllib is not None:
                    data = tomllib.loads(head)
                    tname = str(data.get("name") or "").strip()
                    if tname:
                        return tname
                else:
                    tname = parse_toml_field_fallback(head, "name")
                    if tname:
                        return tname
                return resolved_path.stem
            m = re.search(r"(?m)^\s*name\s*:\s*['\"]?([^'\"\r\n]+)['\"]?\s*$", head)
            if m:
                return m.group(1).strip()
    except Exception:
        pass
    stem = resolved_path.stem
    if stem.lower() in ("skill", "agent"):
        parent = resolved_path.parent.name
        if parent.lower() in ("skills", "agents") and resolved_path.parent.parent.name:
            return resolved_path.parent.parent.name
        return parent or stem
    return stem


def _safe_ts(val: object) -> float:
    try:
        f = float(val)  # type: ignore[arg-type]
        return f if math.isfinite(f) else 0.0
    except Exception:
        return 0.0


def _trim_bucket(bucket: dict, limit: int = 80) -> dict:
    clean_items: list[tuple[float, str, dict]] = []
    for k, v in bucket.items():
        if isinstance(v, dict):
            sk = str(k)[:160]
            clean_items.append((_safe_ts(v.get("ts", 0.0)), sk, v))
    if len(clean_items) > limit:
        clean_items.sort(key=lambda item: item[0])
        clean_items = clean_items[-limit:]
    return {sk: val for _ts, sk, val in clean_items}


def atomic_write_json(target: Path, payload: dict) -> bool:
    if has_reparse_chain(BASE_DIR, stop_at=HOME):
        return False
    BASE_DIR.mkdir(parents=True, exist_ok=True)
    if target.exists() and has_reparse_chain(target, stop_at=HOME):
        return False
    data = json.dumps(payload, ensure_ascii=False, indent=2, allow_nan=False)
    if len(data.encode("utf-8")) > MAX_STATE_BYTES - 1024:
        return False
    fd, tmp_path = tempfile.mkstemp(prefix=target.stem + "_", suffix=".tmp", dir=str(BASE_DIR))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        for _ in range(5):
            try:
                os.replace(tmp_path, target)
                return True
            except PermissionError:
                time.sleep(0.02)
        return False
    except Exception:
        return False
    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except Exception:
                pass


def default_state(platform: str) -> dict:
    return {
        "platform": platform,
        "running": False,
        "conversation_id": "",
        "transcript_path": "",
        "workspace": "",
        "project_name": "",
        "model": "",
        "turn_id": 0,
        "updated_at": 0.0,
        "active_skills": {},
        "active_agents": {},
        "active_protocols": {},
        "last_event": "",
    }


def load_state(platform: str) -> dict:
    st = default_state(platform)
    sf = state_file_for(platform)
    try:
        if not has_reparse_chain(BASE_DIR, stop_at=HOME) and not has_reparse_chain(sf, stop_at=HOME) and sf.is_file():
            raw = read_bounded_bytes(sf, MAX_STATE_BYTES)
            if raw:
                data = json.loads(raw.decode("utf-8", errors="ignore"))
                if isinstance(data, dict):
                    for k in ALLOWED_STATE_KEYS:
                        if k in data:
                            st[k] = data[k]
    except Exception:
        pass
    for dict_key in ("active_skills", "active_agents", "active_protocols"):
        if not isinstance(st.get(dict_key), dict):
            st[dict_key] = {}
    return st


def save_state(platform: str, state: dict, touch_last_active: bool = False) -> None:
    clean = {k: state[k] for k in ALLOWED_STATE_KEYS if k in state}
    for bkey in ("active_skills", "active_agents", "active_protocols"):
        if isinstance(clean.get(bkey), dict):
            clean[bkey] = _trim_bucket(clean[bkey], limit=80)
    # Guarantee written state never exceeds load_state's MAX_STATE_BYTES ceiling
    for cap in (40, 15, 5, 0):
        encoded_len = len(json.dumps(clean, ensure_ascii=False, indent=2, allow_nan=False).encode("utf-8"))
        if encoded_len <= MAX_STATE_BYTES - 2048:
            break
        for bkey in ("active_skills", "active_agents", "active_protocols"):
            if isinstance(clean.get(bkey), dict):
                clean[bkey] = _trim_bucket(clean[bkey], limit=cap)
    if atomic_write_json(state_file_for(platform), clean) and touch_last_active:
        atomic_write_json(
            LAST_ACTIVE_FILE,
            {
                "platform": platform,
                "ts": _safe_ts(clean.get("updated_at", time.time())),
                "turn_id": clean.get("turn_id", 0) if isinstance(clean.get("turn_id"), int) else 0,
            },
        )


def is_custom_agent_file(low_path: str) -> bool:
    norm = low_path.lower().replace("/", "\\")
    if not (norm.endswith(".md") or norm.endswith(".toml")):
        return False
    base = norm.rsplit("\\", 1)[-1]
    if base in (
        "agents.md", "agents.override.md", "gemini.md",
        "claude.md", "claude.local.md", "readme.md", "skill.md", "config.toml",
    ):
        return False
    return "\\agents\\" in norm


def _is_plausible_codex_skill_token(token: str) -> bool:
    """Rejects currency amounts ($250) and ALL-CAPS environment variables ($HOME, $PATH)."""
    if not token or not token[0].isalpha():
        return False
    if token.isupper() and any(ch.isalpha() for ch in token):
        return False
    return True


def record_subagent_entry(state: dict, spec: dict, now: float) -> None:
    type_name = (
        spec.get("agent_type")
        or spec.get("subagent_type")
        or spec.get("TypeName")
        or spec.get("typeName")
        or spec.get("task_name")
        or spec.get("Name")
        or spec.get("name")
        or ""
    )
    if not type_name:
        return
    role = (
        spec.get("Role")
        or spec.get("role")
        or spec.get("task_name")
        or type_name
    )
    desc = str(spec.get("Description") or spec.get("description") or "").strip()
    t_clean = str(type_name).strip()[:160]
    if not t_clean:
        return
    key = t_clean.lower()
    prev = state["active_agents"].get(key)
    prev_desc = str(prev.get("desc", "")) if isinstance(prev, dict) else ""
    entry: dict = {
        "type": t_clean,
        "role": str(role).strip()[:60],
        "desc": (desc or prev_desc)[:260],
        "status": "active",
        "ts": now,
    }
    if isinstance(prev, dict) and isinstance(prev.get("ids"), list):
        entry["ids"] = list(prev["ids"])[-16:]
    if isinstance(prev, dict) and prev.get("lifecycle"):
        entry["lifecycle"] = True
    state["active_agents"][key] = entry


def detect_tool_activity(
    state: dict,
    tool_name: str,
    tool_args: dict,
    now: float,
    event_name: str = "",
) -> None:
    strings: list[str] = []
    extract_strings(tool_args, strings)

    tname = tool_name.lower()
    is_write = any(k in tname for k in ("write", "edit", "replace", "create", "update"))
    ws = str(state.get("workspace") or "")
    ws_root: Path | None = None
    if ws and not is_remote_or_device_path(ws):
        try:
            wp = Path(ws)
            if wp.is_absolute() and not has_reparse_chain(wp, stop_at=HOME) and wp.is_dir():
                ws_root = wp.resolve()
        except Exception:
            ws_root = None

    allowed_skill_agent_roots = list(trusted_global_roots())
    if ws_root is not None:
        allowed_skill_agent_roots.insert(0, ws_root)

    for s in strings:
        if "\n" in s or "\r" in s:
            continue
        norm = normalize_path(s)
        if not norm:
            continue
        if not os.path.isabs(norm) and ws_root is not None:
            norm = normalize_path(os.path.join(str(ws_root), norm))
            if not norm:
                continue
        low = norm.lower()
        base = os.path.basename(low)

        if base == "skill.md" or low.endswith("\\skill.md") or low.endswith("/skill.md"):
            resolved_sk = resolve_within_roots(norm, allowed_skill_agent_roots)
            if resolved_sk is not None:
                skill_name = parse_md_name(resolved_sk)[:160]
                if skill_name:
                    state["active_skills"][skill_name] = {
                        "status": "active",
                        "path": str(resolved_sk)[:1024],
                        "ts": now,
                    }
            continue

        if is_custom_agent_file(low):
            resolved_ag = resolve_within_roots(norm, allowed_skill_agent_roots)
            if resolved_ag is not None:
                agent_name = parse_md_name(resolved_ag)[:160]
                if agent_name:
                    key = agent_name.lower()
                    existing = state["active_agents"].get(key)
                    ex_dict = existing if isinstance(existing, dict) else {}
                    next_status = "recent" if (event_name == "PostToolUse" and ex_dict.get("status") == "recent") else "active"
                    ag_entry: dict = {
                        "type": agent_name,
                        "role": str(ex_dict.get("role") or ("defined" if is_write else "loaded"))[:60],
                        "desc": str(ex_dict.get("desc", ""))[:260],
                        "status": next_status,
                        "ts": now,
                    }
                    if isinstance(ex_dict.get("ids"), list):
                        ag_entry["ids"] = list(ex_dict["ids"])[-16:]
                    if ex_dict.get("lifecycle"):
                        ag_entry["lifecycle"] = True
                    state["active_agents"][key] = ag_entry
            continue

        if low.endswith(".md") and not base.startswith("readme.") and base not in SKIP_MD_BASES and ws_root is not None:
            resolved_md = resolve_within_roots(norm, [ws_root])
            if resolved_md is not None:
                try:
                    rel = resolved_md.relative_to(ws_root).as_posix()[:512]
                except Exception:
                    continue
                action = "updated" if is_write else "read"
                state["active_protocols"][rel.lower()] = {
                    "rel": rel,
                    "name": resolved_md.name[:160],
                    "action": action,
                    "status": "active",
                    "path": str(resolved_md)[:1024],
                    "ts": now,
                }

    if tname in ("skill", "use_skill", "invoke_skill") and isinstance(tool_args, dict):
        sk = str(
            tool_args.get("skill")
            or tool_args.get("name")
            or tool_args.get("skill_name")
            or ""
        ).strip().lstrip("/$")[:160]
        if sk:
            state["active_skills"][sk] = {
                "status": "active",
                "path": sk,
                "ts": now,
            }

    if isinstance(tool_args, dict) and event_name != "PostToolUse":
        sub_arr = tool_args.get("Subagents") or tool_args.get("subagents")
        if isinstance(sub_arr, list):
            for item in sub_arr:
                if isinstance(item, dict):
                    record_subagent_entry(state, item, now)
        tool = re.split(r"[.:/]|__", tname)[-1]
        if tool in ("agent", "task", "subagent", "spawn_agent", "spawn_subagent", "run_agent", "run_subagent"):
            record_subagent_entry(state, tool_args, now)


def process_event(platform: str, payload: dict) -> dict:
    now = time.time()
    plat = safe_platform_name(platform)
    event = str(
        payload.get("hookEventName")
        or payload.get("hook_event_name")
        or ""
    ).strip()

    with platform_state_lock(plat) as locked:
        if not locked:
            if plat == "antigravity" and event in ("PreToolUse", "Stop"):
                return {"decision": "allow"}
            return {}
        state = load_state(plat)

        conv_id = str(payload.get("conversationId") or payload.get("session_id") or "").strip()[:160]
        cur_cid = str(state.get("conversation_id") or "").strip()
        if conv_id and cur_cid and conv_id != cur_cid and event in ("Stop", "SubagentStop") and state.get("running"):
            # Do not let a delayed closing event from an older conversation overwrite a newer active conversation.
            if plat == "antigravity" and event == "Stop":
                return {"decision": "allow"}
            return {}

        state["platform"] = plat
        state["updated_at"] = now

        if conv_id:
            if cur_cid != conv_id:
                state["active_skills"] = {}
                state["active_agents"] = {}
                state["active_protocols"] = {}
                state["transcript_path"] = ""
                state["model"] = ""
                state["workspace"] = ""
                state["project_name"] = ""
            state["conversation_id"] = conv_id

        tr_raw = str(payload.get("transcript_path") or payload.get("transcriptPath") or "").strip()
        if tr_raw:
            norm_tr = normalize_path(tr_raw)
            if norm_tr:
                state["transcript_path"] = norm_tr

        ws_paths = payload.get("workspacePaths")
        ws = ""
        if isinstance(ws_paths, list) and ws_paths:
            ws = normalize_path(str(ws_paths[0]))
        elif payload.get("cwd"):
            ws = normalize_path(str(payload.get("cwd")))
        elif plat == "claude" and os.environ.get("CLAUDE_PROJECT_DIR"):
            ws = normalize_path(os.environ["CLAUDE_PROJECT_DIR"])

        if ws:
            if state.get("workspace") and os.path.normcase(str(state["workspace"])) != os.path.normcase(ws):
                state["active_skills"] = {}
                state["active_agents"] = {}
                state["active_protocols"] = {}
            state["workspace"] = ws
            state["project_name"] = (Path(ws).name or ws)[:160]

        model = str(payload.get("modelName") or payload.get("model") or "").strip()[:160]
        if model and model != "auto":
            state["model"] = model

        if event == "SessionStart":
            state["running"] = False
            state["active_skills"] = {}
            state["active_agents"] = {}
            state["active_protocols"] = {}
            state["last_event"] = "SessionStart"
            save_state(plat, state, touch_last_active=True)
            return {}

        if event in ("PreInvocation", "UserPromptSubmit"):
            is_truncated = bool(payload.get("_truncated"))
            has_inv = "invocationNum" in payload
            raw_inv = payload.get("invocationNum", 0)
            try:
                inv_num = int(raw_inv)
            except Exception:
                inv_num = 0
            state["running"] = True
            if event == "UserPromptSubmit":
                is_new_turn = True
            elif is_truncated and not has_inv:
                is_new_turn = False
            else:
                is_new_turn = inv_num == 0
            if is_new_turn:
                try:
                    prev_turn = int(state.get("turn_id", 0))
                except Exception:
                    prev_turn = 0
                state["turn_id"] = prev_turn + 1
                state["active_skills"] = {
                    k: v
                    for k, v in state.get("active_skills", {}).items()
                    if isinstance(v, dict) and v.get("status") == "active" and (now - _safe_ts(v.get("ts", 0))) < 10
                }
                state["active_agents"] = {
                    k: v
                    for k, v in state.get("active_agents", {}).items()
                    if isinstance(v, dict) and v.get("status") == "active" and (now - _safe_ts(v.get("ts", 0))) < 120
                }
                state["active_protocols"] = {}

                prompt_txt = str(
                    payload.get("prompt")
                    or payload.get("user_prompt")
                    or payload.get("lastUserInput")
                    or ""
                )
                if prompt_txt:
                    if plat == "codex":
                        for m in re.findall(r"(?:^|\s)\$([a-zA-Z0-9][a-zA-Z0-9_-]{1,50})\b", prompt_txt):
                            if _is_plausible_codex_skill_token(m):
                                state["active_skills"][m] = {
                                    "status": "active",
                                    "path": m,
                                    "source": "prompt",
                                    "ts": now,
                                }
                    elif plat == "claude":
                        m_slash = re.match(r"^\s*/([a-zA-Z0-9][a-zA-Z0-9_:-]{1,50})\b", prompt_txt)
                        if m_slash:
                            sk = m_slash.group(1)
                            if sk.lower() not in (
                                "help", "clear", "compact", "exit", "hooks",
                                "agents", "config", "model", "status", "cost",
                            ):
                                state["active_skills"][sk] = {"status": "active", "path": sk, "ts": now}
            state["last_event"] = f"{event}:{inv_num}" if (event != "PreInvocation" or has_inv or not is_truncated) else f"{event}:truncated"
            save_state(plat, state, touch_last_active=is_new_turn)
            return {}

        if event in ("PreToolUse", "PostToolUse"):
            state["running"] = True
            tc_raw = payload.get("toolCall")
            tool_call = tc_raw if isinstance(tc_raw, dict) else {}
            tool_name = str(tool_call.get("name") or payload.get("tool_name") or "").strip()
            ta_raw = tool_call.get("args") if isinstance(tool_call.get("args"), dict) else payload.get("tool_input")
            tool_args = ta_raw if isinstance(ta_raw, dict) else {}
            detect_tool_activity(state, tool_name, tool_args, now, event_name=event)
            state["last_event"] = f"{event}:{tool_name}"[:160]
            save_state(plat, state, touch_last_active=False)
            if event == "PreToolUse" and plat == "antigravity":
                return {"decision": "allow"}
            return {}

        if event == "Stop":
            if payload.get("_truncated") and "fullyIdle" not in payload and plat == "antigravity":
                still_busy = bool(state.get("running"))
            else:
                still_busy = payload.get("fullyIdle") is False
            state["running"] = still_busy
            if not still_busy:
                for bucket in ("active_skills", "active_agents", "active_protocols"):
                    for item in state.get(bucket, {}).values():
                        if isinstance(item, dict) and item.get("status") == "active":
                            item["status"] = "recent"
            state["last_event"] = "Stop:busy" if still_busy else "Stop"
            save_state(plat, state, touch_last_active=False)
            if plat == "antigravity":
                return {"decision": "allow"}
            return {}

        if event == "SubagentStart":
            state["running"] = True
            agent_type = str(
                payload.get("agent_type")
                or payload.get("subagentType")
                or payload.get("agentType")
                or payload.get("subagent_type")
                or payload.get("type")
                or "subagent"
            ).strip()[:160]
            role = str(payload.get("role") or payload.get("agent_id") or agent_type).strip()[:60]
            ag_id = str(payload.get("agent_id") or "").strip()[:120]
            key = agent_type.lower()
            prev = state["active_agents"].get(key)
            active_ids = list(prev.get("ids", [])) if isinstance(prev, dict) and isinstance(prev.get("ids"), list) else []
            if ag_id and ag_id not in active_ids:
                active_ids.append(ag_id)
            state["active_agents"][key] = {
                "type": agent_type,
                "role": role,
                "status": "active",
                "ids": active_ids[-16:],
                "lifecycle": True,
                "ts": now,
            }
            state["last_event"] = f"SubagentStart:{agent_type}"[:160]
            save_state(plat, state, touch_last_active=False)
            return {}

        if event == "SubagentStop":
            agent_type = str(
                payload.get("agent_type")
                or payload.get("subagentType")
                or payload.get("agentType")
                or payload.get("subagent_type")
                or payload.get("type")
                or ""
            ).strip().lower()
            ag_id = str(payload.get("agent_id") or "").strip()
            target_keys = [agent_type] if agent_type else list(state.get("active_agents", {}).keys())
            for k in target_keys:
                entry = state.get("active_agents", {}).get(k)
                if not isinstance(entry, dict):
                    continue
                entry["lifecycle"] = True
                ids = list(entry.get("ids", [])) if isinstance(entry.get("ids"), list) else []
                if ag_id and ag_id in ids:
                    ids.remove(ag_id)
                    entry["ids"] = ids
                    if not ids:
                        entry["status"] = "recent"
                    entry["ts"] = now
                elif k == agent_type and not ids:
                    entry["status"] = "recent"
                    entry["ts"] = now
            state["last_event"] = f"SubagentStop:{agent_type or ag_id}"
            save_state(plat, state, touch_last_active=False)
            return {}

        save_state(plat, state, touch_last_active=False)
        return {}


_EVENT_RE = re.compile(r'"(?:hookEventName|hook_event_name)"\s*:\s*"([^"\\]{1,64})"')


def salvage_truncated_payload(raw_head: str, raw_tail: str) -> dict:
    """Salvages top-level metadata fields when stdin exceeds 512 KB without matching body prose."""
    combined = raw_head[:8192] + "\n" + raw_tail[-4096:]
    salvaged: dict = {"_truncated": True}
    m_ev = _EVENT_RE.search(combined)
    if m_ev:
        salvaged["hookEventName"] = m_ev.group(1)
    m_cid = re.search(r'"(?:conversationId|session_id)"\s*:\s*"([^"\\]{1,128})"', combined)
    if m_cid:
        salvaged["conversationId"] = m_cid.group(1)
    m_idle = re.search(r'(?:^|[{,\s])"fullyIdle"\s*:\s*(true|false)\b', combined)
    if m_idle:
        salvaged["fullyIdle"] = m_idle.group(1) == "true"
    m_inv = re.search(r'(?:^|[{,\s])"invocationNum"\s*:\s*(\d+)\b', combined)
    if m_inv:
        try:
            salvaged["invocationNum"] = int(m_inv.group(1))
        except Exception:
            pass
    m_tr = re.search(r'"(?:transcript_path|transcriptPath)"\s*:\s*"((?:[^"\\]|\\.){1,512})"', combined)
    if m_tr:
        try:
            salvaged["transcript_path"] = json.loads(f'"{m_tr.group(1)}"')
        except Exception:
            pass
    m_cwd = re.search(r'"cwd"\s*:\s*"((?:[^"\\]|\\.){1,512})"', combined)
    if m_cwd:
        try:
            salvaged["cwd"] = json.loads(f'"{m_cwd.group(1)}"')
        except Exception:
            pass
    m_ws = re.search(r'"workspacePaths"\s*:\s*\[\s*"((?:[^"\\]|\\.){1,512})"', combined)
    if m_ws:
        try:
            salvaged["workspacePaths"] = [json.loads(f'"{m_ws.group(1)}"')]
        except Exception:
            pass
    return salvaged


def parse_cli_platform(argv: list[str]) -> str:
    """Never calls sys.exit(2) (exit 2 means blocking deny in Claude Code hooks)."""
    for idx, arg in enumerate(argv):
        if arg == "--platform" and idx + 1 < len(argv):
            return safe_platform_name(argv[idx + 1])
        if arg.startswith("--platform="):
            return safe_platform_name(arg.split("=", 1)[1])
    return "antigravity"


def main() -> int:
    plat = parse_cli_platform(sys.argv[1:])

    payload: dict = {}
    raw_head = ""
    raw_tail = ""
    has_valid_json = False
    try:
        max_keep = 524288
        head_bytes = sys.stdin.buffer.read(max_keep)
        tail_buf = b""
        if len(head_bytes) == max_keep:
            drained = 0
            while drained < 33554432:
                more = sys.stdin.buffer.read(65536)
                if not more:
                    break
                drained += len(more)
                tail_buf = (tail_buf + more)[-8192:]
        raw_head = head_bytes.decode("utf-8", errors="ignore").strip()
        raw_tail = tail_buf.decode("utf-8", errors="ignore") if tail_buf else ""
        if raw_head and not tail_buf:
            parsed = json.loads(raw_head)
            if isinstance(parsed, dict):
                payload = parsed
                has_valid_json = True
        elif raw_head:
            payload = salvage_truncated_payload(raw_head, raw_tail)
    except Exception:
        if raw_head:
            payload = salvage_truncated_payload(raw_head, raw_tail)
        else:
            payload = {}

    ev_name = str(payload.get("hookEventName") or payload.get("hook_event_name") or "").strip()
    if not ev_name and not has_valid_json:
        m_ev = _EVENT_RE.search(raw_head[:8192]) or _EVENT_RE.search(raw_tail[-4096:])
        if m_ev:
            ev_name = m_ev.group(1)

    out: dict = {}
    try:
        if payload:
            out = process_event(plat, payload)
    except Exception:
        out = {}

    if plat == "antigravity" and ev_name in ("PreToolUse", "Stop") and "decision" not in out:
        out = {"decision": "allow"}

    try:
        sys.stdout.write(json.dumps(out, ensure_ascii=True))
        sys.stdout.flush()
    except Exception:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
