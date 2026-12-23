#!/usr/bin/env python3
"""
AI Monitor / AI Izleme - Cross-Platform Uninstaller (v1.0)
Surgically removes ONLY AI Monitor's hook handlers, verified launchers, and owned
app files without disturbing sibling commands, unrelated hooks, or unknown user files.

- Rejects symlink/junction/reparse roots, colliding config roots, non-finite JSON, and >2 MiB outputs.
- Tracks custom registered hook paths via .registered_hooks.json and keeps observer scripts alive
  if any remaining hook configuration still references them.
- Strict per-directory owned file lists (no generic .pyc sweep, no cross-directory filename confusion).
"""

from __future__ import annotations

import argparse
from datetime import datetime
import hashlib
import json
import locale
import math
import ntpath
import os
from pathlib import Path, PurePosixPath
import plistlib
import posixpath
import re
import shlex
import socket
import stat
import struct
import sys
import tempfile
import time

APP_DIR_NAME = ".ai-monitor"
LEGACY_DIR_NAME = ".ai-izleme"
ALL_PLATFORMS = ("antigravity", "codex", "claude")
CORE_FILES = ("ai_monitor.pyw", "hook_observer.py")
MAX_CONFIG_BYTES = 2 * 1024 * 1024
IPC_TOKEN_FILE = ".ipc_token"
HOOK_REGISTRY_FILE = ".registered_hooks.json"
INSTALLATION_FILE = ".installation.json"
LAUNCHER_HASHES_FILE = ".launcher_hashes.json"

LNK_MAGIC_20 = (
    b"\x4c\x00\x00\x00"
    b"\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"
)

OWNED_MODERN_RUNTIME = {
    *CORE_FILES,
    INSTALLATION_FILE,
    "last_active.json",
    "state_antigravity.json",
    "state_codex.json",
    "state_claude.json",
    ".lock_antigravity",
    ".lock_codex",
    ".lock_claude",
    IPC_TOKEN_FILE,
    HOOK_REGISTRY_FILE,
    LAUNCHER_HASHES_FILE,
}
OWNED_MODERN_USER_DATA = {
    "settings.json",
    "local_descriptions.json",
    "skill_hashes.json",
}

OWNED_LEGACY_RUNTIME = {
    "ai_izleme.pyw",
    "hook_izleyici.py",
    "son_aktif.json",
    "durum_antigravity.json",
    "durum_codex.json",
    "durum_claude.json",
}
OWNED_LEGACY_USER_DATA = {
    "ayarlar.json",
    "yerel_aciklamalar.json",
}


def parse_wake_port() -> int:
    try:
        raw = os.environ.get("AI_MONITOR_WAKE_PORT") or os.environ.get("AI_IZLEME_WAKE_PORT") or "47831"
        p = int(raw)
        return p if 1024 <= p <= 65535 else 47831
    except Exception:
        return 47831


WAKE_PORT = parse_wake_port()

MESSAGES: dict[str, dict[str, str]] = {
    "en": {
        "banner": "AI Monitor (v1.0) - Cross-Platform Uninstaller",
        "dry_run_note": "[DRY RUN] Preview mode: no files, hooks, or launchers will be modified.",
        "dry_plan_hook": "[DRY RUN] Would remove AI Monitor hook handler from: {path}",
        "dry_plan_launcher": "[DRY RUN] Would remove verified launcher: {path}",
        "dry_plan_file": "[DRY RUN] Would remove owned files in: {path}",
        "invalid_plat": "Error: Unknown platform(s) in --platforms: {bad}. Valid choices: antigravity, codex, claude.",
        "install_conflict": "Existing file is modified or unverified. No files changed. Check {path}",
        "record_error": "Could not save the installation record. Kept both scripts and preferences. Some hooks may already have been removed. Check {path}",
        "unsafe_path": "Error: Refusing unsafe, colliding, or redirected (symlink/junction) path: {path}",
        "confirm": "Remove AI Monitor hooks, launchers, and owned app files? [y/N]: ",
        "cancelled": "Uninstall cancelled. Nothing was changed.",
        "backup_created": "Backup saved: {path}",
        "hook_cleaned": "Removed AI Monitor hook handler from: {path}",
        "hook_error": "Error: Could not safely clean hooks in {path} ({reason}). Kept hook_observer.py intact so your AI tool does not break.",
        "observer_kept_active": "Note: Kept {script} intact because an uncleaned hook config still references it ({cfg}).",
        "launcher_removed": "Removed verified launcher: {path}",
        "launcher_foreign": "Kept customized or unverified launcher: {path}",
        "files_removed": "Removed owned app files from: {path}",
        "dir_removed": "Removed empty folder: {path}",
        "dir_kept_unknown": "Left folder in place because non-app or active files remain inside: {path}",
        "kept_data": "Kept personal preferences/descriptions in: {path}",
        "stopped_app": "Closed running AI Monitor window.",
        "done": "Uninstall complete. Unrelated hooks, settings, and user files were left untouched.",
        "done_dry": "[DRY RUN] Preview complete. Run without --dry-run to apply.",
    },
    "tr": {
        "banner": "AI İzleme (v1.0) - Çapraz Platform Kaldırma Aracı",
        "dry_run_note": "[DENEME MODU] Önizleme: hiçbir dosya, kanca veya kısayol silinmeyecek.",
        "dry_plan_hook": "[DENEME] Şu dosyadan yalnızca AI İzleme kancası çıkarılacak: {path}",
        "dry_plan_launcher": "[DENEME] Doğrulanmış kısayol silinecek: {path}",
        "dry_plan_file": "[DENEME] Uygulamaya ait dosyalar temizlenecek: {path}",
        "invalid_plat": "Hata: --platforms içinde geçersiz ad: {bad}. Geçerli değerler: antigravity, codex, claude.",
        "install_conflict": "Değiştirilmiş veya doğrulanamayan dosya nedeniyle işlem durdu. Hiçbir değişiklik yapılmadı. Dosya: {path}",
        "record_error": "Kurulum kaydı yazılamadı. Her iki betik ve ayarlar korundu. Bazı kancalar kaldırılmış olabilir. Lütfen şu yolu kontrol edin: {path}",
        "unsafe_path": "Hata: Çakışan veya yönlendirilmiş (symlink/junction) güvensiz yol reddedildi: {path}",
        "confirm": "AI İzleme kancaları, kısayolları ve uygulama dosyaları kaldırılsın mı? [e/H]: ",
        "cancelled": "Kaldırma iptal edildi. Hiçbir değişiklik yapılmadı.",
        "backup_created": "Yedek oluşturuldu: {path}",
        "hook_cleaned": "AI İzleme kancası temizlendi: {path}",
        "hook_error": "Hata: {path} içindeki kanca güvenle temizlenemedi ({reason}). Yapay zekâ aracınız bozulmasın diye hook_observer.py silinmedi.",
        "observer_kept_active": "Not: {cfg} hâlâ bu betiğe bağlı olduğu için {script} silinmedi.",
        "launcher_removed": "Doğrulanmış kısayol / başlatıcı silindi: {path}",
        "launcher_foreign": "Özelleştirilmiş veya doğrulanamayan başlatıcı korundu: {path}",
        "files_removed": "Uygulamaya ait dosyalar kaldırıldı: {path}",
        "dir_removed": "Boş klasör kaldırıldı: {path}",
        "dir_kept_unknown": "İçinde korunması gereken veya yabancı dosyalar bulunduğu için klasöre dokunulmadı: {path}",
        "kept_data": "Kişisel tercih ve açıklamalarınız korundu: {path}",
        "stopped_app": "Açık olan AI İzleme penceresi kapatıldı.",
        "done": "Kaldırma tamamlandı. Diğer kancalarınıza, ayarlarınıza ve kullanıcı dosyalarınıza dokunulmadı.",
        "done_dry": "[DENEME] Önizleme tamamlandı. Uygulamak için --dry-run olmadan çalıştırın.",
    },
    "fa": {
        "banner": "پایش AI (v1.0) - حذف‌کننده چندسکویی",
        "dry_run_note": "[حالت آزمایشی] پیش‌نمایش: هیچ فایل، هوک یا میانبری حذف نخواهد شد.",
        "dry_plan_hook": "[آزمایشی] هوک پایش AI از این فایل حذف خواهد شد: {path}",
        "dry_plan_launcher": "[آزمایشی] میانبر تاییدشده حذف خواهد شد: {path}",
        "dry_plan_file": "[آزمایشی] فایل‌های متعلق به برنامه در این پوشه پاک خواهند شد: {path}",
        "invalid_plat": "خطا: نام نامعتبر در --platforms: {bad}.",
        "install_conflict": "به دلیل وجود فایل تغییر یافته یا تأییدنشده عملیات متوقف شد. هیچ فایلی تغییر نکرد. مسیر: {path}",
        "record_error": "ذخیرهٔ سابقهٔ نصب ممکن نشد. هر دو اسکریپت و تنظیمات حفظ شدند. ممکن است برخی قلاب‌ها حذف شده باشند. مسیر را بررسی کنید: {path}",
        "unsafe_path": "خطا: مسیر ناامن، متداخل یا پیوندشده رد شد: {path}",
        "confirm": "فایل‌ها، میانبرها و هوک‌های پایش AI حذف شوند؟ [y/N]: ",
        "cancelled": "حذف لغو شد. هیچ تغییری اعمال نشد.",
        "backup_created": "نسخه پشتیبان ذخیره شد: {path}",
        "hook_cleaned": "هوک پایش AI حذف شد از: {path}",
        "hook_error": "خطا: پاک‌سازی ایمن هوک در {path} ممکن نشد ({reason}). فایل hook_observer.py حفظ شد.",
        "observer_kept_active": "توجه: به دلیل اتصال باقی‌مانده در {cfg}، فایل {script} حفظ شد.",
        "launcher_removed": "میانبر تاییدشده حذف شد: {path}",
        "launcher_foreign": "میانبر سفارشی یا تأییدنشده حفظ شد: {path}",
        "files_removed": "فایل‌های برنامه حذف شدند از: {path}",
        "dir_removed": "پوشه خالی حذف شد: {path}",
        "dir_kept_unknown": "به دلیل وجود فایل‌های دیگر، پوشه حفظ شد: {path}",
        "kept_data": "تنظیمات شخصی حفظ شدند در: {path}",
        "stopped_app": "پنجره فعال پایش AI بسته شد.",
        "done": "حذف کامل شد. سایر تنظیمات، هوک‌ها و فایل‌های شما دست‌نخورده باقی ماندند.",
        "done_dry": "[آزمایشی] پیش‌نمایش کامل شد.",
    },
    "ja": {
        "banner": "AI モニター (v1.0) - アンインストーラー",
        "dry_run_note": "[ドライラン] 事前確認モード: ファイル・フック・ランチャーは削除されません。",
        "dry_plan_hook": "[ドライラン] フック削除予定: {path}",
        "dry_plan_launcher": "[ドライラン] 確認済みランチャーの削除予定: {path}",
        "dry_plan_file": "[ドライラン] 本体ファイルの削除予定: {path}",
        "invalid_plat": "エラー: --platforms に無効な名前があります: {bad}。",
        "install_conflict": "変更済みまたは未確認のファイルがあります。何も変更せずに中止しました。対象: {path}",
        "record_error": "インストール記録を保存できませんでした。両方のスクリプトと設定は保持されました。一部のフックは削除済みの可能性があります。確認先: {path}",
        "unsafe_path": "エラー: 競合またはリンクされた安全でないパスを拒否しました: {path}",
        "confirm": "AI モニターのフック、ランチャー、本体ファイルを削除しますか？ [y/N]: ",
        "cancelled": "アンインストールを中止しました。変更はありません。",
        "backup_created": "バックアップを作成しました: {path}",
        "hook_cleaned": "AI モニターのフック項目を削除しました: {path}",
        "hook_error": "エラー: {path} のフックを安全に削除できませんでした ({reason})。hook_observer.py は保持されます。",
        "observer_kept_active": "補足: {cfg} がまだ参照しているため {script} を保持しました。",
        "launcher_removed": "ランチャーを削除しました: {path}",
        "launcher_foreign": "変更済みまたは未確認のランチャーを保持しました: {path}",
        "files_removed": "本体ファイルを削除しました: {path}",
        "dir_removed": "空フォルダを削除しました: {path}",
        "dir_kept_unknown": "他ファイルまたは参照中スクリプトが残っているためフォルダを保持しました: {path}",
        "kept_data": "個人設定ファイルを保持しました: {path}",
        "stopped_app": "起動中の AI モニターを終了しました。",
        "done": "アンインストールが完了しました。他のフックや設定は保持されています。",
        "done_dry": "[ドライラン] 事前確認が完了しました。",
    },
}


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
        if file_attrs & reparse_flag:
            return True
        return False
    except FileNotFoundError:
        return False
    except OSError:
        return True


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


def paths_overlap(a: Path, b: Path) -> bool:
    ra = a.resolve(strict=False)
    rb = b.resolve(strict=False)
    if os.path.normcase(str(ra)) == os.path.normcase(str(rb)):
        return True
    for child, parent in ((ra, rb), (rb, ra)):
        try:
            child.relative_to(parent)
            return True
        except ValueError:
            pass
    return False


def is_safe_dir_target(path: Path, home: Path) -> bool:
    s = str(path)
    if not path.is_absolute() or s.startswith(("\\\\", "//")):
        return False
    if path.exists() and not path.is_dir():
        return False
    return not has_reparse_chain(path, stop_at=home)


def resolve_validated_config_dir(env_name: str, default_path: Path, home: Path) -> tuple[bool, Path]:
    raw = os.environ.get(env_name, "").strip()
    p = Path(raw).expanduser() if raw else default_path
    return is_safe_dir_target(p, home), p


def read_bounded_bytes(path: Path, max_bytes: int) -> tuple[bool, bytes]:
    try:
        if is_reparse_or_symlink(path):
            return False, b""
        with path.open("rb") as f:
            chunk = f.read(max_bytes + 1)
        if len(chunk) > max_bytes:
            return False, b""
        return True, chunk
    except Exception:
        return False, b""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def detect_language() -> str:
    if sys.platform == "win32":
        try:
            import ctypes

            lcid = ctypes.windll.kernel32.GetUserDefaultUILanguage()
            primary = lcid & 0x3FF
            if primary == 0x1F:
                return "tr"
            if primary == 0x29:
                return "fa"
            if primary == 0x11:
                return "ja"
        except Exception:
            pass
    elif sys.platform == "darwin":
        try:
            gpref = Path.home() / "Library" / "Preferences" / ".GlobalPreferences.plist"
            if gpref.is_file():
                ok_b, raw_b = read_bounded_bytes(gpref, 131072)
                if ok_b and raw_b:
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
    for val in candidates:
        low = str(val).strip().lower()
        if low.startswith(("tr", "turkish")):
            return "tr"
        if low.startswith(("fa", "persian", "farsi")):
            return "fa"
        if low.startswith(("ja", "japanese")):
            return "ja"
    return "en"


def read_ipc_tokens(home: Path) -> list[str]:
    tokens: list[str] = []
    for dname in (APP_DIR_NAME, LEGACY_DIR_NAME):
        tf = home / dname / IPC_TOKEN_FILE
        if tf.is_file() and not is_reparse_or_symlink(tf):
            ok_b, raw = read_bounded_bytes(tf, 256)
            if ok_b and raw:
                tok = raw.decode("ascii", errors="ignore").strip()
                if len(tok) >= 16 and tok not in tokens:
                    tokens.append(tok)
    return tokens


def stop_running_instance(home: Path, port: int = WAKE_PORT) -> bool:
    msgs = [f"AI_MONITOR_QUIT:{tok}".encode("ascii") for tok in read_ipc_tokens(home)]
    if not msgs:
        return False

    stopped = False
    for msg in msgs:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.settimeout(0.4)
            sock.sendto(msg, ("127.0.0.1", port))
            reply, _ = sock.recvfrom(64)
            if reply in (b"AI_MONITOR_BYE", b"AI_IZLEME_BYE"):
                stopped = True
                break
        except Exception:
            pass
        finally:
            try:
                sock.close()
            except Exception:
                pass
    if stopped:
        time.sleep(0.35)
    return stopped


def get_windows_candidate_dirs(home: Path) -> tuple[list[Path], list[Path]]:
    appdata = Path(os.environ.get("APPDATA", str(home / "AppData" / "Roaming")))
    starts = [appdata / "Microsoft" / "Windows" / "Start Menu" / "Programs"]
    desks = [home / "Desktop"]
    if sys.platform == "win32":
        try:
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
            ) as key:
                for reg_name, bucket in (("Programs", starts), ("Desktop", desks)):
                    try:
                        raw_val, _ = winreg.QueryValueEx(key, reg_name)
                        if isinstance(raw_val, str) and raw_val.strip():
                            expanded = Path(os.path.expandvars(raw_val.strip()))
                            if (
                                expanded.is_absolute()
                                and not str(expanded).startswith(("\\\\", "//"))
                                and not is_reparse_or_symlink(expanded)
                                and expanded not in bucket
                            ):
                                bucket.append(expanded)
                    except Exception:
                        pass
        except Exception:
            pass
    return starts, desks


def get_linux_candidate_apps_dirs(home: Path) -> list[Path]:
    dirs = [home / ".local" / "share" / "applications"]
    xdg = os.environ.get("XDG_DATA_HOME", "").strip()
    if xdg:
        xp = Path(xdg).expanduser()
        if xp.is_absolute() and not str(xp).startswith(("\\\\", "//")) and not is_reparse_or_symlink(xp):
            cand = xp / "applications"
            if cand not in dirs:
                dirs.insert(0, cand)
    return dirs


def serialize_json_checked(data: dict) -> bytes:
    text = json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
    raw = text.encode("utf-8")
    if len(raw) > MAX_CONFIG_BYTES:
        raise ValueError(f"serialized JSON ({len(raw)} bytes) exceeds {MAX_CONFIG_BYTES}-byte safety limit")
    return raw


def atomic_write_bytes(target: Path, payload: bytes, expected_orig_bytes: bytes | None = None) -> None:
    if is_reparse_or_symlink(target) or is_reparse_or_symlink(target.parent):
        raise OSError(f"Refusing to write through symlink/junction: {target}")
    fd, tmp_path = tempfile.mkstemp(prefix=target.stem + "_", suffix=".tmp", dir=str(target.parent))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        last_err: OSError | None = None
        for _ in range(6):
            if expected_orig_bytes is not None:
                if not target.exists() or not target.is_file() or is_reparse_or_symlink(target):
                    raise OSError(f"Unsafe or missing target before replace: {target}")
                ok_cur, cur_bytes = read_bounded_bytes(target, MAX_CONFIG_BYTES + 65536)
                if not ok_cur or cur_bytes != expected_orig_bytes:
                    raise OSError(f"Concurrent external modification detected on {target}")
            try:
                os.replace(tmp_path, target)
                return
            except PermissionError as exc:
                last_err = exc
                time.sleep(0.03)
        if last_err is not None:
            raise last_err
        raise OSError(f"Could not replace {target}")
    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except Exception:
                pass


def atomic_write_json(target: Path, data: dict, expected_orig_bytes: bytes) -> None:
    payload = serialize_json_checked(data)
    atomic_write_bytes(target, payload, expected_orig_bytes=expected_orig_bytes)


def create_unique_backup(path: Path, src_bytes: bytes) -> Path:
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    for idx in range(100):
        suffix = f".bak-{stamp}" if idx == 0 else f".bak-{stamp}-{idx}"
        bak = path.with_name(f"{path.name}{suffix}")
        try:
            fd = os.open(str(bak), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(src_bytes)
                f.flush()
                os.fsync(f.fileno())
            ok_v, bak_bytes = read_bounded_bytes(bak, MAX_CONFIG_BYTES)
            if not ok_v or sha256_bytes(src_bytes) != sha256_bytes(bak_bytes):
                raise OSError(f"Backup verification mismatch: {bak}")
            return bak
        except FileExistsError:
            continue
    raise OSError(f"Could not create unique backup for {path}")


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key: {k}")
        out[k] = v
    return out


def _reject_nonfinite_constant(val: str) -> object:
    raise ValueError(f"Non-standard JSON constant not supported: {val}")


def _parse_finite_float(val: str) -> float:
    f = float(val)
    if not math.isfinite(f):
        raise ValueError(f"Non-finite JSON number not supported: {val}")
    return f


def load_json_strict(path: Path) -> tuple[str, str, dict, bytes]:
    """Returns (state: 'absent'|'ok'|'error', reason, parsed_dict, orig_bytes)."""
    if not path.exists():
        return "absent", "", {}, b""
    if is_reparse_or_symlink(path) or not path.is_file():
        return "error", "symlink/junction or non-regular file", {}, b""
    ok_b, raw_bytes = read_bounded_bytes(path, MAX_CONFIG_BYTES)
    if not ok_b:
        return "error", "file exceeds 2 MiB limit or is unreadable", {}, b""
    try:
        raw_text = raw_bytes.decode("utf-8-sig")
        if not raw_text.strip():
            return "absent", "", {}, raw_bytes
        parsed = json.loads(
            raw_text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_nonfinite_constant,
            parse_float=_parse_finite_float,
        )
        if isinstance(parsed, dict):
            return "ok", "", parsed, raw_bytes
        return "error", "JSON root is not an object", {}, raw_bytes
    except ValueError as exc:
        return "error", str(exc), {}, raw_bytes
    except Exception:
        return "error", "invalid UTF-8 or JSON syntax", {}, raw_bytes


def read_installation(install_dir: Path) -> tuple[dict[str, str], bytes]:
    """Only the fixed pair of core files may appear in an installation record."""
    record = install_dir / INSTALLATION_FILE
    if not record.exists() and not is_reparse_or_symlink(record):
        return {}, b""
    status, _, data, raw = load_json_strict(record)
    digests = data.get("core_sha256")
    if (
        status != "ok"
        or set(data) != {"format", "core_sha256"}
        or data["format"] != "ai-monitor-v1"
        or not isinstance(digests, dict)
        or set(digests) != set(CORE_FILES)
        or not all(isinstance(v, str) and re.fullmatch(r"[a-f0-9]{64}", v) for v in digests.values())
    ):
        raise OSError(str(record))
    return digests, raw


def previous_install_hashes(folder: Path, scripts: tuple[str, str] = CORE_FILES) -> dict[str, str]:
    """Recognize pre-record installations by both scripts, not by directory or settings names."""
    digests = {}
    for name, marker in zip(scripts, (b"class IzlemePanosuApp", b"def process_event(")):
        source = folder / name
        if not source.is_file() or is_reparse_or_symlink(source):
            return {}
        ok, content = read_bounded_bytes(source, MAX_CONFIG_BYTES)
        if not ok or marker not in content or not any(label in content for label in (b"AI Monitor", b"AI Izleme", "AI İzleme".encode())):
            return {}
        digests[name] = sha256_bytes(content)
    return digests


def backup_prerecord_scripts(folder: Path, hashes: dict[str, str], tr: dict[str, str]) -> list[Path]:
    """Creates verified .bak-* copies of both pre-record core scripts before writing .installation.json."""
    if has_reparse_chain(folder, stop_at=folder.parent):
        raise OSError(str(folder))
    snapshots: list[tuple[Path, bytes]] = []
    for name in CORE_FILES:
        expected = hashes.get(name)
        if not expected:
            raise OSError(str(folder / name))
        fp = folder / name
        if not fp.is_file() or is_reparse_or_symlink(fp):
            raise OSError(str(fp))
        ok, raw = read_bounded_bytes(fp, MAX_CONFIG_BYTES)
        if not ok or sha256_bytes(raw) != expected:
            raise OSError(str(fp))
        snapshots.append((fp, raw))
    created: list[Path] = []
    for fp, raw in snapshots:
        bak = create_unique_backup(fp, raw)
        print(tr["backup_created"].format(path=bak))
        created.append(bak)
    return created


def retain_installation_record(folder: Path, hashes: dict[str, str]) -> None:
    """Keep proof of an older installation before removing one or both scripts."""
    record = folder / INSTALLATION_FILE
    if has_reparse_chain(folder, stop_at=folder.parent) or previous_install_hashes(folder) != hashes:
        raise OSError(str(folder))
    payload = serialize_json_checked({"format": "ai-monitor-v1", "core_sha256": hashes})
    # Create exclusively so a record added during confirmation is never overwritten.
    fd = os.open(record, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())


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


def _split_command_tokens(cmd: str, posix_mode: bool = False, freedesktop_mode: bool = False) -> list[str]:
    s = cmd.strip()
    if not s or "\n" in s or "\r" in s:
        return []
    if posix_mode and not freedesktop_mode:
        try:
            return shlex.split(s, posix=True)
        except ValueError:
            return []
    tokens: list[str] = []
    dq_escapes = ('"', "`", "$", "\\") if freedesktop_mode else ('"',)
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
                elif ch == "\\" and i + 1 < n and s[i + 1] in dq_escapes:
                    buf.append(s[i + 1])
                    i += 2
                else:
                    buf.append(ch)
                    i += 1
            else:
                if ch.isspace():
                    break
                if ch == "'" and freedesktop_mode:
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


def _extract_handler_script_and_plat(handler: object, case_sensitive: bool = False) -> tuple[str, str] | None:
    """If handler has valid command/args shape, returns (norm_script_path, platform_or_empty)."""
    if not isinstance(handler, dict):
        return None
    htype = handler.get("type")
    if htype is not None and htype != "command":
        return None
    cmd = handler.get("command")
    if not isinstance(cmd, str) or not cmd.strip() or "\n" in cmd or "\r" in cmd:
        return None

    def _plat_from_tail(tail: list[str]) -> str | None:
        if not tail:
            return ""
        if len(tail) == 2 and tail[0] == "--platform" and tail[1].lower() in ALL_PLATFORMS:
            return tail[1].lower()
        if len(tail) == 1 and tail[0].startswith("--platform="):
            p = tail[0].split("=", 1)[1].lower()
            return p if p in ALL_PLATFORMS else None
        return None

    args = handler.get("args")
    if args is not None:
        if not isinstance(args, list) or not args or not all(isinstance(a, str) for a in args):
            return None
        if not _looks_like_python_exe(cmd.strip()):
            return None
        pl = _plat_from_tail(args[1:])
        return (_norm_cmp_path(args[0], case_sensitive), pl) if pl is not None else None

    toks = _split_command_tokens(cmd, posix_mode=case_sensitive)
    if not toks:
        return None
    if len(toks) >= 2 and _looks_like_python_exe(toks[0]):
        pl = _plat_from_tail(toks[2:])
        return (_norm_cmp_path(toks[1], case_sensitive), pl) if pl is not None else None
    pl = _plat_from_tail(toks[1:])
    return (_norm_cmp_path(toks[0], case_sensitive), pl) if pl is not None else None


def _allowed_observer_paths(home: Path) -> set[str]:
    cs = _is_case_sensitive_home(home)
    return {
        _norm_cmp_path(str(home / APP_DIR_NAME / "hook_observer.py"), cs),
        _norm_cmp_path(str(home / LEGACY_DIR_NAME / "hook_izleyici.py"), cs),
        _norm_cmp_path(str(home / APP_DIR_NAME / "hook_izleyici.py"), cs),
    }


def is_our_single_handler(
    handler: object,
    home: Path,
    target_scripts: set[str] | None = None,
    expected_platform: str | None = None,
) -> bool:
    cs = _is_case_sensitive_home(home)
    extracted = _extract_handler_script_and_plat(handler, cs)
    if extracted is None:
        return False
    allowed = target_scripts if target_scripts is not None else _allowed_observer_paths(home)
    if extracted[0] not in allowed:
        return False
    if expected_platform is not None:
        exp = expected_platform.lower()
        if extracted[1] == "":
            return exp == "antigravity"
        return extracted[1] == exp
    return True


def is_our_antigravity_block(block: object, home: Path) -> bool:
    if not isinstance(block, dict):
        return False
    found_handler = False
    for k, val in block.items():
        if k == "enabled":
            if not isinstance(val, bool):
                return False
            continue
        if not isinstance(val, list):
            return False
        for item in val:
            if not isinstance(item, dict):
                return False
            if "hooks" in item:
                sub_list = item.get("hooks")
                if not isinstance(sub_list, list):
                    return False
                for sub in sub_list:
                    if not is_our_single_handler(sub, home, expected_platform="antigravity"):
                        return False
                    found_handler = True
            else:
                if not is_our_single_handler(item, home, expected_platform="antigravity"):
                    return False
                found_handler = True
    return found_handler


def plan_clean_antigravity(path: Path, home: Path) -> tuple[str, str, dict, bytes]:
    st, reason, data, orig = load_json_strict(path)
    if st != "ok":
        return st, reason, {}, b""
    cleaned = dict(data)
    removed = False
    for key in ("ai-monitor", "ai-izleme"):
        if key in cleaned:
            if not is_our_antigravity_block(cleaned[key], home):
                return "error", f"'{key}' block belongs to another tool", {}, b""
            del cleaned[key]
            removed = True
    if not removed:
        return "absent", "", {}, b""
    try:
        serialize_json_checked(cleaned)
    except ValueError as exc:
        return "error", str(exc), {}, b""
    return "clean", "", cleaned, orig


def plan_clean_grouped_hooks(path: Path, home: Path, platform_name: str | None = None) -> tuple[str, str, dict, bytes]:
    st, reason, data, orig = load_json_strict(path)
    if st != "ok":
        return st, reason, {}, b""
    if "hooks" not in data:
        return "absent", "", {}, b""
    hooks_raw = data.get("hooks")
    if not isinstance(hooks_raw, dict):
        return "error", "'hooks' field is not an object", {}, b""

    for ev_name, entries in hooks_raw.items():
        if not isinstance(entries, list):
            return "error", f"'hooks.{ev_name}' is not a list", {}, b""
        for grp in entries:
            if not isinstance(grp, dict):
                return "error", f"entry in 'hooks.{ev_name}' is not an object", {}, b""
            if "hooks" in grp:
                if not isinstance(grp["hooks"], list):
                    return "error", f"inner 'hooks' in 'hooks.{ev_name}' is not a list", {}, b""
                for h in grp["hooks"]:
                    if not isinstance(h, dict):
                        return "error", f"handler in 'hooks.{ev_name}' is not an object", {}, b""

    hooks = dict(hooks_raw)
    changed = False
    empty_events: list[str] = []
    for ev_name, entries in list(hooks.items()):
        assert isinstance(entries, list)
        new_groups: list[object] = []
        ev_changed = False
        for grp in entries:
            assert isinstance(grp, dict)
            if "hooks" in grp:
                inner = grp["hooks"]
                assert isinstance(inner, list)
                if not inner:
                    # Pre-existing empty group belongs to user; preserve untouched
                    new_groups.append(grp)
                    continue
                kept_inner = [
                    h for h in inner if not is_our_single_handler(h, home, expected_platform=platform_name)
                ]
                if len(kept_inner) != len(inner):
                    ev_changed = True
                if kept_inner:
                    if len(kept_inner) == len(inner):
                        new_groups.append(grp)
                    else:
                        cp_grp = dict(grp)
                        cp_grp["hooks"] = kept_inner
                        new_groups.append(cp_grp)
            elif is_our_single_handler(grp, home, expected_platform=platform_name):
                ev_changed = True
            else:
                new_groups.append(grp)
        if ev_changed:
            changed = True
            if new_groups:
                hooks[ev_name] = new_groups
            else:
                empty_events.append(ev_name)
    if not changed:
        return "absent", "", {}, b""
    for ev_name in empty_events:
        hooks.pop(ev_name, None)
    cleaned = dict(data)
    if hooks:
        cleaned["hooks"] = hooks
    else:
        cleaned.pop("hooks", None)
    try:
        serialize_json_checked(cleaned)
    except ValueError as exc:
        return "error", str(exc), {}, b""
    return "clean", "", cleaned, orig


def _norm_keep_ref_path(raw: str, case_sensitive: bool = False) -> str:
    """Keep-only local path normalization (collapses '.' and '..' segments). Never used to widen hook removal."""
    s = raw.strip()
    if not s or s.startswith(("http://", "https://")):
        return ""
    for prefix in ("~", "${HOME}", "$HOME", "%USERPROFILE%"):
        if case_sensitive:
            hit = s.startswith(prefix + "/")
        else:
            hit = s.lower().startswith(prefix.lower() + "/") or s.lower().startswith(prefix.lower() + "\\")
        if hit:
            rest = s[len(prefix) + 1 :]
            if not case_sensitive:
                rest = rest.replace("\\", "/")
            norm_rest = posixpath.normpath(rest)
            if norm_rest in (".", "") or norm_rest == ".." or norm_rest.startswith("../"):
                return _norm_cmp_path(s, case_sensitive)
            return _norm_cmp_path(f"{prefix}/{norm_rest}", case_sensitive)
    if case_sensitive:
        normed = posixpath.normpath(s)
    else:
        normed = ntpath.normpath(s.replace("/", "\\"))
    return _norm_cmp_path(normed, case_sensitive)


def _handler_references_script_conservatively(handler: object, home: Path, target_scripts: set[str]) -> bool:
    """Preserve exact or path-equivalent script arguments even with a wrapper. This never authorizes hook removal."""
    if not isinstance(handler, dict):
        return False
    cmd = handler.get("command")
    if not isinstance(cmd, str) or not cmd.strip():
        return False
    cs = _is_case_sensitive_home(home)
    args = handler.get("args")
    if isinstance(args, list):
        tokens = [cmd, *args]
    else:
        tokens = _split_command_tokens(cmd, posix_mode=cs)
    return any(
        isinstance(token, str) and _norm_keep_ref_path(token, cs) in target_scripts
        for token in tokens
    )


def config_still_references_script(cfg_path: Path, home: Path, script_path: Path) -> bool:
    """True if cfg_path exists on disk and still references script_path (including customized Python flags) or is unreadable."""
    if not cfg_path.exists():
        return False
    st, _reason, data, _orig = load_json_strict(cfg_path)
    if st != "ok":
        return True
    cs = _is_case_sensitive_home(home)
    target_set = {_norm_keep_ref_path(str(script_path), cs)}
    if script_path.is_relative_to(home):
        suffix = script_path.relative_to(home).as_posix()
        for prefix in ("~", "$HOME", "${HOME}", "%USERPROFILE%"):
            target_set.add(_norm_keep_ref_path(f"{prefix}/{suffix}", cs))
    # Includes the "hooks" group and custom Antigravity group names. Keep-only check.
    for block in data.values():
        if not isinstance(block, dict):
            continue
        for entries in block.values():
            if isinstance(entries, list):
                for grp in entries:
                    if _handler_references_script_conservatively(grp, home, target_set):
                        return True
                    if isinstance(grp, dict) and isinstance(grp.get("hooks"), list):
                        if any(_handler_references_script_conservatively(h, home, target_set) for h in grp["hooks"]):
                            return True
    return False


def load_registered_hook_paths(install_dir: Path, home: Path) -> tuple[bool, str, list[tuple[str | None, Path]]]:
    """Fail-closed reader for .registered_hooks.json: validates schema, platform filenames, and safe non-reparse paths."""
    allowed_names_by_plat = {"antigravity": "hooks.json", "codex": "hooks.json", "claude": "settings.json"}
    allowed_any_names = {"hooks.json", "settings.json"}
    reg_file = install_dir / HOOK_REGISTRY_FILE
    if not reg_file.exists() and not is_reparse_or_symlink(reg_file):
        return True, "", []
    st, rsn, data, _orig = load_json_strict(reg_file)
    if st != "ok":
        return False, rsn or "corrupt hook registry", []
    if "configs" not in data or not set(data.keys()).issubset({"configs", "by_platform"}):
        return False, "unrecognized or empty hook registry schema", []
    cfgs = data.get("configs")
    if not isinstance(cfgs, list):
        return False, "'configs' in hook registry is not a list", []
    legacy_dir = home / LEGACY_DIR_NAME

    def _validate_one(raw_item: object, expected_plat: str | None = None) -> tuple[bool, str, Path | None]:
        if not isinstance(raw_item, str) or not raw_item.strip():
            return False, "invalid entry in hook registry", None
        p = Path(raw_item.strip())
        if not p.is_absolute() or str(p).startswith(("\\\\", "//")):
            return False, f"non-local registered path: {raw_item}", None
        if expected_plat is not None:
            if p.name != allowed_names_by_plat[expected_plat]:
                return False, f"non-standard config filename for {expected_plat}: {raw_item}", None
        elif p.name not in allowed_any_names:
            return False, f"non-standard registered config filename: {raw_item}", None
        if not is_safe_dir_target(p.parent, home) or is_reparse_or_symlink(p):
            return False, f"redirected or unsafe registered path: {raw_item}", None
        if any(paths_overlap(app_r, p.parent) for app_r in (install_dir, legacy_dir)):
            return False, f"colliding registered path: {raw_item}", None
        return True, "", p

    out: list[tuple[str | None, Path]] = []
    seen_norms: set[str] = set()
    raw_bp = data.get("by_platform")
    if raw_bp is not None:
        if not isinstance(raw_bp, dict):
            return False, "'by_platform' in hook registry is not an object", []
        for pk, plist in raw_bp.items():
            if pk not in ALL_PLATFORMS or not isinstance(plist, list):
                return False, f"invalid platform entry in hook registry: {pk}", []
            for item in plist:
                ok_i, rsn_i, vp = _validate_one(item, expected_plat=pk)
                if not ok_i or vp is None:
                    return False, rsn_i, []
                nk = os.path.normcase(str(vp.resolve(strict=False)))
                if nk not in seen_norms:
                    seen_norms.add(nk)
                    out.append((pk, vp))

    for item in cfgs:
        ok_i, rsn_i, vp = _validate_one(item, expected_plat=None)
        if not ok_i or vp is None:
            return False, rsn_i, []
        nk = os.path.normcase(str(vp.resolve(strict=False)))
        if nk not in seen_norms:
            seen_norms.add(nk)
            out.append((None, vp))
    return True, "", out


def classify_registered_config_platform(cfg_path: Path, home: Path) -> str:
    """Determines which platform a registered custom hook config belongs to."""
    cs = _is_case_sensitive_home(home)
    st, _rsn, data, _orig = load_json_strict(cfg_path)
    if st == "ok":
        if "ai-monitor" in data or "ai-izleme" in data:
            return "antigravity"
        hooks_obj = data.get("hooks")
        if isinstance(hooks_obj, dict):
            for entries in hooks_obj.values():
                if isinstance(entries, list):
                    for grp in entries:
                        handlers = grp.get("hooks", []) if isinstance(grp, dict) and "hooks" in grp else [grp]
                        if isinstance(handlers, list):
                            for h in handlers:
                                ext = _extract_handler_script_and_plat(h, cs)
                                if ext and ext[0] in _allowed_observer_paths(home) and ext[1]:
                                    return ext[1]
    name_low = cfg_path.name.lower()
    if name_low == "settings.json":
        return "claude"
    if ".gemini" in _norm_cmp_path(str(cfg_path), False):
        return "antigravity"
    return "codex"


def _unescape_desktop_entry_string(raw_val: str) -> str | None:
    out: list[str] = []
    i = 0
    n = len(raw_val)
    mapping = {"s": " ", "n": "\n", "t": "\t", "r": "\r", "\\": "\\"}
    while i < n:
        ch = raw_val[i]
        if ch == "\\":
            if i + 1 >= n or raw_val[i + 1] not in mapping:
                return None
            out.append(mapping[raw_val[i + 1]])
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def parse_freedesktop_exec_tokens(exec_val: str) -> list[str]:
    stage1 = _unescape_desktop_entry_string(exec_val)
    if stage1 is None:
        return []
    raw_tokens = _split_command_tokens(stage1, freedesktop_mode=True)
    out: list[str] = []
    for tok in raw_tokens:
        i = 0
        buf: list[str] = []
        while i < len(tok):
            if tok[i] == "%":
                if i + 1 < len(tok) and tok[i + 1] == "%":
                    buf.append("%")
                    i += 2
                else:
                    return []
            else:
                buf.append(tok[i])
                i += 1
        out.append("".join(buf))
    return out


def _parse_ms_shllink_details(raw: bytes) -> tuple[str, str, str, str, str, int, int, int] | None:
    if len(raw) < 76 or raw[:20] != LNK_MAGIC_20:
        return None
    flags = struct.unpack_from("<I", raw, 20)[0]
    icon_idx = struct.unpack_from("<I", raw, 56)[0]
    show_cmd = struct.unpack_from("<I", raw, 60)[0]
    hotkey = struct.unpack_from("<H", raw, 64)[0]
    pos = 76
    if flags & 0x01:
        if pos + 2 > len(raw):
            return None
        id_len = struct.unpack_from("<H", raw, pos)[0]
        pos += 2 + id_len
        if pos > len(raw):
            return None

    target_exe = ""
    if flags & 0x02:
        if pos + 4 > len(raw):
            return None
        li_len = struct.unpack_from("<I", raw, pos)[0]
        if li_len < 28 or pos + li_len > len(raw):
            return None
        li_hdr = struct.unpack_from("<I", raw, pos + 4)[0]
        li_fl = struct.unpack_from("<I", raw, pos + 8)[0]
        if li_fl & 0x01:
            if li_hdr >= 0x24 and pos + 32 <= pos + li_len:
                u_off = struct.unpack_from("<I", raw, pos + 28)[0]
                if 0 < u_off < li_len:
                    cur_u = pos + u_off
                    end_u = pos + li_len - 1
                    while cur_u + 1 <= end_u and raw[cur_u : cur_u + 2] != b"\x00\x00":
                        cur_u += 2
                    target_exe = raw[pos + u_off : cur_u].decode("utf-16le", errors="ignore")
            if not target_exe:
                a_off = struct.unpack_from("<I", raw, pos + 16)[0]
                if 0 < a_off < li_len:
                    nul = raw.find(b"\x00", pos + a_off, pos + li_len)
                    end_a = nul if nul != -1 else (pos + li_len)
                    chunk_a = raw[pos + a_off : end_a]
                    try:
                        target_exe = chunk_a.decode("utf-8")
                    except UnicodeDecodeError:
                        target_exe = chunk_a.decode("mbcs" if os.name == "nt" else "latin-1", errors="replace")
        pos += li_len

    is_u = bool(flags & 0x80)
    strings: dict[str, str] = {}
    for bit, key in ((0x04, "name"), (0x08, "rel"), (0x10, "workdir"), (0x20, "args"), (0x40, "icon")):
        if flags & bit:
            if pos + 2 > len(raw):
                return None
            cnt = struct.unpack_from("<H", raw, pos)[0]
            pos += 2
            bcnt = cnt * 2 if is_u else cnt
            if pos + bcnt > len(raw):
                return None
            strings[key] = raw[pos : pos + bcnt].decode("utf-16le" if is_u else "latin-1", errors="ignore")
            pos += bcnt

    if not target_exe and "rel" in strings:
        target_exe = strings["rel"]
    args_str = strings.get("args", "")
    desc_str = strings.get("name", "")
    workdir_str = strings.get("workdir", "")
    icon_str = strings.get("icon", "")
    if not target_exe and not args_str:
        return None
    return target_exe, args_str, desc_str, workdir_str, icon_str, icon_idx, show_cmd, hotkey


def _launcher_key(cand: Path) -> str:
    # The registry contains no paths and never supplies candidates for deletion.
    return sha256_bytes(os.fsencode(os.path.normcase(str(cand))))


def _load_launcher_hashes(home: Path) -> tuple[dict[str, str], bytes]:
    """Only a missing record permits the compatibility check for older launchers."""
    path = home / APP_DIR_NAME / LAUNCHER_HASHES_FILE
    if has_reparse_chain(path, stop_at=home):
        raise OSError(f"Unsafe launcher record: {path}")
    if not path.exists():
        return {}, b""
    status, _, data, raw = load_json_strict(path)
    if (
        status != "ok"
        or set(data) != {"sha256"}
        or not isinstance(data["sha256"], dict)
        or not data["sha256"]
        or not all(
            re.fullmatch("[0-9a-f]{64}", key) and isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value)
            for key, value in data["sha256"].items()
        )
    ):
        raise OSError(f"Invalid launcher record: {path}")
    return data["sha256"], raw


def _default_gui_python() -> str:
    current = Path(sys.executable).resolve()
    if sys.platform == "win32" and current.name.lower() != "pythonw.exe":
        windowed = current.with_name("pythonw.exe")
        if windowed.is_file():
            return str(windowed)
    return str(current)


def _macos_launch_bytes(exe: str, script: str) -> bytes:
    return (
        '#!/bin/sh\ncd "$HOME" 2>/dev/null || true\n'
        f'nohup {shlex.quote(exe)} {shlex.quote(script)} >/dev/null 2>&1 &\n'
    ).encode("utf-8")


CANONICAL_APP_TITLES = {"AI Monitor", "AI İzleme", "پایش AI", "AI モニター"}
CANONICAL_LNK_DESCS = {"", "AI Monitor", "AI İzleme", "AI Monitor / AI Izleme"}
CANONICAL_DESKTOP_KEYS = {
    "Type", "Name", "Name[tr]", "Name[fa]", "Name[ja]",
    "Comment", "Exec", "Terminal", "Categories",
}
CANONICAL_DESKTOP_LOCALIZED_NAMES = {
    "Name[tr]": "AI İzleme",
    "Name[fa]": "پایش AI",
    "Name[ja]": "AI モニター",
}
CANONICAL_DESKTOP_COMMENTS = {
    "Lightweight monitor for Antigravity, OpenAI Codex, and Claude Code",
    "Antigravity, OpenAI Codex ve Claude Code takip penceresi",
}


def launcher_snapshot(cand: Path) -> str | None:
    """Computes a content digest snapshot of a verified launcher so post-confirm TOCTOU changes are caught."""
    if is_reparse_or_symlink(cand):
        return None
    if cand.is_file():
        ok_b, raw = read_bounded_bytes(cand, 65536)
        return sha256_bytes(raw) if ok_b else None
    if cand.is_dir() and cand.suffix.lower() == ".app":
        ok_p, raw_p = read_bounded_bytes(cand / "Contents" / "Info.plist", 65536)
        ok_l, raw_l = read_bounded_bytes(cand / "Contents" / "MacOS" / "launch", 16384)
        if not ok_p or not ok_l:
            return None
        return sha256_bytes(raw_p + b"\x00" + raw_l)
    return None


def is_owned_launcher(cand: Path, home: Path) -> bool:
    """Check the local script and structure even when a saved launcher digest matches."""
    if has_reparse_chain(cand, stop_at=home):
        return False
    try:
        hashes, _ = _load_launcher_hashes(home)
    except OSError:
        return False
    expected = hashes.get(_launcher_key(cand))
    cs = _is_case_sensitive_home(home)

    def matches_python(exe: str, content: bytes) -> bool:
        if expected is not None:
            return sha256_bytes(content) == expected and _looks_like_python_exe(exe)
        # Pre-registry launcher: never infer ownership from the interpreter basename alone.
        return _norm_cmp_path(exe, cs) == _norm_cmp_path(_default_gui_python(), cs)

    allowed_apps = {
        _norm_cmp_path(str(home / APP_DIR_NAME / "ai_monitor.pyw"), cs),
        _norm_cmp_path(str(home / LEGACY_DIR_NAME / "ai_izleme.pyw"), cs),
    }
    if cand.is_file() and cand.suffix.lower() == ".lnk":
        ok_b, raw = read_bounded_bytes(cand, 65536)
        if not ok_b:
            return False
        parsed = _parse_ms_shllink_details(raw)
        if parsed is None:
            return False
        target_exe, args_str, desc_str, workdir_str, icon_str, icon_idx, show_cmd, hotkey = parsed
        if desc_str not in CANONICAL_LNK_DESCS or hotkey != 0 or show_cmd not in (0, 1):
            return False
        if icon_str.strip() or icon_idx != 0:
            return False
        if not workdir_str.strip() or _norm_cmp_path(workdir_str, cs) != _norm_cmp_path(str(home), cs):
            return False
        if matches_python(target_exe, raw):
            arg_toks = _split_command_tokens(args_str, posix_mode=False)
            return len(arg_toks) == 1 and (_norm_cmp_path(arg_toks[0], cs) in allowed_apps)
        return False

    if cand.is_dir() and cand.suffix.lower() == ".app":
        contents_d = cand / "Contents"
        macos_d = contents_d / "MacOS"
        plist_p = contents_d / "Info.plist"
        launch_p = macos_d / "launch"
        if is_reparse_or_symlink(contents_d) or is_reparse_or_symlink(macos_d):
            return False
        try:
            if {p.name for p in cand.iterdir()} != {"Contents"}:
                return False
            if {p.name for p in contents_d.iterdir()} != {"Info.plist", "MacOS"}:
                return False
            if {p.name for p in macos_d.iterdir()} != {"launch"}:
                return False
        except Exception:
            return False
        ok_p, raw_p = read_bounded_bytes(plist_p, 65536)
        ok_l, raw_l = read_bounded_bytes(launch_p, 16384)
        if not ok_p or not ok_l:
            return False
        try:
            pdata = plistlib.loads(raw_p)
            if not isinstance(pdata, dict):
                return False
            allowed_plist_keys = {
                "CFBundleExecutable",
                "CFBundleName",
                "CFBundleIdentifier",
                "CFBundleVersion",
                "LSUIElement",
            }
            if set(pdata) != allowed_plist_keys:
                return False
            if pdata.get("CFBundleIdentifier") not in ("org.ai-monitor.app", "org.ai-izleme.app"):
                return False
            if pdata.get("CFBundleExecutable") != "launch":
                return False
            if pdata.get("CFBundleName") not in CANONICAL_APP_TITLES:
                return False
            if pdata["LSUIElement"] is not False:
                return False
            if pdata["CFBundleVersion"] not in ("1.0", "1.0.1"):
                return False
        except Exception:
            return False
        try:
            command = raw_l.decode("utf-8").split("\n", 2)[2]
            tokens = shlex.split(command, posix=True)
        except (ValueError, IndexError):
            return False
        if len(tokens) != 6:
            return False
        exe, script = tokens[1:3]
        return (
            raw_l == _macos_launch_bytes(exe, script)
            and _norm_cmp_path(script, cs) in allowed_apps
            and matches_python(exe, raw_p + b"\x00" + raw_l)
        )

    if cand.is_file() and cand.suffix.lower() == ".desktop":
        ok_d, raw_d = read_bounded_bytes(cand, 16384)
        if not ok_d:
            return False
        in_entry = False
        kv: dict[str, str] = {}
        try:
            lines = raw_d.decode("utf-8").splitlines()
        except UnicodeDecodeError:
            return False
        for raw_ln in lines:
            ln = raw_ln.strip()
            if not ln:
                continue
            if ln.startswith("#"):
                return False  # Our template never emits comments, even before hashes were recorded.
            if ln.startswith("[") and ln.endswith("]"):
                if ln != "[Desktop Entry]" or in_entry:
                    return False
                in_entry = True
                continue
            if not in_entry or "=" not in ln:
                return False
            k, v = ln.split("=", 1)
            k = k.strip()
            v = v.strip()
            if k not in CANONICAL_DESKTOP_KEYS or k in kv:
                return False
            kv[k] = v
        if set(kv) != CANONICAL_DESKTOP_KEYS or kv["Type"] != "Application":
            return False
        if kv["Name"] not in CANONICAL_APP_TITLES or kv["Comment"] not in CANONICAL_DESKTOP_COMMENTS:
            return False
        if any(kv[key] != value for key, value in CANONICAL_DESKTOP_LOCALIZED_NAMES.items()):
            return False
        if kv["Terminal"] != "false" or kv["Categories"] != "Development;Utility;":
            return False
        toks = parse_freedesktop_exec_tokens(kv["Exec"])
        return len(toks) == 2 and matches_python(toks[0], raw_d) and _norm_cmp_path(toks[1], cs) in allowed_apps

    return False


def remove_owned_app_files(
    target_dir: Path,
    runtime_files: set[str],
    user_data_files: set[str],
    keep_data: bool,
    protected_files: set[str],
    tr: dict[str, str],
    backup_before_unlink: dict[str, str] | None = None,
    verify_digest_before_unlink: dict[str, str] | None = None,
) -> None:
    """Removes ONLY known owned files for this specific directory; deletes ledger files strictly last."""
    if not target_dir.exists():
        return
    if is_reparse_or_symlink(target_dir) or not target_dir.is_dir():
        raise OSError(f"Refusing symlinked/junction or non-directory app folder: {target_dir}")

    removable = set(runtime_files) - protected_files
    if not keep_data:
        removable |= user_data_files - protected_files

    # Remove regular runtime and user data files BEFORE metadata ledgers so a transient unlink
    # failure never strands the installation record needed for retry or clean reinstall.
    ledger_order = (HOOK_REGISTRY_FILE, LAUNCHER_HASHES_FILE, INSTALLATION_FILE)
    ordered_names = sorted(n for n in removable if n not in ledger_order) + [
        n for n in ledger_order if n in removable
    ]

    removed_any = False
    for name in ordered_names:
        fp = target_dir / name
        if fp.exists() and not is_reparse_or_symlink(fp) and fp.is_file():
            expected_digest: str | None = None
            if verify_digest_before_unlink and name in verify_digest_before_unlink:
                expected_digest = verify_digest_before_unlink[name]
            elif backup_before_unlink and name in backup_before_unlink:
                expected_digest = backup_before_unlink[name]
            if expected_digest is not None:
                ok_b, raw_b = read_bounded_bytes(fp, MAX_CONFIG_BYTES)
                if not ok_b or sha256_bytes(raw_b) != expected_digest:
                    continue
                if backup_before_unlink and name in backup_before_unlink:
                    bak = create_unique_backup(fp, raw_b)
                    print(tr["backup_created"].format(path=bak))
            fp.unlink()
            removed_any = True

    if removed_any:
        print(tr["files_removed"].format(path=target_dir))
    if keep_data and any((target_dir / k).is_file() for k in user_data_files):
        print(tr["kept_data"].format(path=target_dir))
        return

    remaining = list(target_dir.iterdir())
    if not remaining:
        target_dir.rmdir()
        print(tr["dir_removed"].format(path=target_dir))
    else:
        print(tr["dir_kept_unknown"].format(path=target_dir))


def main() -> int:
    parser = argparse.ArgumentParser(description="AI Monitor / AI Izleme Uninstaller (v1.0)")
    parser.add_argument("--yes", "-y", action="store_true", help="Skip confirmation prompt")
    parser.add_argument("--dry-run", action="store_true", help="Show planned removals without changing files")
    parser.add_argument("--keep-data", action="store_true", help="Keep settings.json, local_descriptions.json, and skill_hashes.json")
    parser.add_argument("--platforms", default=None, help="Optional subset: antigravity,codex,claude")
    parser.add_argument("--lang", choices=tuple(MESSAGES.keys()), default="", help="Override CLI language")
    args = parser.parse_args()

    lang = args.lang or detect_language()
    tr = MESSAGES.get(lang, MESSAGES["en"])

    if args.platforms is not None:
        raw_segments = [p.strip().lower() for p in args.platforms.split(",")]
        if not raw_segments or any(not p for p in raw_segments):
            sys.stderr.write(tr["invalid_plat"].format(bad=args.platforms or "(empty)") + "\n")
            return 2
        invalid = [p for p in raw_segments if p not in ALL_PLATFORMS]
        if invalid:
            sys.stderr.write(tr["invalid_plat"].format(bad=", ".join(invalid)) + "\n")
            return 2
        selected = list(dict.fromkeys(raw_segments))
    else:
        selected = list(ALL_PLATFORMS)

    home = Path.home()
    if not home.is_absolute() or str(home).startswith(("\\\\", "//")) or has_reparse_chain(home):
        sys.stderr.write(tr["unsafe_path"].format(path=home) + "\n")
        return 1

    install_dir = home / APP_DIR_NAME
    legacy_dir = home / LEGACY_DIR_NAME
    gemini_cfg = home / ".gemini" / "config"
    gemini_hooks = gemini_cfg / "hooks.json"
    ok_cx, codex_cfg = resolve_validated_config_dir("CODEX_HOME", home / ".codex", home)
    ok_cl, claude_cfg = resolve_validated_config_dir("CLAUDE_CONFIG_DIR", home / ".claude", home)

    for ok_flag, cand_p in (
        (is_safe_dir_target(install_dir, home), install_dir),
        (is_safe_dir_target(legacy_dir, home), legacy_dir),
        (is_safe_dir_target(gemini_cfg, home), gemini_cfg),
        (ok_cx, codex_cfg),
        (ok_cl, claude_cfg),
    ):
        if not ok_flag:
            sys.stderr.write(tr["unsafe_path"].format(path=cand_p) + "\n")
            return 1

    for app_root in (install_dir, legacy_dir):
        for plat_root in (gemini_cfg, gemini_cfg.parent, codex_cfg, claude_cfg):
            if paths_overlap(app_root, plat_root):
                sys.stderr.write(tr["unsafe_path"].format(path=plat_root) + "\n")
                return 1

    print("=" * 56)
    print(tr["banner"])
    print("=" * 56)
    if args.dry_run:
        print(tr["dry_run_note"])

    # Gather all candidate hook config files (current roots + previously registered custom roots)
    plat_to_configs: dict[str, list[Path]] = {
        "antigravity": [gemini_hooks],
        "codex": [codex_cfg / "hooks.json"],
        "claude": [claude_cfg / "settings.json"],
    }
    reg_ok, reg_reason, registered_entries = load_registered_hook_paths(install_dir, home)
    if not reg_ok:
        sys.stderr.write(tr["hook_error"].format(path=install_dir / HOOK_REGISTRY_FILE, reason=reg_reason) + "\n")
        return 1
    all_existing_norms = {
        os.path.normcase(str(x.resolve(strict=False)))
        for plist in plat_to_configs.values()
        for x in plist
    }
    for explicit_plat, reg_p in registered_entries:
        nk = os.path.normcase(str(reg_p.resolve(strict=False)))
        if nk in all_existing_norms:
            continue
        owner_plat = explicit_plat or classify_registered_config_platform(reg_p, home)
        plat_to_configs[owner_plat].append(reg_p)
        all_existing_norms.add(nk)

    hook_tasks: list[tuple[Path, dict, bytes]] = []
    hook_errors = False

    for plat_name in selected:
        for cfg_file in plat_to_configs.get(plat_name, []):
            if plat_name == "antigravity":
                st, reason, cleaned, orig = plan_clean_antigravity(cfg_file, home)
            else:
                st, reason, cleaned, orig = plan_clean_grouped_hooks(cfg_file, home, plat_name)
            if st == "clean":
                hook_tasks.append((cfg_file, cleaned, orig))
            elif st == "error":
                sys.stderr.write(tr["hook_error"].format(path=cfg_file, reason=reason) + "\n")
                hook_errors = True

    if hook_errors:
        return 1

    # Discover candidate launchers and verify ownership
    candidates: list[Path] = []
    if sys.platform == "win32":
        starts, desks = get_windows_candidate_dirs(home)
        for title in ("AI Monitor.lnk", "AI İzleme.lnk"):
            for sdir in starts:
                candidates.append(sdir / title)
            for ddir in desks:
                candidates.append(ddir / title)
    elif sys.platform == "darwin":
        for title in ("AI Monitor.app", "AI İzleme.app"):
            candidates.append(home / "Applications" / title)
    else:
        for adir in get_linux_candidate_apps_dirs(home):
            candidates.append(adir / "ai-monitor.desktop")

    owned_launchers: list[tuple[Path, str]] = []
    foreign_launchers: list[Path] = []
    for cand in candidates:
        if cand.exists():
            if is_owned_launcher(cand, home):
                snap = launcher_snapshot(cand)
                if snap is not None:
                    owned_launchers.append((cand, snap))
                else:
                    foreign_launchers.append(cand)
            else:
                foreign_launchers.append(cand)

    removing_all_platforms = set(selected) == set(ALL_PLATFORMS)

    try:
        hashes, _ = read_installation(install_dir) if removing_all_platforms else ({}, b"")
    except OSError as exc:
        sys.stderr.write(tr["install_conflict"].format(path=exc) + "\n")
        return 1
    has_record = bool(hashes)
    if removing_all_platforms and not hashes:
        hashes = previous_install_hashes(install_dir)
    modern_owned = bool(hashes)
    legacy_hashes = (
        previous_install_hashes(legacy_dir, ("ai_izleme.pyw", "hook_izleyici.py"))
        if removing_all_platforms
        else {}
    )
    legacy_owned = bool(legacy_hashes)

    if args.dry_run:
        for cfg_path, _cl, _or in hook_tasks:
            print(tr["dry_plan_hook"].format(path=cfg_path))
        if removing_all_platforms:
            for lc, _snap in owned_launchers:
                print(tr["dry_plan_launcher"].format(path=lc))
            for fc in foreign_launchers:
                print(tr["launcher_foreign"].format(path=fc))
            for td, owned in ((install_dir, modern_owned), (legacy_dir, legacy_owned)):
                if owned and td.is_dir():
                    print(tr["dry_plan_file"].format(path=td))
        print("\n" + tr["done_dry"])
        return 0

    if not args.yes:
        try:
            ans = input("\n" + tr["confirm"]).strip().lower()
        except EOFError:
            ans = ""
        ok = ans in ("e", "evet", "y", "yes") if lang == "tr" else ans in ("y", "yes")
        if not ok:
            print(tr["cancelled"])
            return 0

    # 1. Clean hooks first (with backup & optimistic concurrency check); abort before deleting scripts if any write fails
    try:
        for cfg_path, cleaned_data, orig_bytes in hook_tasks:
            bak = create_unique_backup(cfg_path, orig_bytes)
            print(tr["backup_created"].format(path=bak))
            atomic_write_json(cfg_path, cleaned_data, expected_orig_bytes=orig_bytes)
            print(tr["hook_cleaned"].format(path=cfg_path))
    except Exception as err:
        sys.stderr.write(tr["hook_error"].format(path=cfg_path, reason=str(err)) + "\n")
        return 1

    # Check if any known config file across all platforms still references hook_observer.py or legacy hook_izleyici.py
    all_known_cfgs: list[Path] = []
    for plist in plat_to_configs.values():
        for cp in plist:
            if cp not in all_known_cfgs:
                all_known_cfgs.append(cp)

    modern_obs = install_dir / "hook_observer.py"
    legacy_obs = legacy_dir / "hook_izleyici.py"
    modern_ref_cfg = next((cp for cp in all_known_cfgs if config_still_references_script(cp, home, modern_obs)), None)
    legacy_ref_cfg = next((cp for cp in all_known_cfgs if config_still_references_script(cp, home, legacy_obs)), None)

    if not removing_all_platforms:
        print("\n" + tr["done"])
        return 0

    keeping_prefs = args.keep_data and any((install_dir / name).is_file() for name in OWNED_MODERN_USER_DATA)
    backed_up_modern: set[str] = set()
    record_retained = False
    if modern_owned and not has_record and (keeping_prefs or modern_ref_cfg is not None):
        try:
            backup_prerecord_scripts(install_dir, hashes, tr)
            backed_up_modern.update(hashes.keys())
            retain_installation_record(install_dir, hashes)
            record_retained = True
        except OSError as exc:
            sys.stderr.write(tr["record_error"].format(path=exc) + "\n")
            return 1

    # 2. Stop running AI Monitor window cleanly before removing app files
    if stop_running_instance(home):
        print(tr["stopped_app"])

    # 3. Remove ONLY verified owned launchers (re-verifying snapshot + ownership AFTER confirmation to prevent TOCTOU)
    kept_launcher_keys: set[str] = set()
    for fc in foreign_launchers:
        kept_launcher_keys.add(_launcher_key(fc))
        print(tr["launcher_foreign"].format(path=fc))
    for cand, orig_snap in owned_launchers:
        try:
            if not cand.exists():
                continue
            cur_snap = launcher_snapshot(cand)
            if cur_snap != orig_snap or not is_owned_launcher(cand, home):
                kept_launcher_keys.add(_launcher_key(cand))
                print(tr["launcher_foreign"].format(path=cand))
                continue
            if cand.is_dir():
                for sub in (
                    cand / "Contents" / "MacOS" / "launch",
                    cand / "Contents" / "Info.plist",
                ):
                    if sub.is_file() and not is_reparse_or_symlink(sub):
                        sub.unlink()
                for dsub in (cand / "Contents" / "MacOS", cand / "Contents", cand):
                    if dsub.is_dir() and not any(dsub.iterdir()):
                        dsub.rmdir()
            else:
                cand.unlink()
            print(tr["launcher_removed"].format(path=cand))
        except Exception as err:
            sys.stderr.write(f"Error removing launcher {cand}: {err}\n")
            return 1

    # 4. Remove ONLY owned files per folder, keeping observer script, modified files, and original ledgers safe
    protected_modern: set[str] = set()
    if not modern_owned:
        # A launcher can be created independently. Its own validated ledger is safe to remove if no launcher remains.
        protected_modern.update(OWNED_MODERN_RUNTIME | OWNED_MODERN_USER_DATA)
        protected_modern.discard(LAUNCHER_HASHES_FILE)
    if keeping_prefs:
        protected_modern.add(INSTALLATION_FILE)
    for name, expected in hashes.items():
        path = install_dir / name
        if path.is_file() and not is_reparse_or_symlink(path):
            ok, current = read_bounded_bytes(path, MAX_CONFIG_BYTES)
            if not ok or sha256_bytes(current) != expected:
                protected_modern.add(name)
                if has_record or record_retained:
                    protected_modern.add(INSTALLATION_FILE)
    try:
        lh_hashes, lh_orig = _load_launcher_hashes(home)
        if lh_hashes:
            surviving_lh = {k: v for k, v in lh_hashes.items() if k in kept_launcher_keys}
            if surviving_lh:
                if surviving_lh != lh_hashes:
                    atomic_write_json(
                        install_dir / LAUNCHER_HASHES_FILE,
                        {"sha256": surviving_lh},
                        expected_orig_bytes=lh_orig,
                    )
                protected_modern.add(LAUNCHER_HASHES_FILE)
    except OSError:
        protected_modern.add(LAUNCHER_HASHES_FILE)
    if modern_ref_cfg is not None:
        protected_modern.update({"hook_observer.py", HOOK_REGISTRY_FILE, INSTALLATION_FILE})
        print(tr["observer_kept_active"].format(script=modern_obs, cfg=modern_ref_cfg))

    protected_legacy: set[str] = set()
    if legacy_ref_cfg is not None:
        protected_legacy.add("hook_izleyici.py")
        print(tr["observer_kept_active"].format(script=legacy_obs, cfg=legacy_ref_cfg))

    # Pre-record recognized scripts have no stored install digest; verify and back up once before unlinking.
    modern_verify = (
        {name: digest for name, digest in hashes.items() if name not in protected_modern}
        if (modern_owned and not has_record)
        else None
    )
    modern_backups = (
        {
            name: digest
            for name, digest in hashes.items()
            if name not in protected_modern and name not in backed_up_modern
        }
        if (modern_owned and not has_record)
        else None
    )
    legacy_backups = (
        {name: digest for name, digest in legacy_hashes.items() if name not in protected_legacy}
        if legacy_owned
        else None
    )

    try:
        if install_dir.exists():
            remove_owned_app_files(
                install_dir,
                OWNED_MODERN_RUNTIME,
                OWNED_MODERN_USER_DATA,
                args.keep_data,
                protected_modern,
                tr,
                backup_before_unlink=modern_backups,
                verify_digest_before_unlink=modern_verify,
            )
        if legacy_owned and legacy_dir.exists():
            remove_owned_app_files(
                legacy_dir,
                OWNED_LEGACY_RUNTIME,
                OWNED_LEGACY_USER_DATA,
                args.keep_data,
                protected_legacy,
                tr,
                backup_before_unlink=legacy_backups,
                verify_digest_before_unlink=legacy_backups,
            )
    except Exception as err:
        sys.stderr.write(f"Error removing app files: {err}\n")
        return 1

    print("\n" + tr["done"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
