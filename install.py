#!/usr/bin/env python3
"""
AI Monitor / AI Izleme - Cross-Platform Installer (v1.0)
Windows, macOS, and Linux single-step installer for Google Antigravity,
OpenAI Codex, and Anthropic Claude Code.

- Pure Python standard library (zero external packages).
- Rejects symlink/junction/reparse roots, colliding config roots, non-finite JSON, and >2 MiB outputs.
- Non-destructive legacy preference copy (never deletes files from legacy ~/.ai-izleme).
- Exclusive unique backups, microsecond-window optimistic concurrency, and conflict-safe rollback.
- Strict handler & launcher ownership checks so foreign commands and shortcuts are never overwritten.
"""

from __future__ import annotations

import argparse
import base64
from datetime import datetime
import hashlib
import importlib.util
import json
import locale
import math
import os
from pathlib import Path, PurePosixPath
import plistlib
import re
import secrets
import shlex
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time

APP_DIR_NAME = ".ai-monitor"
LEGACY_DIR_NAME = ".ai-izleme"
CORE_FILES = ("ai_monitor.pyw", "hook_observer.py")
ALL_PLATFORMS = ("antigravity", "codex", "claude")
MAX_CONFIG_BYTES = 2 * 1024 * 1024
IPC_TOKEN_FILE = ".ipc_token"
HOOK_REGISTRY_FILE = ".registered_hooks.json"
INSTALLATION_FILE = ".installation.json"
LAUNCHER_HASHES_FILE = ".launcher_hashes.json"

FREEDESKTOP_RESERVED = set(' \t\n\r"\'\\><~|&;$*?#()`')
LNK_MAGIC_20 = (
    b"\x4c\x00\x00\x00"
    b"\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"
)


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
        "banner": "AI Monitor (v1.0) - Cross-Platform Installer",
        "os_info": "OS: {os_name} | Python: {py}",
        "install_dir": "Install folder: {path}",
        "dry_run_note": "[DRY RUN] Preview mode: no files, hooks, or shortcuts will be modified.",
        "dry_plan_copy": "[DRY RUN] Would install core files into: {path}",
        "dry_plan_migrate": "[DRY RUN] Would copy legacy preferences (keeping originals) from: {path}",
        "dry_plan_hook": "[DRY RUN] Would merge {plat} hooks into: {path}",
        "dry_plan_launcher": "[DRY RUN] Would create or update launcher: {path}",
        "missing_core": "Error: Required file not found next to install.py: {file}",
        "invalid_plat": "Error: Unknown platform(s) in --platforms: {bad}. Valid choices: antigravity, codex, claude.",
        "install_conflict": "Existing file is modified or unverified. No files changed. Check {path}",
        "unsafe_path": "Error: Refusing unsafe, colliding, or redirected (symlink/junction) path: {path}",
        "tk_warn": (
            "Warning: Python 'tkinter' module is not installed yet.\n"
            "  Ubuntu/Debian: sudo apt install python3-tk\n"
            "  Fedora:        sudo dnf install python3-tkinter\n"
            "  Arch Linux:    sudo pacman -S tk\n"
            "  macOS:         brew install python-tk"
        ),
        "detected_plats": "Target AI platforms: {plats}",
        "no_plats": "No Antigravity, Codex, or Claude folder detected yet. Installing core app only.",
        "confirm": "Proceed with installation? [Y/n]: ",
        "cancelled": "Installation cancelled. Nothing was changed.",
        "copied_files": "Installed core files to: {path}",
        "migrated_legacy": "Copied legacy preferences (originals preserved) from: {path}",
        "backup_created": "Backup saved: {path}",
        "hook_updated": "Connected hooks for {plat}: {path}",
        "hook_corrupt": "Error on {plat}: config cannot be safely merged ({reason}: {path}). Aborting without partial changes.",
        "write_failed": "Error: File write failed ({err}).",
        "rollback_conflict": "Notice: Kept {path} untouched during rollback because an external edit occurred; pre-install backup is at {bak}.",
        "rollback_failed": "Warning: Rollback could not restore {path} ({err}); backup remains at {bak}.",
        "shortcut_ok": "Created launcher: {path}",
        "shortcut_foreign": "Kept customized or unverified launcher: {path}",
        "shortcut_skip": "Note: Could not create launcher ({err}); you can run ai_monitor.pyw directly with Python.",
        "codex_note": (
            "Note for OpenAI Codex: Local session & SQLite monitoring works automatically.\n"
            "For hook events, enable hooks in Codex settings and approve/trust the hook entry if prompted (or check /hooks)."
        ),
        "launch_prompt": "Launch AI Monitor now? [Y/n]: ",
        "launched": "AI Monitor launched.",
        "done": "Installation complete! To uninstall later, run: {py_cmd} uninstall.py",
        "done_dry": "[DRY RUN] Preview complete. Run without --dry-run to apply.",
        "shortcut_name": "AI Monitor",
    },
    "tr": {
        "banner": "AI İzleme (v1.0) - Çapraz Platform Kurulum Aracı",
        "os_info": "Sistem: {os_name} | Python: {py}",
        "install_dir": "Kurulum klasörü: {path}",
        "dry_run_note": "[DENEME MODU] Önizleme: hiçbir dosya, kanca veya kısayol değiştirilmeyecek.",
        "dry_plan_copy": "[DENEME] Ana uygulama dosyaları şuraya kurulacak: {path}",
        "dry_plan_migrate": "[DENEME] Eski tercih dosyaları (asılları korunarak) şuradan kopyalanacak: {path}",
        "dry_plan_hook": "[DENEME] {plat} kancaları şu dosyaya eklenecek: {path}",
        "dry_plan_launcher": "[DENEME] Şu kısayol / başlatıcı oluşturulacak: {path}",
        "missing_core": "Hata: install.py yanında bulunması gereken dosya eksik: {file}",
        "invalid_plat": "Hata: --platforms içinde geçersiz ad: {bad}. Geçerli değerler: antigravity, codex, claude.",
        "install_conflict": "Değiştirilmiş veya doğrulanamayan dosya nedeniyle işlem durdu. Hiçbir değişiklik yapılmadı. Dosya: {path}",
        "unsafe_path": "Hata: Çakışan veya yönlendirilmiş (symlink/junction) güvensiz yol reddedildi: {path}",
        "tk_warn": (
            "Uyarı: Python 'tkinter' arayüz modülü kurulu değil.\n"
            "  Ubuntu/Debian: sudo apt install python3-tk\n"
            "  Fedora:        sudo dnf install python3-tkinter\n"
            "  Arch Linux:    sudo pacman -S tk\n"
            "  macOS:         brew install python-tk"
        ),
        "detected_plats": "Hedef yapay zekâ platformları: {plats}",
        "no_plats": "Bilgisayarda Antigravity, Codex veya Claude klasörü bulunamadı. Yalnızca ana uygulama kurulacak.",
        "confirm": "Kuruluma devam edilsin mi? [E/h]: ",
        "cancelled": "Kurulum iptal edildi. Hiçbir değişiklik yapılmadı.",
        "copied_files": "Ana uygulama dosyaları kuruldu: {path}",
        "migrated_legacy": "Eski tercihler (asılları korunarak) kopyalandı: {path}",
        "backup_created": "Mevcut ayar yedeklendi: {path}",
        "hook_updated": "{plat} kancaları bağlandı: {path}",
        "hook_corrupt": "Hata ({plat}): ayar dosyası güvenle birleştirilemiyor ({reason}: {path}). Yarım değişiklik bırakmadan durduruldu.",
        "write_failed": "Hata: Dosya yazma işlemi başarısız oldu ({err}).",
        "rollback_conflict": "Bilgi: Geri alma sırasında {path} dışarıdan değiştirildiği için son hâli korundu; kurulum öncesi yedek: {bak}.",
        "rollback_failed": "Uyarı: {path} geri yüklenemedi ({err}); yedek dosyası: {bak}.",
        "shortcut_ok": "Başlatıcı / kısayol oluşturuldu: {path}",
        "shortcut_foreign": "Özelleştirilmiş veya doğrulanamayan başlatıcı korundu: {path}",
        "shortcut_skip": "Not: Kısayol oluşturulamadı ({err}); ai_monitor.pyw dosyasını doğrudan Python ile açabilirsiniz.",
        "codex_note": (
            "OpenAI Codex notu: Yerel oturum ve SQLite takibi ek ayarsız çalışır.\n"
            "Kanca olayları için Codex ayarlarından hooks özelliğini açıp sorulduğunda kancayı onaylayabilirsiniz (/hooks)."
        ),
        "launch_prompt": "AI İzleme şimdi açılsın mı? [E/h]: ",
        "launched": "AI İzleme başlatıldı.",
        "done": "Kurulum tamamlandı! İleride kaldırmak için: {py_cmd} uninstall.py",
        "done_dry": "[DENEME] Önizleme tamamlandı. Uygulamak için --dry-run olmadan çalıştırın.",
        "shortcut_name": "AI İzleme",
    },
    "fa": {
        "banner": "پایش AI (v1.0) - نصب‌کننده چندسکویی",
        "os_info": "سیستم: {os_name} | پایتون: {py}",
        "install_dir": "پوشه نصب: {path}",
        "dry_run_note": "[حالت آزمایشی] پیش‌نمایش: هیچ فایل، هوک یا میانبری تغییر نخواهد کرد.",
        "dry_plan_copy": "[آزمایشی] فایل‌های اصلی در این مسیر نصب می‌شوند: {path}",
        "dry_plan_migrate": "[آزمایشی] تنظیمات قدیمی (با حفظ نسخه اصلی) کپی می‌شوند از: {path}",
        "dry_plan_hook": "[آزمایشی] هوک‌های {plat} در این فایل ادغام می‌شوند: {path}",
        "dry_plan_launcher": "[آزمایشی] این میانبر ساخته می‌شود: {path}",
        "missing_core": "خطا: فایل ضروری در کنار install.py یافت نشد: {file}",
        "invalid_plat": "خطا: نام نامعتبر در --platforms: {bad}. مقادیر مجاز: antigravity, codex, claude.",
        "install_conflict": "به دلیل وجود فایل تغییر یافته یا تأییدنشده عملیات متوقف شد. هیچ فایلی تغییر نکرد. مسیر: {path}",
        "unsafe_path": "خطا: مسیر ناامن، متداخل یا پیوندشده رد شد: {path}",
        "tk_warn": (
            "هشدار: ماژول 'tkinter' پایتون نصب نیست.\n"
            "  Ubuntu/Debian: sudo apt install python3-tk\n"
            "  Fedora:        sudo dnf install python3-tkinter\n"
            "  Arch Linux:    sudo pacman -S tk\n"
            "  macOS:         brew install python-tk"
        ),
        "detected_plats": "پلتفرم‌های هدف: {plats}",
        "no_plats": "پوشه Antigravity، Codex یا Claude پیدا نشد. فقط برنامه اصلی نصب می‌شود.",
        "confirm": "ادامه نصب؟ [Y/n]: ",
        "cancelled": "نصب لغو شد. هیچ تغییری اعمال نشد.",
        "copied_files": "فایل‌های اصلی نصب شدند: {path}",
        "migrated_legacy": "تنظیمات پیشین با حفظ اصل فایل کپی شدند: {path}",
        "backup_created": "نسخه پشتیبان ذخیره شد: {path}",
        "hook_updated": "هوک‌های {plat} متصل شدند: {path}",
        "hook_corrupt": "خطا در {plat}: فایل تنظیمات قابل ادغام ایمن نیست ({reason}: {path}). بدون تغییر ناقص متوقف شد.",
        "write_failed": "خطا در نوشتن فایل ({err}).",
        "rollback_conflict": "توجه: فایل {path} به دلیل تغییر بیرونی دست‌نخورده ماند؛ پشتیبان: {bak}.",
        "rollback_failed": "هشدار: بازگردانی {path} ممکن نشد ({err})؛ پشتیبان: {bak}.",
        "shortcut_ok": "میانبر ساخته شد: {path}",
        "shortcut_foreign": "میانبر سفارشی یا تأییدنشده حفظ شد: {path}",
        "shortcut_skip": "توجه: ساخت میانبر ممکن نشد ({err}).",
        "codex_note": "نکته برای OpenAI Codex: پایش نشست محلی خودکار است؛ برای هوک‌ها در صورت درخواست، هوک را در تنظیمات یا /hooks تایید کنید.",
        "launch_prompt": "پایش AI اکنون اجرا شود؟ [Y/n]: ",
        "launched": "پایش AI اجرا شد.",
        "done": "نصب با موفقیت انجام شد! برای حذف: {py_cmd} uninstall.py",
        "done_dry": "[آزمایشی] پیش‌نمایش کامل شد. برای اجرا بدون --dry-run اجرا کنید.",
        "shortcut_name": "AI Monitor",
    },
    "ja": {
        "banner": "AI モニター (v1.0) - クロスプラットフォームインストーラー",
        "os_info": "OS: {os_name} | Python: {py}",
        "install_dir": "インストール先: {path}",
        "dry_run_note": "[ドライラン] 事前確認モード: ファイル・フック・ランチャーは一切変更されません。",
        "dry_plan_copy": "[ドライラン] 本体ファイルの導入予定先: {path}",
        "dry_plan_migrate": "[ドライラン] 旧設定のコピー予定元（元ファイルは保持）: {path}",
        "dry_plan_hook": "[ドライラン] {plat} フックの統合予定先: {path}",
        "dry_plan_launcher": "[ドライラン] ランチャーの作成予定先: {path}",
        "missing_core": "エラー: install.py と同じフォルダに必要なファイルがありません: {file}",
        "invalid_plat": "エラー: --platforms に無効な名前があります: {bad}（有効値: antigravity, codex, claude）。",
        "install_conflict": "変更済みまたは未確認のファイルがあります。何も変更せずに中止しました。対象: {path}",
        "unsafe_path": "エラー: 競合またはリンク（symlink/junction）された安全でないパスを拒否しました: {path}",
        "tk_warn": (
            "警告: Python の 'tkinter' モジュールが見つかりません。\n"
            "  Ubuntu/Debian: sudo apt install python3-tk\n"
            "  Fedora:        sudo dnf install python3-tkinter\n"
            "  Arch Linux:    sudo pacman -S tk\n"
            "  macOS:         brew install python-tk"
        ),
        "detected_plats": "対象プラットフォーム: {plats}",
        "no_plats": "Antigravity / Codex / Claude の設定フォルダが見つかりません。本体のみ導入します。",
        "confirm": "インストールを続行しますか？ [Y/n]: ",
        "cancelled": "インストールを中止しました。変更はありません。",
        "copied_files": "本体ファイルを導入しました: {path}",
        "migrated_legacy": "旧バージョンの設定をコピーしました（元ファイルは保持）: {path}",
        "backup_created": "バックアップを作成しました: {path}",
        "hook_updated": "{plat} のフックを設定しました: {path}",
        "hook_corrupt": "エラー ({plat}): 既存設定を安全に統合できません ({reason}: {path})。変更せず中止しました。",
        "write_failed": "エラー: ファイル書き込みに失敗しました ({err})。",
        "rollback_conflict": "通知: 外部変更を検出したため {path} の上書きロールバックをスキップしました（バックアップ: {bak}）。",
        "rollback_failed": "警告: {path} のロールバックに失敗しました ({err})。バックアップ: {bak}。",
        "shortcut_ok": "ランチャーを作成しました: {path}",
        "shortcut_foreign": "変更済みまたは未確認のランチャーを保持しました: {path}",
        "shortcut_skip": "補足: ショートカット作成をスキップしました ({err})。",
        "codex_note": "OpenAI Codex 向けメモ: セッション監視は自動動作します。フック利用時は設定または /hooks で信頼承認を行ってください。",
        "launch_prompt": "今すぐ AI モニターを起動しますか？ [Y/n]: ",
        "launched": "AI モニターを起動しました。",
        "done": "インストールが完了しました。アンインストールは {py_cmd} uninstall.py を実行してください。",
        "done_dry": "[ドライラン] 事前確認が完了しました。適用するには --dry-run を外して実行してください。",
        "shortcut_name": "AI Monitor",
    },
}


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


def paths_overlap(a: Path, b: Path) -> bool:
    """True if resolved paths a and b are identical or one lies inside the other."""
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


def read_bounded_bytes(path: Path, max_bytes: int) -> tuple[bool, bytes]:
    """Reads up to max_bytes without allocating unbounded memory first."""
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


def ask_yes_no(prompt: str, lang: str) -> bool:
    """Interactive prompt; returns False on EOF so closed stdin never silently approves."""
    try:
        ans = input(prompt).strip().lower()
    except EOFError:
        return False
    if not ans:
        return True
    if lang == "tr":
        return ans in ("e", "evet", "y", "yes")
    return ans in ("y", "yes", "e", "evet")


def resolve_python_executables() -> tuple[str, str]:
    cur = Path(sys.executable).resolve()
    if sys.platform == "win32" and cur.name.lower() == "pythonw.exe":
        console = cur.with_name("python.exe")
        if console.is_file():
            cur = console
    return str(cur), _default_gui_python()


def is_safe_dir_target(path: Path, home: Path) -> bool:
    s = str(path)
    if not path.is_absolute() or s.startswith(("\\\\", "//")):
        return False
    if path.exists() and not path.is_dir():
        return False
    if has_reparse_chain(path, stop_at=home):
        return False
    return True


def resolve_validated_config_dir(env_name: str, default_path: Path, home: Path) -> tuple[bool, Path]:
    raw = os.environ.get(env_name, "").strip()
    p = Path(raw).expanduser() if raw else default_path
    return is_safe_dir_target(p, home), p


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


def ensure_ipc_token(install_dir: Path) -> str:
    tf = install_dir / IPC_TOKEN_FILE
    if tf.is_file() and not is_reparse_or_symlink(tf):
        ok_b, raw = read_bounded_bytes(tf, 256)
        if ok_b:
            tok = raw.decode("ascii", errors="ignore").strip()
            if len(tok) >= 16 and re.fullmatch(r"[A-Za-z0-9]+", tok):
                return tok
    tok = secrets.token_hex(16)
    atomic_write_bytes(tf, (tok + "\n").encode("ascii"), mode_600=True)
    return tok


def stop_running_instance(home: Path, port: int = WAKE_PORT) -> bool:
    """Cleanly closes any running AI Monitor window using token-authenticated local UDP."""
    msgs = [f"AI_MONITOR_QUIT:{tok}".encode("ascii") for tok in read_ipc_tokens(home)]
    if not msgs:
        return False

    stopped = False
    for msg in msgs:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.settimeout(0.35)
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


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def atomic_write_bytes(
    target: Path,
    payload: bytes,
    mode_600: bool = False,
    expected_orig_bytes: bytes | None = None,
) -> None:
    """Writes target atomically via same-directory temp file; checks expected_orig_bytes right before replace."""
    if is_reparse_or_symlink(target) or is_reparse_or_symlink(target.parent):
        raise OSError(f"Refusing to write through symlink/junction: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=target.stem + "_", suffix=".tmp", dir=str(target.parent))
    try:
        if mode_600 and sys.platform != "win32":
            try:
                os.chmod(tmp_path, 0o600)
            except Exception:
                pass
        with os.fdopen(fd, "wb") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())

        last_err: OSError | None = None
        for _ in range(6):
            if expected_orig_bytes is not None:
                if target.exists():
                    if not target.is_file() or is_reparse_or_symlink(target):
                        raise OSError(f"Unsafe target state before replace: {target}")
                    ok_cur, cur_bytes = read_bounded_bytes(target, MAX_CONFIG_BYTES + 65536)
                    if not ok_cur or cur_bytes != expected_orig_bytes:
                        raise OSError(f"Concurrent external modification detected on {target}")
                elif expected_orig_bytes != b"":
                    raise OSError(f"Target disappeared during merge: {target}")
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


def serialize_json_checked(data: dict) -> bytes:
    """Serializes standard finite JSON and enforces MAX_CONFIG_BYTES."""
    text = json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
    raw = text.encode("utf-8")
    if len(raw) > MAX_CONFIG_BYTES:
        raise ValueError(f"serialized JSON ({len(raw)} bytes) exceeds {MAX_CONFIG_BYTES}-byte safety limit")
    return raw


def atomic_write_json(target: Path, data: dict, expected_orig_bytes: bytes | None = None) -> bytes:
    payload = serialize_json_checked(data)
    atomic_write_bytes(target, payload, expected_orig_bytes=expected_orig_bytes)
    return payload


def migrate_legacy_install(home: Path, install_dir: Path) -> bool:
    """Non-destructively copies valid legacy ~/.ai-izleme preferences into ~/.ai-monitor if absent.
    Never deletes any file in ~/.ai-izleme so concurrent edits or active legacy hooks cannot be harmed."""
    legacy_dir = home / LEGACY_DIR_NAME
    if not legacy_dir.is_dir() or has_reparse_chain(legacy_dir, stop_at=home):
        return False

    data_pairs = (
        ("ayarlar.json", "settings.json"),
        ("yerel_aciklamalar.json", "local_descriptions.json"),
    )
    copied_any = False
    install_dir.mkdir(parents=True, exist_ok=True)
    for old_name, new_name in data_pairs:
        src = legacy_dir / old_name
        dst = install_dir / new_name
        if dst.exists() or not src.is_file() or is_reparse_or_symlink(src):
            continue
        ok_j, _reason, _parsed, src_bytes = load_json_strict(src)
        if not ok_j or not src_bytes:
            continue
        try:
            atomic_write_bytes(dst, src_bytes, expected_orig_bytes=b"")
            ok_d, dst_bytes = read_bounded_bytes(dst, MAX_CONFIG_BYTES)
            if ok_d and sha256_bytes(src_bytes) == sha256_bytes(dst_bytes):
                copied_any = True
        except Exception:
            pass
    return copied_any


def _validate_registered_hook_entry(
    raw_item: object,
    install_dir: Path,
    home: Path,
    reg_file: Path,
    expected_plat: str | None = None,
) -> Path:
    """Validates a single .registered_hooks.json entry identically to uninstall.py."""
    allowed_names_by_plat = {"antigravity": "hooks.json", "codex": "hooks.json", "claude": "settings.json"}
    allowed_any_names = {"hooks.json", "settings.json"}
    if not isinstance(raw_item, str) or not raw_item.strip():
        raise OSError(f"Invalid entry in hook registry {reg_file}")
    p = Path(raw_item.strip())
    if not p.is_absolute() or str(p).startswith(("\\\\", "//")):
        raise OSError(f"Non-local registered path in {reg_file}: {raw_item}")
    if expected_plat is not None:
        if p.name != allowed_names_by_plat[expected_plat]:
            raise OSError(f"Non-standard config filename for {expected_plat} in {reg_file}: {raw_item}")
    elif p.name not in allowed_any_names:
        raise OSError(f"Non-standard registered config filename in {reg_file}: {raw_item}")
    if not is_safe_dir_target(p.parent, home) or is_reparse_or_symlink(p):
        raise OSError(f"Redirected or unsafe registered path in {reg_file}: {raw_item}")
    legacy_dir = home / LEGACY_DIR_NAME
    if any(paths_overlap(app_r, p.parent) for app_r in (install_dir, legacy_dir)):
        raise OSError(f"Colliding registered path in {reg_file}: {raw_item}")
    return p


def _load_and_validate_hook_registry(
    install_dir: Path,
    home: Path,
) -> tuple[dict[str, set[str]], set[str], bytes]:
    """Reads and strictly validates any pre-existing .registered_hooks.json (supports valid legacy configs-only format)."""
    reg_file = install_dir / HOOK_REGISTRY_FILE
    by_plat: dict[str, set[str]] = {p: set() for p in ALL_PLATFORMS}
    existing: set[str] = set()
    orig_b = b""
    if reg_file.exists() or is_reparse_or_symlink(reg_file):
        ok_r, rsn, data, orig_b = load_json_strict(reg_file)
        if not ok_r:
            raise OSError(f"Cannot read hook registry {reg_file}: {rsn}")
        if "configs" not in data or not set(data.keys()).issubset({"configs", "by_platform"}):
            raise OSError(f"Unrecognized hook registry schema in {reg_file}")
        cfgs = data.get("configs")
        if not isinstance(cfgs, list):
            raise OSError(f"Corrupt hook registry schema in {reg_file}")
        for item in cfgs:
            vp = _validate_registered_hook_entry(item, install_dir, home, reg_file, expected_plat=None)
            existing.add(os.path.normpath(str(vp)))
        raw_bp = data.get("by_platform")
        if raw_bp is not None:
            if not isinstance(raw_bp, dict):
                raise OSError(f"Corrupt by_platform in {reg_file}")
            for pk, plist in raw_bp.items():
                if pk not in ALL_PLATFORMS or not isinstance(plist, list):
                    raise OSError(f"Corrupt by_platform entry in {reg_file}")
                for item in plist:
                    vp = _validate_registered_hook_entry(item, install_dir, home, reg_file, expected_plat=pk)
                    norm_i = os.path.normpath(str(vp))
                    by_plat[pk].add(norm_i)
                    existing.add(norm_i)
    return by_plat, existing, orig_b


def validate_existing_hook_registry(install_dir: Path, home: Path) -> tuple[bool, str]:
    """Pre-flight validation so install.py and uninstall.py agree fail-closed on pre-existing registries."""
    try:
        _load_and_validate_hook_registry(install_dir, home)
        return True, ""
    except Exception as exc:
        return False, str(exc)


def record_registered_hooks(
    install_dir: Path,
    newly_written: list[tuple[str, Path]],
    home: Path | None = None,
    remove_paths: list[Path] | None = None,
) -> list[Path]:
    """Records managed (platform, config_path) pairs fail-closed; returns paths newly added in this call."""
    h_ref = home if home is not None else install_dir.parent
    reg_file = install_dir / HOOK_REGISTRY_FILE
    by_plat, existing, orig_b = _load_and_validate_hook_registry(install_dir, h_ref)
    pre_existing_cmp = {os.path.normcase(x) for x in existing}
    newly_added: list[Path] = []
    for plat_key, p in newly_written:
        if plat_key not in ALL_PLATFORMS:
            raise OSError(f"Unknown platform in hook registry: {plat_key}")
        vp = _validate_registered_hook_entry(str(p), install_dir, h_ref, reg_file, expected_plat=plat_key)
        norm_p = os.path.normpath(str(vp))
        if os.path.normcase(norm_p) not in pre_existing_cmp:
            newly_added.append(p)
        existing.add(norm_p)
        by_plat[plat_key].add(norm_p)
    if remove_paths:
        for rp in remove_paths:
            norm_r = os.path.normpath(str(rp))
            existing.discard(norm_r)
            for s in by_plat.values():
                s.discard(norm_r)
    atomic_write_json(
        reg_file,
        {
            "configs": sorted(existing),
            "by_platform": {k: sorted(v) for k, v in by_plat.items() if v},
        },
        expected_orig_bytes=orig_b if reg_file.exists() else b"",
    )
    return newly_added


def get_windows_special_folders(home: Path) -> tuple[Path, Path]:
    appdata = Path(os.environ.get("APPDATA", str(home / "AppData" / "Roaming")))
    default_start = appdata / "Microsoft" / "Windows" / "Start Menu" / "Programs"
    default_desk = home / "Desktop"
    if sys.platform != "win32":
        return default_start, default_desk
    start_dir = default_start
    desk_dir = default_desk
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
        ) as key:
            for reg_name, setter in (("Programs", "start"), ("Desktop", "desk")):
                try:
                    raw_val, _ = winreg.QueryValueEx(key, reg_name)
                    if isinstance(raw_val, str) and raw_val.strip():
                        expanded = Path(os.path.expandvars(raw_val.strip()))
                        if (
                            expanded.is_absolute()
                            and not str(expanded).startswith(("\\\\", "//"))
                            and expanded.is_dir()
                            and not is_reparse_or_symlink(expanded)
                        ):
                            if setter == "start":
                                start_dir = expanded
                            else:
                                desk_dir = expanded
                except Exception:
                    pass
    except Exception:
        pass
    return start_dir, desk_dir


def get_linux_applications_dir(home: Path) -> Path:
    xdg = os.environ.get("XDG_DATA_HOME", "").strip()
    if xdg:
        xp = Path(xdg).expanduser()
        if xp.is_absolute() and not str(xp).startswith(("\\\\", "//")) and not is_reparse_or_symlink(xp):
            return xp / "applications"
    return home / ".local" / "share" / "applications"


def format_shell_hook_command(hook_py: str, hook_script: Path, platform_name: str) -> str:
    sc_str = str(hook_script)
    if sys.platform == "win32":
        return f'"{hook_py}" "{sc_str}" --platform {platform_name}'
    return f"{shlex.quote(hook_py)} {shlex.quote(sc_str)} --platform {platform_name}"


def create_unique_backup(path: Path) -> Path | None:
    """Creates an exclusive, non-overwriting backup verified by SHA-256."""
    if not path.exists():
        return None
    if not path.is_file() or is_reparse_or_symlink(path):
        raise OSError(f"Refusing backup of non-regular file: {path}")
    ok_b, src_bytes = read_bounded_bytes(path, MAX_CONFIG_BYTES)
    if not ok_b:
        raise OSError(f"Cannot read {path} for backup")
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    for idx in range(100):
        suffix = f".bak-{stamp}" if idx == 0 else f".bak-{stamp}-{idx}"
        bak = path.with_name(f"{path.name}{suffix}")
        try:
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            fd = os.open(str(bak), flags, 0o600)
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
    raise OSError(f"Could not allocate unique backup name for {path}")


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


def load_json_strict(path: Path) -> tuple[bool, str, dict, bytes]:
    """Returns (ok, reason, parsed_dict, original_bytes). Rejects duplicate keys, Infinity/NaN/1e400, >2 MiB."""
    if not path.exists():
        return True, "", {}, b""
    if is_reparse_or_symlink(path) or not path.is_file():
        return False, "symlink/junction or non-regular file", {}, b""
    ok_b, raw_bytes = read_bounded_bytes(path, MAX_CONFIG_BYTES)
    if not ok_b:
        return False, "file exceeds 2 MiB limit or is unreadable", {}, b""
    try:
        raw_text = raw_bytes.decode("utf-8-sig")
        if not raw_text.strip():
            return True, "", {}, raw_bytes
        parsed = json.loads(
            raw_text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_nonfinite_constant,
            parse_float=_parse_finite_float,
        )
        if isinstance(parsed, dict):
            return True, "", parsed, raw_bytes
        return False, "JSON root is not an object", {}, raw_bytes
    except ValueError as exc:
        return False, str(exc), {}, raw_bytes
    except Exception:
        return False, "invalid UTF-8 or JSON syntax", {}, raw_bytes


def read_installation(install_dir: Path) -> tuple[dict[str, str], bytes]:
    """Only the fixed pair of core files may appear in an installation record."""
    record = install_dir / INSTALLATION_FILE
    if not record.exists() and not is_reparse_or_symlink(record):
        return {}, b""
    status, _, data, raw = load_json_strict(record)
    digests = data.get("core_sha256")
    if (
        not status
        or set(data) != {"format", "core_sha256"}
        or data["format"] != "ai-monitor-v1"
        or not isinstance(digests, dict)
        or set(digests) != set(CORE_FILES)
        or not all(isinstance(v, str) and re.fullmatch(r"[a-f0-9]{64}", v) for v in digests.values())
    ):
        raise OSError(str(record))
    return digests, raw


def has_previous_install(folder: Path, scripts: tuple[str, str] = CORE_FILES) -> bool:
    """Recognize pre-record installations by both scripts, not by directory or settings names."""
    for name, marker in zip(scripts, (b"class IzlemePanosuApp", b"def process_event(")):
        source = folder / name
        if not source.is_file() or is_reparse_or_symlink(source):
            return False
        ok, content = read_bounded_bytes(source, MAX_CONFIG_BYTES)
        if not ok or marker not in content or not any(label in content for label in (b"AI Monitor", b"AI Izleme", "AI İzleme".encode())):
            return False
    return True


def plan_core_install(src_dir: Path, install_dir: Path) -> tuple[dict[str, tuple[bytes, bytes]], bytes]:
    """Check both scripts and file collisions before stopping a running instance or writing anything."""
    hashes, prior = read_installation(install_dir)
    previous = bool(hashes) or has_previous_install(install_dir)
    if not previous:
        # Without ownership evidence the UI must not adopt someone else's profile on first launch.
        reserved = (
            "settings.json", "local_descriptions.json", "skill_hashes.json", "last_active.json", IPC_TOKEN_FILE,
            *(f"state_{p}.json" for p in ALL_PLATFORMS),
            *(f".lock_{p}" for p in ALL_PLATFORMS),
        )
        for name in reserved:
            path = install_dir / name
            if path.exists() or is_reparse_or_symlink(path):
                raise OSError(str(path))
    plan: dict[str, tuple[bytes, bytes]] = {}
    for name in CORE_FILES:
        source = src_dir / name
        ok, package = read_bounded_bytes(source, MAX_CONFIG_BYTES)
        if not ok or not package:
            raise OSError(str(source))
        target = install_dir / name
        original = b""
        if target.exists() or is_reparse_or_symlink(target):
            if not target.is_file() or is_reparse_or_symlink(target):
                raise OSError(str(target))
            ok, original = read_bounded_bytes(target, MAX_CONFIG_BYTES)
            if not ok or not original:
                raise OSError(str(target))
            if original != package and (not previous or (hashes and sha256_bytes(original) != hashes[name])):
                raise OSError(str(target))
        plan[name] = (package, original)
    return plan, prior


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
    """Splits Windows, POSIX, or Freedesktop Exec command strings without mangling Windows backslashes (e.g. \\$dir)."""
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


def _extract_platform_tail(tokens: list[str]) -> str | None:
    if not tokens:
        return ""
    if len(tokens) == 2 and tokens[0] == "--platform" and tokens[1].lower() in ALL_PLATFORMS:
        return tokens[1].lower()
    if len(tokens) == 1 and tokens[0].startswith("--platform="):
        p = tokens[0].split("=", 1)[1].lower()
        return p if p in ALL_PLATFORMS else None
    return None


def _allowed_observer_paths(home: Path) -> set[str]:
    cs = _is_case_sensitive_home(home)
    targets: set[str] = set()
    for dname, sname in (
        (APP_DIR_NAME, "hook_observer.py"),
        (LEGACY_DIR_NAME, "hook_izleyici.py"),
        (APP_DIR_NAME, "hook_izleyici.py"),
    ):
        targets.add(_norm_cmp_path(str(home / dname / sname), cs))
    return targets


def is_our_single_handler(
    handler: object,
    home: Path,
    expected_platform: str | None = None,
) -> bool:
    """Matches ONLY an AI Monitor hook handler targeting this user's script (and expected_platform if given)."""
    if not isinstance(handler, dict):
        return False
    htype = handler.get("type")
    if htype is not None and htype != "command":
        return False
    cmd = handler.get("command")
    if not isinstance(cmd, str) or not cmd.strip() or "\n" in cmd or "\r" in cmd:
        return False

    cs = _is_case_sensitive_home(home)
    allowed = _allowed_observer_paths(home)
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


def is_our_antigravity_block(block: object, home: Path) -> bool:
    """Requires at least one verified AI Monitor Antigravity handler and zero foreign handlers."""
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


def prepare_antigravity_merge(cfg_path: Path, cmd: str, home: Path) -> tuple[bool, str, dict, bytes, bytes]:
    ok, reason, data, orig_bytes = load_json_strict(cfg_path)
    if not ok:
        return False, reason, {}, b"", b""
    for key in ("ai-monitor", "ai-izleme"):
        if key in data and not is_our_antigravity_block(data[key], home):
            return False, f"existing '{key}' block belongs to another tool", {}, b"", b""
    prev_blk = data.get("ai-monitor") if "ai-monitor" in data else data.get("ai-izleme")
    prev_enabled = False if (isinstance(prev_blk, dict) and prev_blk.get("enabled") is False) else True
    merged = dict(data)
    merged.pop("ai-izleme", None)
    merged["ai-monitor"] = {
        "enabled": prev_enabled,
        "SessionStart": [{"type": "command", "command": cmd, "timeout": 5}],
        "PreInvocation": [{"type": "command", "command": cmd, "timeout": 5}],
        "PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": cmd, "timeout": 5}]}],
        "PostToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": cmd, "timeout": 5}]}],
        "Stop": [{"type": "command", "command": cmd, "timeout": 5}],
    }
    try:
        planned = serialize_json_checked(merged)
    except ValueError as exc:
        return False, str(exc), {}, b"", b""
    return True, "", merged, orig_bytes, planned


def _validate_grouped_hooks_schema(hooks_obj: dict) -> tuple[bool, str]:
    for ev_name, entries in hooks_obj.items():
        if not isinstance(entries, list):
            return False, f"'hooks.{ev_name}' is not a list"
        for grp in entries:
            if not isinstance(grp, dict):
                return False, f"entry in 'hooks.{ev_name}' is not an object"
            if "hooks" in grp:
                inner = grp.get("hooks")
                if not isinstance(inner, list):
                    return False, f"inner 'hooks' in 'hooks.{ev_name}' is not a list"
                for h in inner:
                    if not isinstance(h, dict):
                        return False, f"handler in 'hooks.{ev_name}' is not an object"
    return True, ""


def prepare_grouped_hooks_merge(
    cfg_path: Path,
    our_handler: dict,
    tool_matcher: str,
    home: Path,
    platform_name: str | None = None,
) -> tuple[bool, str, dict, bytes, bytes]:
    ok, reason, data, orig_bytes = load_json_strict(cfg_path)
    if not ok:
        return False, reason, {}, b"", b""
    if "hooks" in data and not isinstance(data["hooks"], dict):
        return False, "'hooks' field is not an object", {}, b"", b""

    old_hooks = data.get("hooks")
    if isinstance(old_hooks, dict):
        ok_s, rsn_s = _validate_grouped_hooks_schema(old_hooks)
        if not ok_s:
            return False, rsn_s, {}, b"", b""

    merged = dict(data)
    hooks: dict[str, object] = dict(old_hooks) if isinstance(old_hooks, dict) else {}
    merged["hooks"] = hooks

    events: list[tuple[str, str | None]] = [
        ("SessionStart", None),
        ("UserPromptSubmit", None),
        ("PreToolUse", tool_matcher),
        ("PostToolUse", tool_matcher),
        ("SubagentStart", None),
        ("SubagentStop", None),
        ("Stop", None),
    ]

    for ev_name, matcher in events:
        existing = hooks.get(ev_name)
        cleaned_groups: list[object] = []
        if isinstance(existing, list):
            for grp in existing:
                assert isinstance(grp, dict)
                if "hooks" in grp:
                    inner = grp["hooks"]
                    assert isinstance(inner, list)
                    if not inner:
                        # Pre-existing empty group belongs to user; preserve untouched
                        cleaned_groups.append(grp)
                        continue
                    kept_inner = [
                        h for h in inner if not is_our_single_handler(h, home, expected_platform=platform_name)
                    ]
                    if kept_inner:
                        if len(kept_inner) == len(inner):
                            cleaned_groups.append(grp)
                        else:
                            new_grp = dict(grp)
                            new_grp["hooks"] = kept_inner
                            cleaned_groups.append(new_grp)
                elif not is_our_single_handler(grp, home, expected_platform=platform_name):
                    cleaned_groups.append(grp)

        new_entry: dict[str, object] = {"hooks": [dict(our_handler)]}
        if matcher is not None:
            new_entry = {"matcher": matcher, "hooks": [dict(our_handler)]}
        cleaned_groups.append(new_entry)
        hooks[ev_name] = cleaned_groups

    try:
        planned = serialize_json_checked(merged)
    except ValueError as exc:
        return False, str(exc), {}, b"", b""
    return True, "", merged, orig_bytes, planned


def escape_freedesktop_exec_arg(arg: str) -> str:
    """Encodes a single argument for Desktop Entry Exec= (3-layer spec: %% field codes, Exec quotes, INI string)."""
    if "\n" in arg or "\r" in arg:
        raise ValueError("Newline characters are not permitted in Desktop Entry Exec paths")
    escaped = arg.replace("%", "%%")
    if any(ch in FREEDESKTOP_RESERVED for ch in escaped):
        inner = (
            escaped.replace("\\", "\\\\")
            .replace('"', '\\"')
            .replace("$", "\\$")
            .replace("`", "\\`")
        )
        quoted = f'"{inner}"'
    else:
        quoted = escaped
    return quoted.replace("\\", "\\\\")


def _unescape_desktop_entry_string(raw_val: str) -> str | None:
    """Stage 1 of Freedesktop Desktop Entry spec: unescapes INI string value (\\s, \\n, \\t, \\r, \\\\)."""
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
    """Three-stage Freedesktop Desktop Entry Exec tokenizer (INI string -> Exec quotes/escapes -> %% field codes)."""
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
    """Parses [MS-SHLLINK] target, args, Description, WorkingDir, IconLocation, IconIndex, ShowCommand, and HotKey."""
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
        not status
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


def _record_launcher(home: Path, cand: Path, generated: bytes) -> None:
    # Record only the bytes we generated, never a subsequent edit read back from the target.
    hashes, prior = _load_launcher_hashes(home)
    hashes[_launcher_key(cand)] = sha256_bytes(generated)
    atomic_write_json(home / APP_DIR_NAME / LAUNCHER_HASHES_FILE, {"sha256": hashes}, expected_orig_bytes=prior)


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


def create_windows_shortcut(lnk_path: Path, target_exe: str, app_script: Path, work_dir: Path, home: Path) -> bool:
    if has_reparse_chain(lnk_path, stop_at=home):
        return False
    original = b""
    if lnk_path.exists():
        ok, original = read_bounded_bytes(lnk_path, 65536)
        if not ok or not is_owned_launcher(lnk_path, home):
            return False
    _load_launcher_hashes(home)
    lnk_path.parent.mkdir(parents=True, exist_ok=True)
    # WScript can replace characters outside the Windows code page with '?'.
    # The Shell automation interface preserves Unicode in the path and arguments.
    if all(str(value).isascii() for value in (lnk_path.parent, target_exe, app_script, work_dir)):
        open_link = (
            "$ws = New-Object -ComObject WScript.Shell; "
            "$sc = $ws.CreateShortcut($env:AIM_LNK); "
            "$sc.TargetPath = $env:AIM_TARGET; "
        )
    else:
        open_link = (
            "$shell = New-Object -ComObject Shell.Application; "
            "$folder = $shell.NameSpace([IO.Path]::GetDirectoryName($env:AIM_LNK)); "
            "$sc = $folder.ParseName([IO.Path]::GetFileName($env:AIM_LNK)).GetLink; "
            "$sc.Path = $env:AIM_TARGET; "
        )
    ps_script = "$ErrorActionPreference = 'Stop'; " + open_link + (
        "$sc.Arguments = $env:AIM_ARGS; "
        "$sc.WorkingDirectory = $env:AIM_WD; "
        "$sc.Description = 'AI Monitor / AI Izleme'; "
        "$sc.Save()"
    )
    encoded = base64.b64encode(ps_script.encode("utf-16le")).decode("ascii")
    env = os.environ.copy()
    env["AIM_TARGET"] = target_exe
    env["AIM_ARGS"] = f'"{app_script}"'
    env["AIM_WD"] = str(work_dir)
    # Let WScript save to a sibling, then recheck the old bytes before replacing the shortcut.
    fd, temp_name = tempfile.mkstemp(suffix=".lnk", dir=lnk_path.parent)
    os.close(fd)
    staged = Path(temp_name)
    try:
        env["AIM_LNK"] = str(staged)
        subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
            check=True, capture_output=True, env=env, timeout=15,
        )
        ok, generated = read_bounded_bytes(staged, 65536)
        details = _parse_ms_shllink_details(generated) if ok else None
        if (
            details is None
            or _norm_cmp_path(details[0]) != _norm_cmp_path(target_exe)
            or details[1] != env["AIM_ARGS"]
            or _norm_cmp_path(details[3]) != _norm_cmp_path(str(work_dir))
        ):
            return False
        atomic_write_bytes(lnk_path, generated, expected_orig_bytes=original)
        _record_launcher(home, lnk_path, generated)
    finally:
        staged.unlink(missing_ok=True)
    return True


def create_macos_app_bundle(home: Path, gui_py: str, app_script: Path, app_title: str) -> tuple[bool, Path]:
    bundle = home / "Applications" / f"{app_title}.app"
    orig_launch = b""
    orig_plist = b""
    if has_reparse_chain(bundle / "Contents" / "MacOS", stop_at=home):
        return False, bundle
    if bundle.exists():
        ok_l, orig_launch = read_bounded_bytes(bundle / "Contents" / "MacOS" / "launch", 16384)
        ok_p, orig_plist = read_bounded_bytes(bundle / "Contents" / "Info.plist", 65536)
        if not ok_l or not ok_p or not is_owned_launcher(bundle, home):
            return False, bundle
    _load_launcher_hashes(home)
    macos_dir = bundle / "Contents" / "MacOS"
    macos_dir.mkdir(parents=True, exist_ok=True)
    launcher = macos_dir / "launch"
    launch_bytes = _macos_launch_bytes(gui_py, str(app_script))
    atomic_write_bytes(launcher, launch_bytes, expected_orig_bytes=orig_launch)
    launcher.chmod(launcher.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    plist_dict = {
        "CFBundleExecutable": "launch",
        "CFBundleName": app_title,
        "CFBundleIdentifier": "org.ai-monitor.app",
        "CFBundleVersion": "1.0",
        "LSUIElement": False,
    }
    plist_bytes = plistlib.dumps(plist_dict)
    atomic_write_bytes(bundle / "Contents" / "Info.plist", plist_bytes, expected_orig_bytes=orig_plist)
    _record_launcher(home, bundle, plist_bytes + b"\x00" + launch_bytes)
    return True, bundle


def create_linux_desktop_entry(home: Path, gui_py: str, app_script: Path) -> tuple[bool, Path]:
    apps_dir = get_linux_applications_dir(home)
    desktop_file = apps_dir / "ai-monitor.desktop"
    orig_desk = b""
    if has_reparse_chain(desktop_file, stop_at=home):
        return False, desktop_file
    if desktop_file.exists():
        ok_d, orig_desk = read_bounded_bytes(desktop_file, 16384)
        if not ok_d or not is_owned_launcher(desktop_file, home):
            return False, desktop_file
    _load_launcher_hashes(home)
    apps_dir.mkdir(parents=True, exist_ok=True)
    py_q = escape_freedesktop_exec_arg(gui_py)
    sc_q = escape_freedesktop_exec_arg(str(app_script))
    content = (
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=AI Monitor\n"
        "Name[tr]=AI İzleme\n"
        "Name[fa]=پایش AI\n"
        "Name[ja]=AI モニター\n"
        "Comment=Lightweight monitor for Antigravity, OpenAI Codex, and Claude Code\n"
        f"Exec={py_q} {sc_q}\n"
        "Terminal=false\n"
        "Categories=Development;Utility;\n"
    )
    generated = content.encode("utf-8")
    atomic_write_bytes(desktop_file, generated, expected_orig_bytes=orig_desk)
    _record_launcher(home, desktop_file, generated)
    return True, desktop_file


def detect_platforms(home: Path, codex_cfg: Path, claude_cfg: Path) -> list[str]:
    found: list[str] = []
    if (home / ".gemini").is_dir():
        found.append("antigravity")
    if codex_cfg.is_dir():
        found.append("codex")
    if claude_cfg.is_dir():
        found.append("claude")
    return found


def planned_launcher_paths(home: Path, shortcut_title: str, no_desktop: bool) -> list[Path]:
    if sys.platform == "win32":
        start_dir, desk_dir = get_windows_special_folders(home)
        out = [start_dir / f"{shortcut_title}.lnk"]
        if not no_desktop and desk_dir.is_dir():
            out.append(desk_dir / f"{shortcut_title}.lnk")
        return out
    if sys.platform == "darwin":
        return [home / "Applications" / f"{shortcut_title}.app"]
    return [get_linux_applications_dir(home) / "ai-monitor.desktop"]


def validate_distinct_roots(home: Path, install_dir: Path, gemini_cfg: Path, codex_cfg: Path, claude_cfg: Path) -> Path | None:
    """Returns the offending Path if install_dir/legacy_dir collides with any platform config root or two config files collide."""
    legacy_dir = home / LEGACY_DIR_NAME
    for app_root in (install_dir, legacy_dir):
        for plat_root in (gemini_cfg, gemini_cfg.parent, codex_cfg, claude_cfg):
            if paths_overlap(app_root, plat_root):
                return plat_root
    cfg_targets = [
        gemini_cfg / "hooks.json",
        codex_cfg / "hooks.json",
        claude_cfg / "settings.json",
    ]
    seen_targets: set[str] = set()
    for ct in cfg_targets:
        key = os.path.normcase(str(ct.resolve(strict=False)))
        if key in seen_targets:
            return ct
        seen_targets.add(key)
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description="AI Monitor / AI Izleme Installer (v1.0)")
    parser.add_argument("--yes", "-y", action="store_true", help="Skip confirmation prompts")
    parser.add_argument("--dry-run", action="store_true", help="Show planned actions without writing")
    parser.add_argument("--no-launch", action="store_true", help="Do not launch app after install")
    parser.add_argument("--no-desktop", action="store_true", help="Skip Desktop shortcut on Windows")
    parser.add_argument("--platforms", default=None, help="Comma-separated list: antigravity,codex,claude")
    parser.add_argument("--lang", choices=tuple(MESSAGES.keys()), default="", help="Override CLI language")
    args = parser.parse_args()

    lang = args.lang or detect_language()
    tr = MESSAGES.get(lang, MESSAGES["en"])

    explicit_platforms: list[str] | None = None
    if args.platforms is not None:
        raw_segments = [p.strip().lower() for p in args.platforms.split(",")]
        if not raw_segments or any(not p for p in raw_segments):
            sys.stderr.write(tr["invalid_plat"].format(bad=args.platforms or "(empty)") + "\n")
            return 2
        invalid = [p for p in raw_segments if p not in ALL_PLATFORMS]
        if invalid:
            sys.stderr.write(tr["invalid_plat"].format(bad=", ".join(invalid)) + "\n")
            return 2
        explicit_platforms = list(dict.fromkeys(raw_segments))

    src_dir = Path(__file__).resolve().parent
    for fname in CORE_FILES:
        if not (src_dir / fname).is_file():
            sys.stderr.write(tr["missing_core"].format(file=fname) + "\n")
            return 1

    home = Path.home()
    if not home.is_absolute() or str(home).startswith(("\\\\", "//")) or has_reparse_chain(home):
        sys.stderr.write(tr["unsafe_path"].format(path=home) + "\n")
        return 1

    install_dir = home / APP_DIR_NAME
    gemini_cfg = home / ".gemini" / "config"
    ok_cx, codex_cfg = resolve_validated_config_dir("CODEX_HOME", home / ".codex", home)
    ok_cl, claude_cfg = resolve_validated_config_dir("CLAUDE_CONFIG_DIR", home / ".claude", home)
    for ok_flag, candidate in (
        (is_safe_dir_target(install_dir, home), install_dir),
        (is_safe_dir_target(gemini_cfg, home), gemini_cfg),
        (ok_cx, codex_cfg),
        (ok_cl, claude_cfg),
    ):
        if not ok_flag:
            sys.stderr.write(tr["unsafe_path"].format(path=candidate) + "\n")
            return 1

    colliding = validate_distinct_roots(home, install_dir, gemini_cfg, codex_cfg, claude_cfg)
    if colliding is not None:
        sys.stderr.write(tr["unsafe_path"].format(path=colliding) + "\n")
        return 1

    if explicit_platforms is not None:
        selected = explicit_platforms
    else:
        selected = detect_platforms(home, codex_cfg, claude_cfg)

    hook_py, gui_py = resolve_python_executables()
    os_label = {"win32": "Windows", "darwin": "macOS"}.get(sys.platform, "Linux")

    print("=" * 56)
    print(tr["banner"])
    print("=" * 56)
    print(tr["os_info"].format(os_name=os_label, py=hook_py))
    print(tr["install_dir"].format(path=install_dir))
    if args.dry_run:
        print(tr["dry_run_note"])

    if importlib.util.find_spec("tkinter") is None:
        print("\n" + tr["tk_warn"] + "\n")

    if selected:
        print(tr["detected_plats"].format(plats=", ".join(selected)))
    else:
        print(tr["no_plats"])

    hook_script = install_dir / "hook_observer.py"
    app_script = install_dir / "ai_monitor.pyw"

    # Pre-validate ALL target hook files & output byte limits before writing anything to disk
    hook_plans: list[tuple[str, str, Path, dict, bytes, bytes, bool]] = []
    if "antigravity" in selected:
        ag_file = gemini_cfg / "hooks.json"
        ag_existed = ag_file.exists()
        ag_cmd = format_shell_hook_command(hook_py, hook_script, "antigravity")
        ok, reason, merged_ag, orig_ag, plan_ag = prepare_antigravity_merge(ag_file, ag_cmd, home)
        if not ok:
            sys.stderr.write(tr["hook_corrupt"].format(plat="Antigravity", reason=reason, path=ag_file) + "\n")
            return 1
        hook_plans.append(("antigravity", "Antigravity", ag_file, merged_ag, orig_ag, plan_ag, ag_existed))

    if "codex" in selected:
        cx_file = codex_cfg / "hooks.json"
        cx_existed = cx_file.exists()
        cx_cmd = format_shell_hook_command(hook_py, hook_script, "codex")
        cx_handler = {"type": "command", "command": cx_cmd, "timeout": 5}
        ok, reason, merged_cx, orig_cx, plan_cx = prepare_grouped_hooks_merge(cx_file, cx_handler, ".*", home, "codex")
        if not ok:
            sys.stderr.write(tr["hook_corrupt"].format(plat="OpenAI Codex", reason=reason, path=cx_file) + "\n")
            return 1
        hook_plans.append(("codex", "OpenAI Codex", cx_file, merged_cx, orig_cx, plan_cx, cx_existed))

    if "claude" in selected:
        cl_file = claude_cfg / "settings.json"
        cl_existed = cl_file.exists()
        cl_handler = {
            "type": "command",
            "command": hook_py,
            "args": [str(hook_script), "--platform", "claude"],
            "timeout": 5,
        }
        ok, reason, merged_cl, orig_cl, plan_cl = prepare_grouped_hooks_merge(cl_file, cl_handler, ".*", home, "claude")
        if not ok:
            sys.stderr.write(tr["hook_corrupt"].format(plat="Claude Code", reason=reason, path=cl_file) + "\n")
            return 1
        hook_plans.append(("claude", "Claude Code", cl_file, merged_cl, orig_cl, plan_cl, cl_existed))

    ok_reg, reg_err = validate_existing_hook_registry(install_dir, home)
    if not ok_reg:
        sys.stderr.write(tr["write_failed"].format(err=reg_err) + "\n")
        return 1

    try:
        core_plan, prior_record = plan_core_install(src_dir, install_dir)
    except OSError as exc:
        sys.stderr.write(tr["install_conflict"].format(path=exc) + "\n")
        return 1

    shortcut_title = tr["shortcut_name"]

    if args.dry_run:
        legacy_dir = home / LEGACY_DIR_NAME
        if legacy_dir.is_dir() and not has_reparse_chain(legacy_dir, stop_at=home):
            print(tr["dry_plan_migrate"].format(path=legacy_dir))
        print(tr["dry_plan_copy"].format(path=install_dir))
        for _pk, plat_label, cfg_file, _merged, _orig, _plan, _ex in hook_plans:
            print(tr["dry_plan_hook"].format(plat=plat_label, path=cfg_file))
        for lp in planned_launcher_paths(home, shortcut_title, args.no_desktop):
            if lp.exists() and not is_owned_launcher(lp, home):
                print(tr["shortcut_foreign"].format(path=lp))
            else:
                print(tr["dry_plan_launcher"].format(path=lp))
        if "codex" in selected:
            print(tr["codex_note"])
        print("\n" + tr["done_dry"])
        return 0

    if not args.yes:
        if not ask_yes_no("\n" + tr["confirm"], lang):
            print(tr["cancelled"])
            return 0

    # 1. Stop running instance, copy legacy preferences safely, and install core files atomically
    written_configs: list[tuple[Path, Path | None, bytes, bytes, bool]] = []
    planned_cfg_pairs = [(p[0], p[2]) for p in hook_plans]
    newly_registered_paths: list[Path] = []
    try:
        stop_running_instance(home)
        install_dir.mkdir(parents=True, exist_ok=True)
        digests = {}
        for fname, (src_bytes, original) in core_plan.items():
            dst = install_dir / fname
            if original and original != src_bytes and not prior_record:
                # Older versions did not record hashes. Preserve local edits before upgrading.
                backup = create_unique_backup(dst)
                if backup is None:
                    raise OSError(f"Missing upgrade target: {dst}")
                print(tr["backup_created"].format(path=backup))
            atomic_write_bytes(dst, src_bytes, expected_orig_bytes=original)
            digests[fname] = sha256_bytes(src_bytes)
            if sys.platform != "win32":
                try:
                    dst.chmod(dst.stat().st_mode | stat.S_IXUSR)
                except Exception:
                    pass
        atomic_write_json(
            install_dir / INSTALLATION_FILE, {"format": "ai-monitor-v1", "core_sha256": digests},
            expected_orig_bytes=prior_record,
        )
        ensure_ipc_token(install_dir)
        if migrate_legacy_install(home, install_dir):
            print(tr["migrated_legacy"].format(path=home / LEGACY_DIR_NAME))
        if args.lang:
            prefs_file = install_dir / "settings.json"
            if not prefs_file.exists():
                atomic_write_json(prefs_file, {"theme": "dark", "lang": lang}, expected_orig_bytes=b"")
            else:
                ok_p, _r, p_data, orig_p = load_json_strict(prefs_file)
                if ok_p and "lang" not in p_data:
                    p_data.setdefault("theme", "dark")
                    p_data["lang"] = lang
                    try:
                        atomic_write_json(prefs_file, p_data, expected_orig_bytes=orig_p)
                    except ValueError:
                        pass
        print(tr["copied_files"].format(path=install_dir))

        # Record target hook paths fail-closed BEFORE writing configs so custom roots are never orphaned
        if planned_cfg_pairs:
            newly_registered_paths = record_registered_hooks(install_dir, planned_cfg_pairs, home=home)

        # 2. Backup and write each pre-validated hook configuration with conflict-safe rollback
        for _plat_key, plat_label, cfg_file, _merged_data, orig_bytes, planned_bytes, existed_before in hook_plans:
            bak = create_unique_backup(cfg_file)
            if bak:
                print(tr["backup_created"].format(path=bak))
            atomic_write_bytes(cfg_file, planned_bytes, expected_orig_bytes=orig_bytes)
            written_configs.append((cfg_file, bak, orig_bytes, planned_bytes, existed_before))
            print(tr["hook_updated"].format(plat=plat_label, path=cfg_file))
            if plat_label == "OpenAI Codex":
                print(tr["codex_note"])
    except Exception as err:
        # Conflict-safe rollback: preserve pre-existing 0-byte files, verify backups, never prune pre-existing registry entries
        restored_or_clean: list[Path] = []
        written_set = {x[0] for x in written_configs}
        for cfg_file, bak, orig_bytes, our_written_bytes, existed_before in reversed(written_configs):
            try:
                ok_cur, cur_bytes = read_bounded_bytes(cfg_file, MAX_CONFIG_BYTES + 65536)
                if not ok_cur or cur_bytes != our_written_bytes:
                    sys.stderr.write(
                        tr["rollback_conflict"].format(path=cfg_file, bak=bak or "(new file)") + "\n"
                    )
                    continue
                if not existed_before:
                    if not is_reparse_or_symlink(cfg_file) and cfg_file.is_file():
                        cfg_file.unlink()
                        restored_or_clean.append(cfg_file)
                else:
                    if bak is None or not bak.is_file():
                        sys.stderr.write(
                            f"Warning: backup missing during rollback ({bak}); restoring verified pre-install bytes for {cfg_file}\n"
                        )
                    else:
                        ok_b, b_bytes = read_bounded_bytes(bak, MAX_CONFIG_BYTES)
                        if not ok_b or sha256_bytes(b_bytes) != sha256_bytes(orig_bytes):
                            sys.stderr.write(
                                f"Warning: backup altered or unreadable ({bak}); restoring verified pre-install bytes for {cfg_file}\n"
                            )
                    atomic_write_bytes(cfg_file, orig_bytes, expected_orig_bytes=our_written_bytes)
                    restored_or_clean.append(cfg_file)
            except Exception as rb_err:
                if "Concurrent external modification" in str(rb_err):
                    sys.stderr.write(
                        tr["rollback_conflict"].format(path=cfg_file, bak=bak or "(new file)") + "\n"
                    )
                else:
                    sys.stderr.write(
                        tr["rollback_failed"].format(path=cfg_file, err=rb_err, bak=bak or "(none)") + "\n"
                    )
        if newly_registered_paths:
            newly_set = {os.path.normcase(os.path.normpath(str(p))) for p in newly_registered_paths}
            unwritten = [p for p in newly_registered_paths if p not in written_set]
            to_prune: list[Path] = []
            for cand_p in unwritten + [p for p in restored_or_clean if os.path.normcase(os.path.normpath(str(p))) in newly_set]:
                if not cand_p.exists():
                    to_prune.append(cand_p)
                    continue
                ok_c, _rsn_c, c_data, _cb = load_json_strict(cand_p)
                if not ok_c:
                    # Unreadable/errored config must stay registered fail-closed
                    continue
                still_ours = False
                if c_data:
                    if any(is_our_antigravity_block(c_data.get(k), home) for k in ("ai-monitor", "ai-izleme")):
                        still_ours = True
                    hooks_d = c_data.get("hooks")
                    if isinstance(hooks_d, dict):
                        for ev_list in hooks_d.values():
                            if isinstance(ev_list, list):
                                for grp in ev_list:
                                    if is_our_single_handler(grp, home):
                                        still_ours = True
                                    elif isinstance(grp, dict) and isinstance(grp.get("hooks"), list):
                                        if any(is_our_single_handler(h, home) for h in grp["hooks"]):
                                            still_ours = True
                if not still_ours:
                    to_prune.append(cand_p)
            if to_prune:
                try:
                    record_registered_hooks(install_dir, [], home=home, remove_paths=to_prune)
                except Exception:
                    pass
        sys.stderr.write(tr["write_failed"].format(err=err) + "\n")
        return 1

    # 3. Create OS-native launcher / shortcut without overwriting foreign same-named launchers
    try:
        if sys.platform == "win32":
            start_dir, desk_dir = get_windows_special_folders(home)
            start_lnk = start_dir / f"{shortcut_title}.lnk"
            if create_windows_shortcut(start_lnk, gui_py, app_script, home, home):
                print(tr["shortcut_ok"].format(path=start_lnk))
            else:
                print(tr["shortcut_foreign"].format(path=start_lnk))
            if not args.no_desktop and desk_dir.is_dir():
                desk_lnk = desk_dir / f"{shortcut_title}.lnk"
                if create_windows_shortcut(desk_lnk, gui_py, app_script, home, home):
                    print(tr["shortcut_ok"].format(path=desk_lnk))
                else:
                    print(tr["shortcut_foreign"].format(path=desk_lnk))
        elif sys.platform == "darwin":
            ok_l, bundle = create_macos_app_bundle(home, gui_py, app_script, shortcut_title)
            print((tr["shortcut_ok"] if ok_l else tr["shortcut_foreign"]).format(path=bundle))
        else:
            ok_l, desktop_entry = create_linux_desktop_entry(home, gui_py, app_script)
            print((tr["shortcut_ok"] if ok_l else tr["shortcut_foreign"]).format(path=desktop_entry))
    except Exception as err:
        print(tr["shortcut_skip"].format(err=err))

    # 4. Optional launch (cwd=home prevents Windows directory handle lock on ~/.ai-monitor)
    if not args.no_launch:
        do_launch = args.yes or ask_yes_no("\n" + tr["launch_prompt"], lang)
        if do_launch:
            try:
                if sys.platform == "win32":
                    creationflags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(
                        subprocess, "CREATE_NEW_PROCESS_GROUP", 0
                    )
                    subprocess.Popen(
                        [gui_py, str(app_script)],
                        cwd=str(home),
                        creationflags=creationflags,
                        close_fds=True,
                    )
                else:
                    subprocess.Popen(
                        [gui_py, str(app_script)],
                        cwd=str(home),
                        start_new_session=True,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                print(tr["launched"])
            except Exception as err:
                print(tr["shortcut_skip"].format(err=err))

    py_cmd = "python" if sys.platform == "win32" else "python3"
    print("\n" + tr["done"].format(py_cmd=py_cmd))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
