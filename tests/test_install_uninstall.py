from __future__ import annotations

import contextlib
from datetime import datetime as real_datetime
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path, PurePosixPath
import plistlib
import shlex
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

PKG_ROOT = Path(__file__).resolve().parents[1]


def load_module(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, str(PKG_ROOT / filename))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


install_mod = load_module("ai_monitor_install", "install.py")
uninstall_mod = load_module("ai_monitor_uninstall", "uninstall.py")


def build_ms_shllink_bytes(
    target_exe: str,
    args_str: str = "",
    description: str = "",
    workdir: str = "",
    icon_location: str = "",
    icon_index: int = 0,
    show_cmd: int = 1,
    hotkey: int = 0,
) -> bytes:
    """Builds a minimal spec-valid [MS-SHLLINK] (.lnk) binary for ownership verification tests."""
    flags = 0x80  # IsUnicode
    if target_exe:
        flags |= 0x02  # HasLinkInfo
    if description:
        flags |= 0x04  # HasName (Description)
    if workdir:
        flags |= 0x10  # HasWorkingDir
    if args_str:
        flags |= 0x20  # HasArguments
    if icon_location:
        flags |= 0x40  # HasIconLocation

    header = (
        install_mod.LNK_MAGIC_20
        + struct.pack("<I", flags)
        + (b"\x00" * 32)
        + struct.pack("<IIH", icon_index, show_cmd, hotkey)
        + (b"\x00" * 10)
    )
    parts = [header]

    if target_exe:
        vol_bytes = b"\x10\x00\x00\x00\x03\x00\x00\x00\x00\x00\x00\x00\x10\x00\x00\x00\x00"
        lbp_bytes = target_exe.encode("utf-8") + b"\x00"
        cps_bytes = b"\x00"
        hdr_size = 28
        vol_off = hdr_size
        lbp_off = vol_off + len(vol_bytes)
        cps_off = lbp_off + len(lbp_bytes)
        li_size = cps_off + len(cps_bytes)
        li_hdr = struct.pack("<IIIIIII", li_size, hdr_size, 0x01, vol_off, lbp_off, 0, cps_off)
        parts.append(li_hdr + vol_bytes + lbp_bytes + cps_bytes)

    if description:
        parts.append(struct.pack("<H", len(description)) + description.encode("utf-16le"))
    if workdir:
        parts.append(struct.pack("<H", len(workdir)) + workdir.encode("utf-16le"))
    if args_str:
        parts.append(struct.pack("<H", len(args_str)) + args_str.encode("utf-16le"))
    if icon_location:
        parts.append(struct.pack("<H", len(icon_location)) + icon_location.encode("utf-16le"))
    return b"".join(parts)


class InstallUninstallRegressionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        # macOS /var can be a system symlink even when another OS branch is simulated.
        self.root = Path(self.tmp.name).resolve()
        self.home = self.root / "home"
        self.home.mkdir(parents=True, exist_ok=True)
        (self.home / ".gemini" / "config").mkdir(parents=True, exist_ok=True)
        (self.home / ".codex").mkdir(parents=True, exist_ok=True)
        (self.home / ".claude").mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _hermetic_env(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        keep_keys = ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "SYSTEMDRIVE")
        env = {k: os.environ[k] for k in keep_keys if k in os.environ}
        tmp_sub = self.root / "tmp"
        tmp_sub.mkdir(parents=True, exist_ok=True)
        env.update(
            {
                "HOME": str(self.home),
                "USERPROFILE": str(self.home),
                "APPDATA": str(self.home / "AppData" / "Roaming"),
                "LOCALAPPDATA": str(self.home / "AppData" / "Local"),
                "XDG_DATA_HOME": str(self.home / ".local" / "share"),
                "TEMP": str(tmp_sub),
                "TMP": str(tmp_sub),
            }
        )
        if extra:
            env.update(extra)
        return env

    def _run_install(
        self,
        extra_args: list[str] | None = None,
        extra_env: dict[str, str] | None = None,
        stderr_buf: io.StringIO | None = None,
    ) -> int:
        argv = ["install.py", "--yes", "--no-launch", "--no-desktop", "--lang", "en"]
        if extra_args:
            argv.extend(extra_args)
        env = self._hermetic_env(extra_env)
        fake_start = self.home / "StartMenu"
        fake_desk = self.home / "Desktop"
        fake_start.mkdir(parents=True, exist_ok=True)
        fake_desk.mkdir(parents=True, exist_ok=True)
        err_stream = stderr_buf if stderr_buf is not None else io.StringIO()
        with (
            mock.patch.object(Path, "home", return_value=self.home),
            mock.patch.dict(os.environ, env, clear=True),
            mock.patch.object(install_mod, "stop_running_instance", return_value=False),
            mock.patch.object(install_mod, "get_windows_special_folders", return_value=(fake_start, fake_desk)),
            mock.patch.object(install_mod, "create_windows_shortcut", return_value=True),
            mock.patch.object(install_mod, "create_macos_app_bundle", return_value=(True, self.home / "AI Monitor.app")),
            mock.patch.object(install_mod, "create_linux_desktop_entry", return_value=(True, self.home / "ai-monitor.desktop")),
            mock.patch.object(sys, "argv", argv),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(err_stream),
        ):
            return install_mod.main()

    def _run_uninstall(
        self,
        extra_args: list[str] | None = None,
        extra_env: dict[str, str] | None = None,
        stderr_buf: io.StringIO | None = None,
    ) -> int:
        argv = ["uninstall.py", "--yes", "--lang", "en"]
        if extra_args:
            argv.extend(extra_args)
        env = self._hermetic_env(extra_env)
        fake_start = self.home / "StartMenu"
        fake_desk = self.home / "Desktop"
        err_stream = stderr_buf if stderr_buf is not None else io.StringIO()
        with (
            mock.patch.object(Path, "home", return_value=self.home),
            mock.patch.dict(os.environ, env, clear=True),
            mock.patch.object(uninstall_mod, "stop_running_instance", return_value=False),
            mock.patch.object(uninstall_mod, "get_windows_candidate_dirs", return_value=([fake_start], [fake_desk])),
            mock.patch.object(sys, "argv", argv),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(err_stream),
        ):
            return uninstall_mod.main()

    def test_a01_r02_legacy_migration_is_nondestructive_and_rejects_nonfinite(self) -> None:
        legacy = self.home / ".ai-izleme"
        legacy.mkdir(parents=True)
        (legacy / "ayarlar.json").write_text('{"theme":"light","lang":"tr","v":1}\n', encoding="utf-8")
        (legacy / "yerel_aciklamalar.json").write_text('{"bad_num": 1e400}\n', encoding="utf-8")
        (legacy / "private_notes.txt").write_text("keep-me", encoding="utf-8")
        target = self.home / ".ai-monitor"
        target.mkdir(parents=True)

        with mock.patch.object(install_mod, "atomic_write_bytes", side_effect=OSError("disk full")):
            self.assertFalse(install_mod.migrate_legacy_install(self.home, target))
        self.assertTrue((legacy / "ayarlar.json").is_file())

        migrated = install_mod.migrate_legacy_install(self.home, target)
        self.assertTrue(migrated)
        self.assertTrue((target / "settings.json").is_file())
        # R08: non-finite 1e400 legacy JSON must not be copied
        self.assertFalse((target / "local_descriptions.json").exists())
        self.assertTrue((legacy / "ayarlar.json").is_file())
        self.assertTrue((legacy / "private_notes.txt").is_file())

    def test_a02_r06_posix_case_identity_python313t_siblings_and_empty_groups(self) -> None:
        # R06: Case-distinct POSIX user homes (/home/Alice vs /home/alice) must never claim each other's hooks
        alice_upper = PurePosixPath("/home/Alice")
        h_lower = {"type": "command", "command": 'python3 "/home/alice/.ai-monitor/hook_observer.py" --platform claude'}
        h_upper = {"type": "command", "command": 'python3 "/home/Alice/.ai-monitor/hook_observer.py" --platform claude'}
        self.assertFalse(install_mod.is_our_single_handler(h_lower, alice_upper, expected_platform="claude"))
        self.assertFalse(uninstall_mod.is_our_single_handler(h_lower, alice_upper, expected_platform="claude"))
        self.assertTrue(install_mod.is_our_single_handler(h_upper, alice_upper, expected_platform="claude"))
        # Cross-platform --platform mismatch rejected when expected_platform is specified
        self.assertFalse(install_mod.is_our_single_handler(h_upper, alice_upper, expected_platform="codex"))
        self.assertFalse(uninstall_mod.is_our_single_handler(h_upper, alice_upper, expected_platform="codex"))

        # R06: POSIX literal backslash in path must stay distinct from forward slash
        bs_home = PurePosixPath("/home/a\\b")
        sl_home = PurePosixPath("/home/a/b")
        h_bs = {"type": "command", "command": "python3 '/home/a\\b/.ai-monitor/hook_observer.py' --platform claude"}
        self.assertTrue(install_mod.is_our_single_handler(h_bs, bs_home, expected_platform="claude"))
        self.assertFalse(install_mod.is_our_single_handler(h_bs, sl_home, expected_platform="claude"))
        self.assertFalse(uninstall_mod.is_our_single_handler(h_bs, sl_home, expected_platform="claude"))

        # R06: Windows folder name starting with $ (e.g. $alice) must not unescape \$ inside double quotes
        dollar_home = self.root / "$alice"
        (dollar_home / ".codex").mkdir(parents=True, exist_ok=True)
        orig_home = self.home
        self.home = dollar_home
        try:
            self.assertEqual(self._run_install(["--platforms", "codex"]), 0)
            self.assertEqual(self._run_install(["--platforms", "codex"]), 0)
            cx_dollar = json.loads((dollar_home / ".codex" / "hooks.json").read_text(encoding="utf-8"))
            self.assertEqual(len(cx_dollar["hooks"]["Stop"]), 1)
            self.assertEqual(self._run_uninstall(["--platforms", "codex"]), 0)
            self.assertNotIn("hooks", json.loads((dollar_home / ".codex" / "hooks.json").read_text(encoding="utf-8")))
        finally:
            self.home = orig_home

        # R06: Free-threaded Python executable name (python3.13t.exe) must be idempotent across 2 installs + 1 uninstall
        fake_py313t = str(self.root / "bin" / "python3.13t.exe")
        with mock.patch.object(install_mod, "resolve_python_executables", return_value=(fake_py313t, fake_py313t)):
            self.assertEqual(self._run_install(["--platforms", "codex,claude"]), 0)
            self.assertEqual(self._run_install(["--platforms", "codex,claude"]), 0)
        cx_after_313t = json.loads((self.home / ".codex" / "hooks.json").read_text(encoding="utf-8"))
        cl_after_313t = json.loads((self.home / ".claude" / "settings.json").read_text(encoding="utf-8"))
        self.assertEqual(len(cx_after_313t["hooks"]["Stop"]), 1)
        self.assertEqual(len(cl_after_313t["hooks"]["Stop"]), 1)
        self.assertEqual(self._run_uninstall(), 0)
        self.assertNotIn("hooks", json.loads((self.home / ".codex" / "hooks.json").read_text(encoding="utf-8")))
        self.assertNotIn("hooks", json.loads((self.home / ".claude" / "settings.json").read_text(encoding="utf-8")))

        # Siblings, adversarial paths, empty user groups, and settings.local.json
        claude_cfg = self.home / ".claude" / "settings.json"
        adv_logger = f"logger --ref {self.home}/.ai-monitor/hook_observer.py"
        adv_bak = f'python "{self.home}/.ai-monitor/hook_observer.py.bak" --platform claude'
        adv_other_user = 'python "/other/user/.ai-monitor/hook_observer.py" --platform claude'
        adv_wrong_plat = f'python "{self.home}/.ai-monitor/hook_observer.py" --platform codex'
        initial_claude = {
            "model": "sonnet",
            "hooks": {
                "Stop": [
                    {"matcher": "Bash", "hooks": []},
                    {
                        "matcher": "Write|Edit",
                        "hooks": [
                            {"type": "command", "command": "echo foreign-sibling"},
                            {"type": "command", "command": "/opt/other/hook_observer.py"},
                            {"type": "command", "command": adv_logger},
                            {"type": "command", "command": adv_bak},
                            {"type": "command", "command": adv_other_user},
                            {"type": "command", "command": adv_wrong_plat},
                            {"type": "command", "command": f'"{self.home}/.ai-monitor/hook_observer.py" --platform claude'},
                        ],
                    },
                ]
            },
        }
        claude_cfg.write_text(json.dumps(initial_claude, indent=2), encoding="utf-8")
        local_cfg = self.home / ".claude" / "settings.local.json"
        local_raw = '{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"~/.ai-monitor/hook_observer.py"}]}]}}\n'
        local_cfg.write_text(local_raw, encoding="utf-8")

        self.assertEqual(self._run_install(), 0)
        self.assertEqual(self._run_install(), 0)
        self.assertEqual(self._run_uninstall(), 0)
        after_un = json.loads(claude_cfg.read_text(encoding="utf-8"))
        self.assertEqual(after_un["hooks"]["Stop"][0], {"matcher": "Bash", "hooks": []})
        rem_cmds = [h.get("command") for h in after_un["hooks"]["Stop"][1]["hooks"]]
        self.assertEqual(
            rem_cmds,
            ["echo foreign-sibling", "/opt/other/hook_observer.py", adv_logger, adv_bak, adv_other_user, adv_wrong_plat],
        )
        self.assertEqual(local_cfg.read_text(encoding="utf-8"), local_raw)

    def test_a03_r05_strict_launcher_target_verification_lnk_app_and_desktop(self) -> None:
        self.assertEqual(self._run_install(), 0)
        app_dir = self.home / ".ai-monitor"
        app_pyw = app_dir / "ai_monitor.pyw"
        user_doc = app_dir / "custom_notes.md"
        user_doc.write_text("# Do not delete\n", encoding="utf-8")
        foreign_pyc = app_dir / "user_module.pyc"
        foreign_pyc.write_bytes(b"PYC_DO_NOT_SWEEP")

        legacy_dir = self.home / ".ai-izleme"
        legacy_dir.mkdir(parents=True, exist_ok=True)
        legacy_foreign_settings = legacy_dir / "settings.json"
        legacy_foreign_settings.write_text('{"unrelated_tool": true}\n', encoding="utf-8")

        # 1. Customized macOS .app with our path ONLY in a # comment + custom Info.plist key MUST NOT be overwritten or deleted (R05)
        custom_app = self.home / "Applications" / "AI Monitor.app"
        (custom_app / "Contents" / "MacOS").mkdir(parents=True, exist_ok=True)
        custom_launch = f"#!/bin/sh\n# Reference: {app_pyw}\nexec /usr/bin/custom_tool\n"
        (custom_app / "Contents" / "MacOS" / "launch").write_text(custom_launch, encoding="utf-8")
        custom_plist = {
            "CFBundleExecutable": "launch",
            "CFBundleName": "AI Monitor",
            "CFBundleIdentifier": "org.ai-monitor.app",
            "UserCustomField": "keep-this",
        }
        (custom_app / "Contents" / "Info.plist").write_bytes(plistlib.dumps(custom_plist))
        self.assertFalse(install_mod.is_owned_launcher(custom_app, self.home))
        self.assertFalse(uninstall_mod.is_owned_launcher(custom_app, self.home))
        wrote_app, _ = install_mod.create_macos_app_bundle(self.home, "python3", app_pyw, "AI Monitor")
        self.assertFalse(wrote_app)
        self.assertEqual((custom_app / "Contents" / "MacOS" / "launch").read_text(encoding="utf-8"), custom_launch)
        self.assertEqual(plistlib.loads((custom_app / "Contents" / "Info.plist").read_bytes())["UserCustomField"], "keep-this")

        # Even without extra Info.plist keys, comment-only path in launch script MUST fail ownership
        comment_only_plist = {
            "CFBundleExecutable": "launch",
            "CFBundleName": "AI Monitor",
            "CFBundleIdentifier": "org.ai-monitor.app",
        }
        (custom_app / "Contents" / "Info.plist").write_bytes(plistlib.dumps(comment_only_plist))
        self.assertFalse(install_mod.is_owned_launcher(custom_app, self.home))
        self.assertFalse(uninstall_mod.is_owned_launcher(custom_app, self.home))

        # Genuine canonical .app created by create_macos_app_bundle IS owned (T01: no dead variables)
        wrote_owned_app, owned_app = install_mod.create_macos_app_bundle(self.home, "python3", app_pyw, "AI İzleme")
        self.assertTrue(wrote_owned_app)
        self.assertTrue(install_mod.is_owned_launcher(owned_app, self.home))
        self.assertTrue(uninstall_mod.is_owned_launcher(owned_app, self.home))

        # R05: User-customized .app keeping the exact same launch target (custom CFBundleName / LSUIElement=True) MUST be preserved
        original_plist = (owned_app / "Contents" / "Info.plist").read_bytes()
        for custom_patch in ({"CFBundleName": "My Custom Monitor"}, {"LSUIElement": True}):
            pl_path = owned_app / "Contents" / "Info.plist"
            orig_pl = plistlib.loads(original_plist)
            mod_pl = dict(orig_pl)
            mod_pl.update(custom_patch)
            mod_bytes = plistlib.dumps(mod_pl)
            pl_path.write_bytes(mod_bytes)
            self.assertFalse(install_mod.is_owned_launcher(owned_app, self.home))
            self.assertFalse(uninstall_mod.is_owned_launcher(owned_app, self.home))
            wrote_again, _ = install_mod.create_macos_app_bundle(self.home, "python3", app_pyw, "AI İzleme")
            self.assertFalse(wrote_again)
            self.assertEqual(pl_path.read_bytes(), mod_bytes)

        # 2. Windows [MS-SHLLINK] .lnk with foreign target/args and our path ONLY in Description MUST be rejected (R05)
        foreign_desc_lnk = self.home / "Desktop" / "AI Monitor.lnk"
        foreign_desc_lnk.parent.mkdir(parents=True, exist_ok=True)
        foreign_desc_lnk.write_bytes(
            build_ms_shllink_bytes(
                r"C:\Windows\System32\notepad.exe",
                args_str="notes.txt",
                description=f"Note mentioning {app_pyw}",
                workdir=str(self.home),
            )
        )
        self.assertFalse(install_mod.is_owned_launcher(foreign_desc_lnk, self.home))
        self.assertFalse(uninstall_mod.is_owned_launcher(foreign_desc_lnk, self.home))

        # R05: Customized .lnk fields (Description, WorkingDir, empty WorkingDir, IconLocation, IconIndex) MUST be preserved!
        gui_py = install_mod.resolve_python_executables()[1]
        lnk_custom_variants = [
            (
                "custom_desc",
                build_ms_shllink_bytes(
                    gui_py,
                    args_str=f'"{app_pyw}"',
                    description="My Custom Shortcut Note",
                    workdir=str(self.home),
                ),
            ),
            (
                "custom_workdir",
                build_ms_shllink_bytes(
                    gui_py,
                    args_str=f'"{app_pyw}"',
                    description="AI Monitor / AI Izleme",
                    workdir=str(self.root / "custom_workdir"),
                ),
            ),
            (
                "empty_workdir",
                build_ms_shllink_bytes(
                    gui_py,
                    args_str=f'"{app_pyw}"',
                    description="AI Monitor / AI Izleme",
                    workdir="",
                ),
            ),
            (
                "custom_icon_loc",
                build_ms_shllink_bytes(
                    gui_py,
                    args_str=f'"{app_pyw}"',
                    description="AI Monitor / AI Izleme",
                    workdir=str(self.home),
                    icon_location=r"C:\Windows\System32\shell32.dll",
                ),
            ),
            (
                "custom_icon_idx",
                build_ms_shllink_bytes(
                    gui_py,
                    args_str=f'"{app_pyw}"',
                    description="AI Monitor / AI Izleme",
                    workdir=str(self.home),
                    icon_index=3,
                ),
            ),
        ]
        probe_lnk = self.home / "Desktop" / "AI İzleme.lnk"
        for label_v, raw_v in lnk_custom_variants:
            probe_lnk.write_bytes(raw_v)
            self.assertFalse(install_mod.is_owned_launcher(probe_lnk, self.home), label_v)
            self.assertFalse(uninstall_mod.is_owned_launcher(probe_lnk, self.home), label_v)
        # Keep custom-icon shortcut at Desktop\AI İzleme.lnk (REAL candidate name!) to confirm uninstall leaves it untouched
        custom_icon_bytes = dict(lnk_custom_variants)["custom_icon_loc"]
        probe_lnk.write_bytes(custom_icon_bytes)

        # Spec-valid canonical [MS-SHLLINK] .lnk with canonical workdir=home and no custom icon IS owned
        canonical_lnk_bytes = build_ms_shllink_bytes(
            gui_py,
            args_str=f'"{app_pyw}"',
            description="AI Monitor / AI Izleme",
            workdir=str(self.home),
        )
        # On Windows, also verify a real WScript.Shell-generated shortcut passes both ownership checks
        if sys.platform == "win32":
            real_ws_lnk = self.root / "real_wscript_check.lnk"
            self.assertTrue(
                install_mod.create_windows_shortcut(real_ws_lnk, sys.executable, app_pyw, self.home, self.home)
            )
            self.assertTrue(install_mod.is_owned_launcher(real_ws_lnk, self.home))
            self.assertTrue(uninstall_mod.is_owned_launcher(real_ws_lnk, self.home))
            unicode_home = self.root / "İzleme $ 日本 ایران"
            unicode_lnk = unicode_home / "Desktop" / "AI İzleme.lnk"
            unicode_script = unicode_home / ".ai-monitor" / "ai_monitor.pyw"
            self.assertTrue(install_mod.create_windows_shortcut(
                unicode_lnk, gui_py, unicode_script, unicode_home, unicode_home
            ))
            for mod in (install_mod, uninstall_mod):
                self.assertTrue(mod.is_owned_launcher(unicode_lnk, unicode_home))
                details = mod._parse_ms_shllink_details(unicode_lnk.read_bytes())
                self.assertIsNotNone(details)
                self.assertEqual(details[1], f'"{unicode_script}"')
                self.assertEqual(details[3], str(unicode_home))

        # 3. Linux .desktop: comment-only, extra keys, OR customized Name[tr/fa/ja] MUST NOT be owned/overwritten (R05)
        apps_dir = self.home / ".local" / "share" / "applications"
        apps_dir.mkdir(parents=True, exist_ok=True)
        foreign_desktop = apps_dir / "ai-monitor.desktop"
        foreign_desktop_raw = (
            f"# {app_pyw}\n[Desktop Entry]\nType=Application\nName=AI Monitor\n"
            f"Comment=See {app_pyw}\nExec=/usr/bin/htop\n"
        )
        foreign_desktop.write_text(foreign_desktop_raw, encoding="utf-8")
        self.assertFalse(install_mod.is_owned_launcher(foreign_desktop, self.home))
        self.assertFalse(uninstall_mod.is_owned_launcher(foreign_desktop, self.home))

        custom_desktop_raw = (
            "[Desktop Entry]\nType=Application\nName=AI Monitor\n"
            "Comment=Lightweight monitor for Antigravity, OpenAI Codex, and Claude Code\n"
            f"Exec=python3 {install_mod.escape_freedesktop_exec_arg(str(app_pyw))}\n"
            "Terminal=true\nIcon=/usr/share/icons/custom.png\nCategories=Development;Utility;\n"
        )
        foreign_desktop.write_text(custom_desktop_raw, encoding="utf-8")
        self.assertFalse(install_mod.is_owned_launcher(foreign_desktop, self.home))
        self.assertFalse(uninstall_mod.is_owned_launcher(foreign_desktop, self.home))
        with mock.patch.dict(os.environ, self._hermetic_env(), clear=True):
            wrote_desk, _ = install_mod.create_linux_desktop_entry(self.home, "python3", app_pyw)
        self.assertFalse(wrote_desk)
        self.assertEqual(foreign_desktop.read_text(encoding="utf-8"), custom_desktop_raw)

        # Canonical .desktop created by create_linux_desktop_entry IS owned, and modifying Name[tr/fa/ja] makes it protected
        clean_xdg = self.root / "clean_xdg"
        with mock.patch.dict(os.environ, self._hermetic_env({"XDG_DATA_HOME": str(clean_xdg)}), clear=True):
            wrote_clean_desk, clean_desk_path = install_mod.create_linux_desktop_entry(self.home, "python3", app_pyw)
            self.assertTrue(wrote_clean_desk)
            self.assertTrue(install_mod.is_owned_launcher(clean_desk_path, self.home))
            self.assertTrue(uninstall_mod.is_owned_launcher(clean_desk_path, self.home))
            base_desk_bytes = clean_desk_path.read_bytes()
            base_desk_txt = base_desk_bytes.decode("utf-8")
            for loc_orig, loc_custom in (
                ("Name[tr]=AI İzleme", "Name[tr]=Benim Panom"),
                ("Name[fa]=پایش AI", "Name[fa]=پایش ویژه"),
                ("Name[ja]=AI モニター", "Name[ja]=カスタム監視"),
            ):
                mod_txt = base_desk_txt.replace(loc_orig, loc_custom, 1)
                self.assertNotEqual(mod_txt, base_desk_txt)
                clean_desk_path.write_bytes(mod_txt.encode("utf-8"))
                self.assertFalse(install_mod.is_owned_launcher(clean_desk_path, self.home), loc_orig)
                self.assertFalse(uninstall_mod.is_owned_launcher(clean_desk_path, self.home), loc_orig)
                wrote_again, _ = install_mod.create_linux_desktop_entry(self.home, "python3", app_pyw)
                self.assertFalse(wrote_again, loc_orig)
                self.assertEqual(clean_desk_path.read_text(encoding="utf-8"), mod_txt)
            # Restore canonical bytes for Linux uninstall branch verification below
            clean_desk_path.write_bytes(base_desk_bytes)

        # Verify Linux uninstall branch deletes canonical clean_desk_path while preserving customized foreign_desktop
        with (
            mock.patch.object(sys, "platform", "linux"),
            mock.patch.object(Path, "home", return_value=self.home),
            mock.patch.dict(os.environ, self._hermetic_env({"XDG_DATA_HOME": str(clean_xdg)}), clear=True),
            mock.patch.object(uninstall_mod, "stop_running_instance", return_value=False),
            mock.patch.object(sys, "argv", ["uninstall.py", "--yes", "--lang", "en"]),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(uninstall_mod.main(), 0)
        self.assertFalse(clean_desk_path.exists())
        self.assertTrue(foreign_desktop.is_file())
        self.assertEqual(foreign_desktop.read_text(encoding="utf-8"), custom_desktop_raw)

        # Re-install core files before Windows TOCTOU test
        self.assertEqual(self._run_install(), 0)

        # R05 + R12 TOCTOU (explicitly Windows branch with REAL candidate names AI Monitor.lnk & AI İzleme.lnk):
        # Swapping AI Monitor.lnk during confirm MUST keep swapped bytes; unchanged AI İzleme.lnk control MUST be removed!
        start_dir = self.home / "StartMenu"
        start_dir.mkdir(parents=True, exist_ok=True)
        toctou_lnk = start_dir / "AI Monitor.lnk"
        unchanged_ctrl_lnk = start_dir / "AI İzleme.lnk"
        toctou_lnk.write_bytes(canonical_lnk_bytes)
        unchanged_ctrl_lnk.write_bytes(canonical_lnk_bytes)
        self.assertTrue(uninstall_mod.is_owned_launcher(toctou_lnk, self.home))
        self.assertTrue(uninstall_mod.is_owned_launcher(unchanged_ctrl_lnk, self.home))
        swapped_foreign_bytes = build_ms_shllink_bytes(
            r"C:\Windows\System32\calc.exe",
            description="Calculator",
            workdir=str(self.home),
        )

        def swap_during_confirm(_prompt: str = "") -> str:
            toctou_lnk.write_bytes(swapped_foreign_bytes)
            return "y"

        snapped_paths: list[Path] = []
        real_snapshot = uninstall_mod.launcher_snapshot

        def spy_snapshot(cand: Path) -> str | None:
            snapped_paths.append(cand)
            return real_snapshot(cand)

        with (
            mock.patch.object(sys, "platform", "win32"),
            mock.patch.object(Path, "home", return_value=self.home),
            mock.patch.dict(os.environ, self._hermetic_env(), clear=True),
            mock.patch.object(uninstall_mod, "stop_running_instance", return_value=False),
            mock.patch.object(
                uninstall_mod,
                "get_windows_candidate_dirs",
                return_value=([start_dir], [self.home / "Desktop"]),
            ),
            mock.patch.object(uninstall_mod, "launcher_snapshot", side_effect=spy_snapshot),
            mock.patch("builtins.input", side_effect=swap_during_confirm),
            mock.patch.object(sys, "argv", ["uninstall.py", "--lang", "en"]),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(uninstall_mod.main(), 0)

        # Confirm launcher_snapshot genuinely inspected AI Monitor.lnk BOTH before and after confirm!
        self.assertGreaterEqual(snapped_paths.count(toctou_lnk), 2)
        self.assertGreaterEqual(snapped_paths.count(unchanged_ctrl_lnk), 2)
        self.assertTrue(toctou_lnk.is_file())
        self.assertEqual(toctou_lnk.read_bytes(), swapped_foreign_bytes)
        self.assertFalse(unchanged_ctrl_lnk.exists())
        self.assertTrue(probe_lnk.is_file())
        self.assertEqual(probe_lnk.read_bytes(), custom_icon_bytes)
        self.assertTrue(user_doc.is_file())
        self.assertTrue(foreign_pyc.is_file())
        self.assertTrue(legacy_foreign_settings.is_file())
        self.assertTrue(foreign_desktop.is_file())
        self.assertTrue(foreign_desc_lnk.is_file())
        self.assertFalse(app_pyw.exists())

    def test_r05_windows_interpreter_change_and_upgrade(self) -> None:
        script = self.home / ".ai-monitor" / "ai_monitor.pyw"
        folder = self.home / "StartMenu"
        folder.mkdir()
        link = folder / "AI Monitor.lnk"
        old_gui = str(self.root / "old" / "pythonw.exe")
        new_gui = str(self.root / "new" / "pythonw.exe")

        def shortcut(exe: str) -> bytes:
            return build_ms_shllink_bytes(exe, f'"{script}"', "AI Monitor / AI Izleme", str(self.home))

        def save_link(_cmd, *, env, **kwargs):
            Path(env["AIM_LNK"]).write_bytes(shortcut(env["AIM_TARGET"]))

        with (
            mock.patch.object(sys, "platform", "win32"),
            mock.patch.object(install_mod, "_default_gui_python", return_value=new_gui),
            mock.patch.object(uninstall_mod, "_default_gui_python", return_value=new_gui),
            mock.patch.object(install_mod.subprocess, "run", side_effect=save_link) as save,
        ):
            # A different Python may manage an unchanged launcher when its recorded bytes match.
            self.assertTrue(install_mod.create_windows_shortcut(link, old_gui, script, self.home, self.home))
            self.assertTrue(uninstall_mod.is_owned_launcher(link, self.home))
            self.assertTrue(install_mod.create_windows_shortcut(link, new_gui, script, self.home, self.home))
            self.assertEqual(link.read_bytes(), shortcut(new_gui))
            self.assertTrue(uninstall_mod.is_owned_launcher(link, self.home))
            for exe in (old_gui, str(self.root / "new" / "python.exe")):
                custom = shortcut(exe)
                link.write_bytes(custom)
                self.assertFalse(install_mod.is_owned_launcher(link, self.home))
                self.assertFalse(uninstall_mod.is_owned_launcher(link, self.home))
                self.assertFalse(install_mod.create_windows_shortcut(link, new_gui, script, self.home, self.home))
                self.assertEqual(link.read_bytes(), custom)
            self.assertEqual(save.call_count, 2)
            self.assertEqual(self._run_uninstall(), 0)
            self.assertEqual(link.read_bytes(), custom)

    def test_r05_linux_omitted_fields_and_exec_survive_reinstall_and_removal(self) -> None:
        script = self.home / ".ai-monitor" / "ai_monitor.pyw"
        gui = "/usr/bin/python3"
        with (
            mock.patch.object(sys, "platform", "linux"),
            mock.patch.dict(os.environ, self._hermetic_env(), clear=True),
            mock.patch.object(install_mod, "_default_gui_python", return_value=gui),
            mock.patch.object(uninstall_mod, "_default_gui_python", return_value=gui),
        ):
            ok, entry = install_mod.create_linux_desktop_entry(self.home, gui, script)
            self.assertTrue(ok)
            base = entry.read_bytes()
            variants = {
                key: b"".join(line for line in base.splitlines(keepends=True) if not line.startswith(key + b"="))
                for key in (b"Name", b"Name[tr]", b"Name[fa]", b"Name[ja]", b"Comment", b"Categories", b"Terminal")
            }
            variants[b"Exec"] = base.replace(b"/usr/bin/python3", b"/opt/custom/bin/python3")
            legacy = self.root / "unregistered.desktop"
            legacy.write_bytes(base)
            for mod in (install_mod, uninstall_mod):
                self.assertTrue(mod.is_owned_launcher(legacy, self.home))
            for key, custom in variants.items():
                with self.subTest(key=key):
                    self.assertNotEqual(custom, base)
                    for candidate in (entry, legacy):
                        candidate.write_bytes(custom)
                        self.assertFalse(install_mod.is_owned_launcher(candidate, self.home))
                        self.assertFalse(uninstall_mod.is_owned_launcher(candidate, self.home))
                    self.assertFalse(install_mod.create_linux_desktop_entry(self.home, gui, script)[0])
                    self.assertEqual(entry.read_bytes(), custom)
            self.assertEqual(self._run_uninstall(), 0)
            self.assertEqual(entry.read_bytes(), variants[b"Exec"])

    def test_r05_macos_quoted_paths_interpreter_and_standard_removal(self) -> None:
        script = self.home / ".ai-monitor" / "ai_monitor.pyw"
        gui = "/opt/Izleme; O'Brien $日本語/bin/python3"
        with mock.patch.object(sys, "platform", "darwin"):
            ok, bundle = install_mod.create_macos_app_bundle(self.home, gui, script, "AI Monitor")
            self.assertTrue(ok)
            launch = bundle / "Contents" / "MacOS" / "launch"
            original = launch.read_bytes()
            for mod in (install_mod, uninstall_mod):
                self.assertTrue(mod.is_owned_launcher(bundle, self.home))
            custom = original.replace(shlex.quote(gui).encode(), b"/opt/my/bin/python3")
            self.assertNotEqual(original, custom)
            launch.write_bytes(custom)
            self.assertFalse(install_mod.create_macos_app_bundle(self.home, gui, script, "AI Monitor")[0])
            self.assertFalse(uninstall_mod.is_owned_launcher(bundle, self.home))
            self.assertEqual(launch.read_bytes(), custom)
            launch.write_bytes(original)
            self.assertTrue(install_mod.create_macos_app_bundle(self.home, "/usr/bin/python3", script, "AI Monitor")[0])
            self.assertEqual(self._run_uninstall(), 0)
            self.assertFalse(bundle.exists())
            self.assertFalse((script.parent / install_mod.LAUNCHER_HASHES_FILE).exists())

    def test_r05_invalid_launcher_record_keeps_original_and_cannot_claim_a_modified_file(self) -> None:
        script = self.home / ".ai-monitor" / "ai_monitor.pyw"
        record = script.parent / install_mod.LAUNCHER_HASHES_FILE
        with mock.patch.object(sys, "platform", "linux"), mock.patch.dict(os.environ, self._hermetic_env(), clear=True):
            gui = install_mod._default_gui_python()
            ok, entry = install_mod.create_linux_desktop_entry(self.home, gui, script)
            self.assertTrue(ok)
            original = entry.read_bytes()
            raw = record.read_bytes()
            self.assertNotIn(str(self.home).encode(), raw)
            for broken in (b"", b"{}", b"{", b'{"sha256":{"bad":"hash"}}'):
                record.write_bytes(broken)
                self.assertFalse(install_mod.create_linux_desktop_entry(self.home, gui, script)[0])
                self.assertFalse(uninstall_mod.is_owned_launcher(entry, self.home))
                self.assertEqual(entry.read_bytes(), original)
                self.assertEqual(record.read_bytes(), broken)
            self.assertEqual(self._run_uninstall(), 0)
            self.assertEqual(entry.read_bytes(), original)
            self.assertEqual(record.read_bytes(), broken)

    def test_b02_custom_wrappers_keep_the_observer_and_registration(self) -> None:
        folder = self.home / ".ai-monitor"
        observer = folder / "hook_observer.py"
        config = self.home / ".codex" / "hooks.json"
        for wrapper in ("py -3", "uv run python", "/usr/bin/env python3", "python -I -X utf8"):
            with self.subTest(wrapper=wrapper):
                self.assertEqual(self._run_install(["--platforms", "codex"]), 0)
                data = json.loads(config.read_bytes())
                command = f'{wrapper} "{observer}" --platform codex'
                data["hooks"]["Stop"][0]["hooks"][0]["command"] = command
                config.write_text(json.dumps(data), encoding="utf-8")
                self.assertEqual(self._run_uninstall(), 0)
                remaining = json.loads(config.read_bytes())["hooks"]["Stop"][0]["hooks"]
                self.assertEqual(remaining[0]["command"], command)
                self.assertTrue(observer.is_file())
                self.assertTrue((folder / ".registered_hooks.json").is_file())
                config.write_text("{}", encoding="utf-8")
        self.assertEqual(self._run_install(["--platforms", "claude"]), 0)
        claude = self.home / ".claude" / "settings.json"
        data = json.loads(claude.read_bytes())
        handler = data["hooks"]["Stop"][0]["hooks"][0]
        handler.update(command="uv", args=["run", "python", str(observer), "--platform", "claude"])
        claude.write_text(json.dumps(data), encoding="utf-8")
        self.assertEqual(self._run_uninstall(), 0)
        self.assertTrue(observer.is_file())
        self.assertEqual(json.loads(claude.read_bytes())["hooks"]["Stop"][0]["hooks"][0], handler)
        claude.write_text("{}", encoding="utf-8")
        self.assertEqual(self._run_uninstall(), 0)
        self.assertFalse(observer.exists())

    def test_b03_unrecognized_settings_and_core_files_are_preserved(self) -> None:
        current = self.home / ".ai-monitor"
        legacy = self.home / ".ai-izleme"
        current.mkdir()
        legacy.mkdir()
        prefs = current / "settings.json"
        old_prefs = legacy / "ayarlar.json"
        for path in (prefs, old_prefs):
            path.write_bytes(b'{"private":true}')
        for dry in (["--dry-run"], []):
            self.assertEqual(self._run_install(["--platforms", "codex", *dry]), 1)
        self.assertFalse((self.home / ".codex" / "hooks.json").exists())
        self.assertEqual(self._run_uninstall(), 0)
        for path in (prefs, old_prefs):
            self.assertEqual(path.read_bytes(), b'{"private":true}')
        prefs.unlink()
        for name in install_mod.CORE_FILES:
            (current / name).write_bytes(b"# local project")
        self.assertEqual(self._run_install(["--platforms", "codex"]), 1)
        self.assertEqual(self._run_uninstall(), 0)
        for name in install_mod.CORE_FILES:
            self.assertEqual((current / name).read_bytes(), b"# local project")

    def test_b03_upgrade_backup_keep_data_reinstall_and_local_edits(self) -> None:
        folder = self.home / ".ai-monitor"
        folder.mkdir()
        for name in install_mod.CORE_FILES:
            (folder / name).write_bytes((PKG_ROOT / name).read_bytes() + b"\n# earlier version\n")
        main = folder / "ai_monitor.pyw"
        old = main.read_bytes()
        args = ["--platforms", "codex"]
        self.assertEqual(self._run_install(args), 0)
        self.assertEqual([p.read_bytes() for p in folder.glob("ai_monitor.pyw.bak-*")], [old])
        self.assertEqual(main.read_bytes(), (PKG_ROOT / main.name).read_bytes())
        prefs = folder / "settings.json"
        prefs.write_bytes(b'{"lang":"ja","theme":"light"}')
        self.assertEqual(self._run_uninstall(["--keep-data"]), 0)
        self.assertTrue((folder / ".installation.json").is_file())
        self.assertFalse(main.exists())
        self.assertEqual(self._run_install(args), 0)
        self.assertEqual(prefs.read_bytes(), b'{"lang":"ja","theme":"light"}')
        modified = main.read_bytes() + b"# local change\n"
        main.write_bytes(modified)
        self.assertEqual(self._run_install(args), 1)
        self.assertEqual(self._run_uninstall(), 0)
        self.assertEqual(main.read_bytes(), modified)

    def test_b03_direct_removal_of_older_install_keeps_reinstall_possible(self) -> None:
        folder = self.home / ".ai-monitor"
        folder.mkdir()
        for name in install_mod.CORE_FILES:
            (folder / name).write_bytes((PKG_ROOT / name).read_bytes())
        prefs = folder / "settings.json"
        prefs.write_bytes(b'{"lang":"fa"}')
        receipt = folder / ".installation.json"
        self.assertEqual(self._run_uninstall(["--keep-data", "--dry-run"]), 0)
        self.assertFalse(receipt.exists())
        error = io.StringIO()
        with mock.patch.object(uninstall_mod, "retain_installation_record", side_effect=PermissionError("denied")):
            self.assertEqual(self._run_uninstall(["--keep-data"], stderr_buf=error), 1)
        self.assertIn("denied", error.getvalue())
        self.assertTrue(all((folder / name).is_file() for name in install_mod.CORE_FILES))
        self.assertEqual(prefs.read_bytes(), b'{"lang":"fa"}')
        self.assertEqual(self._run_uninstall(["--keep-data"]), 0)
        self.assertTrue(receipt.is_file())
        self.assertFalse((folder / "ai_monitor.pyw").exists())
        self.assertEqual(self._run_install(["--platforms", "codex"]), 0)
        self.assertEqual(prefs.read_bytes(), b'{"lang":"fa"}')
        self.assertEqual(self._run_uninstall(), 0)
        self.assertFalse(receipt.exists())
        self.assertFalse(prefs.exists())

    def test_b02_b03_named_hook_and_home_alias_keep_older_observer(self) -> None:
        folder = self.home / ".ai-monitor"
        folder.mkdir()
        for name in install_mod.CORE_FILES:
            (folder / name).write_bytes((PKG_ROOT / name).read_bytes())
        config = self.home / ".gemini" / "config" / "hooks.json"
        observer = folder / "hook_observer.py"
        for prefix in ("$HOME", "%USERPROFILE%", "~"):
            cmd = f"python {prefix}/.ai-monitor/hook_observer.py --platform antigravity"
            data = {"custom": {"Stop": [{"type": "command", "command": cmd}]}}
            config.write_text(json.dumps(data), encoding="utf-8")
            self.assertTrue(uninstall_mod.config_still_references_script(config, self.home, observer))
        self.assertEqual(self._run_uninstall(), 0)
        self.assertEqual(json.loads(config.read_bytes()), data)
        self.assertTrue(observer.is_file())
        self.assertFalse((folder / "ai_monitor.pyw").exists())
        self.assertTrue((folder / ".installation.json").is_file())
        self.assertEqual(self._run_install(["--platforms", "antigravity"]), 0)
        self.assertEqual(json.loads(config.read_bytes())["custom"], data["custom"])

    def test_b03_damaged_install_record_blocks_overwrite_and_cleanup(self) -> None:
        args = ["--platforms", "codex"]
        self.assertEqual(self._run_install(args), 0)
        folder = self.home / ".ai-monitor"
        (folder / ".installation.json").write_bytes(b'{"format":"ai-monitor-v1"}')
        before = {p: p.read_bytes() for p in folder.iterdir() if p.is_file()}
        config = self.home / ".codex" / "hooks.json"
        before[config] = config.read_bytes()
        self.assertEqual(self._run_install(args), 1)
        self.assertEqual(self._run_uninstall(), 1)
        for path, data in before.items():
            self.assertEqual(path.read_bytes(), data)

    def test_b08_linux_comment_survives_loss_of_launcher_hashes(self) -> None:
        script = self.home / ".ai-monitor" / "ai_monitor.pyw"
        with (
            mock.patch.object(sys, "platform", "linux"),
            mock.patch.dict(os.environ, self._hermetic_env(), clear=True),
        ):
            gui = install_mod._default_gui_python()
            ok, entry = install_mod.create_linux_desktop_entry(self.home, gui, script)
            self.assertTrue(ok)
            self.assertTrue(uninstall_mod.is_owned_launcher(entry, self.home))
            edited = entry.read_bytes() + b"# local note\n"
            entry.write_bytes(edited)
            self.assertEqual(self._run_uninstall(), 0)
            # C04: launcher hash ledger stays for surviving customized launchers; B08: comment survives even if ledger is deleted.
            self.assertTrue((script.parent / ".launcher_hashes.json").is_file())
            (script.parent / ".launcher_hashes.json").unlink()
            for mod in (install_mod, uninstall_mod):
                self.assertFalse(mod.is_owned_launcher(entry, self.home))
            self.assertFalse(install_mod.create_linux_desktop_entry(self.home, gui, script)[0])
            self.assertEqual(entry.read_bytes(), edited)

    def test_a05_permission_error_returns_nonzero_and_keeps_observer_script(self) -> None:
        self.assertEqual(self._run_install(), 0)
        with mock.patch.object(uninstall_mod, "atomic_write_json", side_effect=PermissionError("locked")):
            rc = self._run_uninstall()
        self.assertNotEqual(rc, 0)
        self.assertTrue((self.home / ".ai-monitor" / "hook_observer.py").is_file())

    def test_a06_r08_uniform_schema_nonfinite_and_size_limit_across_install_and_uninstall(self) -> None:
        near_limit_json = ('{"pad": "' + ("x" * (install_mod.MAX_CONFIG_BYTES - 120)) + '"}\n').encode("utf-8")
        our_cmd = f'python "{self.home}/.ai-monitor/hook_observer.py" --platform codex'
        non_dict_sibling = (
            '{"hooks": {"Stop": [{"hooks": [{"type": "command", "command": '
            + json.dumps(our_cmd)
            + '}, "not-a-dict"]}]}}\n'
        ).encode("utf-8")
        cases = [
            b'{"hooks": "not-a-dict"}\n',
            b'{"hooks": {"Stop": "not-a-list"}}\n',
            b'{"hooks": {"Stop": [{"hooks": "not-a-list"}]}}\n',
            non_dict_sibling,
            b'{"a": 1, "a": 2}\n',
            b'{"nonfinite": 1e400}\n',
            b'["array-root"]\n',
        ]
        codex_cfg = self.home / ".codex" / "hooks.json"
        for raw in cases:
            codex_cfg.write_bytes(raw)
            digest_before = hashlib.sha256(raw).hexdigest()
            rc_in = self._run_install(["--platforms", "codex"])
            self.assertNotEqual(rc_in, 0)
            self.assertEqual(hashlib.sha256(codex_cfg.read_bytes()).hexdigest(), digest_before)
            rc_un = self._run_uninstall(["--platforms", "codex"])
            self.assertNotEqual(rc_un, 0)
            self.assertEqual(hashlib.sha256(codex_cfg.read_bytes()).hexdigest(), digest_before)

        codex_cfg.write_bytes(near_limit_json)
        self.assertNotEqual(self._run_install(["--platforms", "codex"]), 0)
        self.assertEqual(codex_cfg.read_bytes(), near_limit_json)

        ag_cfg = self.home / ".gemini" / "config" / "hooks.json"
        for foreign_ag in (
            b'{"ai-monitor": {"Stop": [{"command": "/usr/local/bin/other-monitor"}]}}\n',
            b'{"ai-monitor": {"enabled": false}}\n',
        ):
            ag_cfg.write_bytes(foreign_ag)
            self.assertNotEqual(self._run_install(["--platforms", "antigravity"]), 0)
            self.assertEqual(ag_cfg.read_bytes(), foreign_ag)

    def test_r01_a07_retry_window_external_edit_preserved_in_install_uninstall_and_rollback(self) -> None:
        codex_cfg = self.home / ".codex" / "hooks.json"
        claude_cfg = self.home / ".claude" / "settings.json"

        # 1. Install retry window: 1st os.replace gets PermissionError, external edit adds field during retry -> preserved!
        codex_cfg.write_text('{"existing": 1}\n', encoding="utf-8")
        real_replace = os.replace
        state_1 = {"tripped": False}

        def replace_with_concurrent_edit_install(src, dst):
            if Path(dst) == codex_cfg and not state_1["tripped"]:
                state_1["tripped"] = True
                codex_cfg.write_text('{"existing": 1, "added_during_retry": true}\n', encoding="utf-8")
                raise PermissionError("transient sharing violation")
            return real_replace(src, dst)

        with mock.patch("os.replace", side_effect=replace_with_concurrent_edit_install):
            rc1 = self._run_install(["--platforms", "codex"])
        self.assertNotEqual(rc1, 0)
        self.assertTrue(json.loads(codex_cfg.read_text(encoding="utf-8"))["added_during_retry"])

        # 2. Uninstall retry window: 1st os.replace gets PermissionError, external edit adds field -> preserved!
        codex_cfg.write_text('{"existing": 1}\n', encoding="utf-8")
        self.assertEqual(self._run_install(["--platforms", "codex"]), 0)
        state_2 = {"tripped": False}

        def replace_with_concurrent_edit_uninstall(src, dst):
            if Path(dst) == codex_cfg and not state_2["tripped"]:
                state_2["tripped"] = True
                cur = json.loads(codex_cfg.read_text(encoding="utf-8"))
                cur["added_during_uninstall_retry"] = True
                codex_cfg.write_text(json.dumps(cur), encoding="utf-8")
                raise PermissionError("transient sharing violation")
            return real_replace(src, dst)

        with mock.patch("os.replace", side_effect=replace_with_concurrent_edit_uninstall):
            rc2 = self._run_uninstall(["--platforms", "codex"])
        self.assertNotEqual(rc2, 0)
        self.assertTrue(json.loads(codex_cfg.read_text(encoding="utf-8"))["added_during_uninstall_retry"])

        # 3. Rollback retry window: Codex installs, Claude fails, Codex rollback hits PermissionError + external edit -> preserved!
        codex_cfg.write_text('{"existing": 1}\n', encoding="utf-8")
        claude_cfg.write_text('{"model": "sonnet"}\n', encoding="utf-8")
        state_3 = {"codex_writes": 0}

        def replace_rollback_retry_race(src, dst):
            dst_p = Path(dst)
            if dst_p == claude_cfg:
                raise PermissionError("claude locked")
            if dst_p == codex_cfg:
                state_3["codex_writes"] += 1
                if state_3["codex_writes"] == 2:
                    cur = json.loads(codex_cfg.read_text(encoding="utf-8"))
                    cur["added_during_rollback_retry"] = True
                    codex_cfg.write_text(json.dumps(cur), encoding="utf-8")
                    raise PermissionError("transient rollback lock")
            return real_replace(src, dst)

        err_rb = io.StringIO()
        with mock.patch("os.replace", side_effect=replace_rollback_retry_race):
            rc3 = self._run_install(["--platforms", "codex,claude"], stderr_buf=err_rb)
        self.assertEqual(rc3, 1)
        self.assertTrue(json.loads(codex_cfg.read_text(encoding="utf-8"))["added_during_rollback_retry"])
        self.assertIn("external edit", err_rb.getvalue().lower())

        # 4. Tampered or missing backup during rollback restores verified pre-install orig_bytes and emits warning
        orig_cx = b'{"clean_original": 42}\n'
        for mode in ("tamper", "delete"):
            codex_cfg.write_bytes(orig_cx)
            for old_bak in (self.home / ".codex").glob("hooks.json.bak-*"):
                old_bak.unlink()
            real_write = install_mod.atomic_write_bytes

            def fail_claude_and_corrupt_bak(
                target: Path,
                payload: bytes,
                mode_600: bool = False,
                expected_orig_bytes: bytes | None = None,
            ) -> None:
                if target == claude_cfg:
                    for b in (self.home / ".codex").glob("hooks.json.bak-*"):
                        if mode == "tamper":
                            b.write_bytes(b'{"tampered_backup": true}\n')
                        else:
                            b.unlink()
                    raise OSError("claude write error")
                real_write(target, payload, mode_600=mode_600, expected_orig_bytes=expected_orig_bytes)

            err_bak = io.StringIO()
            with mock.patch.object(install_mod, "atomic_write_bytes", side_effect=fail_claude_and_corrupt_bak):
                rc_bak = self._run_install(["--platforms", "codex,claude"], stderr_buf=err_bak)
            self.assertEqual(rc_bak, 1)
            self.assertEqual(codex_cfg.read_bytes(), orig_cx)
            self.assertIn("warning: backup", err_bak.getvalue().lower())

        # 5. A07 standalone: two backups within the exact same microsecond produce distinct files preserving both versions
        class FrozenDT:
            @classmethod
            def now(cls):
                return real_datetime(2026, 12, 22, 12, 0, 0, 123456)

        ts_target = self.home / ".codex" / "same_us.json"
        v1 = b'{"version": 1}\n'
        v2 = b'{"version": 2}\n'
        with mock.patch.object(install_mod, "datetime", FrozenDT):
            ts_target.write_bytes(v1)
            bak1 = install_mod.create_unique_backup(ts_target)
            ts_target.write_bytes(v2)
            bak2 = install_mod.create_unique_backup(ts_target)
        assert bak1 is not None and bak2 is not None
        self.assertNotEqual(bak1, bak2)
        self.assertEqual(bak1.read_bytes(), v1)
        self.assertEqual(bak2.read_bytes(), v2)

        # 6. R01 P2: Pre-existing 0-byte hooks.json must be restored as an existing 0-byte file on rollback (not deleted),
        #    while a truly absent file IS removed on rollback.
        codex_cfg.write_bytes(b"")
        real_write_0 = install_mod.atomic_write_bytes

        def fail_claude_on_zero(
            target: Path,
            payload: bytes,
            mode_600: bool = False,
            expected_orig_bytes: bytes | None = None,
        ) -> None:
            if target == claude_cfg:
                raise OSError("claude write error")
            real_write_0(target, payload, mode_600=mode_600, expected_orig_bytes=expected_orig_bytes)

        with mock.patch.object(install_mod, "atomic_write_bytes", side_effect=fail_claude_on_zero):
            self.assertEqual(self._run_install(["--platforms", "codex,claude"]), 1)
        self.assertTrue(codex_cfg.is_file())
        self.assertEqual(codex_cfg.read_bytes(), b"")

        codex_cfg.unlink()
        with mock.patch.object(install_mod, "atomic_write_bytes", side_effect=fail_claude_on_zero):
            self.assertEqual(self._run_install(["--platforms", "codex,claude"]), 1)
        self.assertFalse(codex_cfg.exists())

    def test_r03_deep_ancestor_ntfs_junction_and_colliding_roots(self) -> None:
        self.assertNotEqual(
            self._run_install(["--platforms", "claude"], extra_env={"CLAUDE_CONFIG_DIR": str(self.home / ".ai-monitor")}),
            0,
        )
        self.assertEqual(self._run_install(), 0)
        self.assertNotEqual(
            self._run_uninstall(extra_env={"CLAUDE_CONFIG_DIR": str(self.home / ".ai-monitor")}),
            0,
        )

        # Normal external custom profile 4 levels deep succeeds in both install and uninstall
        normal_deep = self.root / "ext_base" / "L1" / "L2" / "L3" / "L4" / "claude_cfg"
        normal_deep.mkdir(parents=True, exist_ok=True)
        self.assertEqual(
            self._run_install(["--platforms", "claude"], extra_env={"CLAUDE_CONFIG_DIR": str(normal_deep)}),
            0,
        )
        self.assertEqual(
            self._run_uninstall(["--platforms", "claude"], extra_env={"CLAUDE_CONFIG_DIR": str(normal_deep)}),
            0,
        )

        # Deep ancestor junction (4 levels above custom root) MUST be rejected identically by install and uninstall
        real_outside = self.root / "outside_target"
        (real_outside / "L1" / "L2" / "L3" / "L4").mkdir(parents=True, exist_ok=True)
        junc_top = self.root / "junc_top"
        if sys.platform == "win32":
            proc = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(junc_top), str(real_outside)],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0 or not junc_top.exists():
                self.skipTest(f"Unable to create NTFS junction in test temp dir: {proc.stderr}")
        else:
            os.symlink(real_outside, junc_top, target_is_directory=True)

        try:
            deep_via_junc = junc_top / "L1" / "L2" / "L3" / "L4" / "claude_cfg"
            self.assertFalse(install_mod.is_safe_dir_target(deep_via_junc, self.home))
            self.assertFalse(uninstall_mod.is_safe_dir_target(deep_via_junc, self.home))
            rc_in = self._run_install(["--platforms", "claude"], extra_env={"CLAUDE_CONFIG_DIR": str(deep_via_junc)})
            self.assertNotEqual(rc_in, 0)
            self.assertFalse((real_outside / "L1" / "L2" / "L3" / "L4" / "claude_cfg" / "settings.json").exists())
            rc_un = self._run_uninstall(["--platforms", "claude"], extra_env={"CLAUDE_CONFIG_DIR": str(deep_via_junc)})
            self.assertNotEqual(rc_un, 0)

            # R03 P2: Common ancestor junction above BOTH home and external custom root MUST ALSO be rejected
            common_home = junc_top / "L1" / "common_home"
            common_claude = junc_top / "L1" / "common_claude"
            self.assertTrue(install_mod.has_reparse_chain(common_home))
            self.assertFalse(install_mod.is_safe_dir_target(common_claude, common_home))
            self.assertFalse(uninstall_mod.is_safe_dir_target(common_claude, common_home))
        finally:
            if sys.platform == "win32":
                os.rmdir(junc_top)
            else:
                junc_top.unlink()

    def test_r07_registry_failure_corrupt_registry_and_conflict_keep_observer_safe(self) -> None:
        custom_claude = self.root / "custom_claude_r07"
        custom_claude.mkdir(parents=True, exist_ok=True)
        reg_path = self.home / ".ai-monitor" / ".registered_hooks.json"

        # 1. If .registered_hooks.json cannot be written, install aborts with exit 1 BEFORE modifying custom_claude
        real_write_json = install_mod.atomic_write_json

        def fail_registry_write(target: Path, data: dict, expected_orig_bytes: bytes | None = None) -> bytes:
            if target.name == ".registered_hooks.json":
                raise PermissionError("registry locked")
            return real_write_json(target, data, expected_orig_bytes=expected_orig_bytes)

        err_reg = io.StringIO()
        with mock.patch.object(install_mod, "atomic_write_json", side_effect=fail_registry_write):
            rc_fail_reg = self._run_install(
                ["--platforms", "claude"],
                extra_env={"CLAUDE_CONFIG_DIR": str(custom_claude)},
                stderr_buf=err_reg,
            )
        self.assertEqual(rc_fail_reg, 1)
        self.assertTrue(len(err_reg.getvalue().strip()) > 0)
        self.assertFalse((custom_claude / "settings.json").exists())

        # 2. Rollback conflict on custom root (1st platform custom codex externally edited, 2nd platform claude fails):
        #    custom_codex MUST remain in .registered_hooks.json so later uninstall cleans it without orphaning!
        custom_codex = self.root / "custom_codex_r07"
        custom_codex.mkdir(parents=True, exist_ok=True)
        claude_cfg = self.home / ".claude" / "settings.json"
        real_write_bytes = install_mod.atomic_write_bytes

        def fail_claude_after_custom_codex_edit(
            target: Path,
            payload: bytes,
            mode_600: bool = False,
            expected_orig_bytes: bytes | None = None,
        ) -> None:
            if target == claude_cfg and (custom_codex / "hooks.json").is_file():
                cur = json.loads((custom_codex / "hooks.json").read_text(encoding="utf-8"))
                cur["user_external_flag"] = True
                (custom_codex / "hooks.json").write_text(json.dumps(cur), encoding="utf-8")
                raise OSError("claude failed after custom codex written")
            real_write_bytes(target, payload, mode_600=mode_600, expected_orig_bytes=expected_orig_bytes)

        with mock.patch.object(install_mod, "atomic_write_bytes", side_effect=fail_claude_after_custom_codex_edit):
            rc_conf = self._run_install(
                ["--platforms", "codex,claude"],
                extra_env={"CODEX_HOME": str(custom_codex)},
            )
        self.assertEqual(rc_conf, 1)
        self.assertTrue(reg_path.is_file())
        reg_list = json.loads(reg_path.read_text(encoding="utf-8"))["configs"]
        self.assertIn(os.path.normpath(str(custom_codex / "hooks.json")), reg_list)

        # 3. Corrupt, empty {}, or unknown-key .registered_hooks.json causes uninstall to fail closed and KEEP hook_observer.py!
        saved_good_reg = reg_path.read_bytes()
        for bad_reg in (b"{corrupt-registry\n", b"{}\n", b'{"unexpected": 1}\n'):
            reg_path.write_bytes(bad_reg)
            rc_bad_un = self._run_uninstall()
            self.assertEqual(rc_bad_un, 1)
            self.assertTrue((self.home / ".ai-monitor" / "hook_observer.py").is_file())

        # 4. Crafted .registered_hooks.json entry pointing to project settings.local.json MUST fail closed and NEVER touch it!
        proj_local = self.root / "user_proj" / ".claude" / "settings.local.json"
        proj_local.parent.mkdir(parents=True, exist_ok=True)
        proj_local_raw = (
            '{"hooks":{"Stop":[{"hooks":[{"type":"command","command":'
            + json.dumps(f'python "{self.home}/.ai-monitor/hook_observer.py" --platform claude')
            + '}]}]}}\n'
        ).encode("utf-8")
        proj_local.write_bytes(proj_local_raw)
        reg_path.write_text(
            json.dumps({"configs": [str(proj_local)], "by_platform": {"claude": [str(proj_local)]}}) + "\n",
            encoding="utf-8",
        )
        self.assertEqual(self._run_uninstall(), 1)
        self.assertEqual(proj_local.read_bytes(), proj_local_raw)
        self.assertTrue((self.home / ".ai-monitor" / "hook_observer.py").is_file())

        # Restore valid registry -> uninstall (without CODEX_HOME) cleans custom_codex while keeping user_external_flag!
        reg_path.write_bytes(saved_good_reg)
        self.assertEqual(self._run_uninstall(), 0)
        cleaned_custom = json.loads((custom_codex / "hooks.json").read_text(encoding="utf-8"))
        self.assertTrue(cleaned_custom["user_external_flag"])
        self.assertNotIn("hooks", cleaned_custom)
        self.assertFalse((self.home / ".ai-monitor" / "hook_observer.py").exists())

        # 5. Pre-existing registered custom Codex profile stays registered when a later re-install fails backup + recovery read!
        self.assertEqual(self._run_install(["--platforms", "codex"], extra_env={"CODEX_HOME": str(custom_codex)}), 0)
        real_read_b = install_mod.read_bounded_bytes
        orig_backup = install_mod.create_unique_backup
        failed_once = {"hit": False}

        def fail_backup_then_read(path: Path):
            if path == custom_codex / "hooks.json":
                failed_once["hit"] = True
                raise OSError("backup failed")
            return orig_backup(path)

        def fail_recovery_read_only(path: Path, max_bytes: int):
            if failed_once["hit"] and path == custom_codex / "hooks.json":
                return False, b""
            return real_read_b(path, max_bytes)

        with (
            mock.patch.object(install_mod, "create_unique_backup", side_effect=fail_backup_then_read),
            mock.patch.object(install_mod, "read_bounded_bytes", side_effect=fail_recovery_read_only),
        ):
            rc_reinst = self._run_install(["--platforms", "codex"], extra_env={"CODEX_HOME": str(custom_codex)})
        self.assertEqual(rc_reinst, 1)
        reg_after_fail = json.loads(reg_path.read_text(encoding="utf-8"))["configs"]
        self.assertIn(os.path.normpath(str(custom_codex / "hooks.json")), reg_after_fail)
        self.assertEqual(self._run_uninstall(), 0)
        self.assertNotIn("hooks", json.loads((custom_codex / "hooks.json").read_text(encoding="utf-8")))

        # 6. User-added Python flags (-B, -I, -X utf8) on hook commands keep customized commands AND preserve hook_observer.py!
        self.assertEqual(self._run_install(["--platforms", "codex,claude"]), 0)
        cx_cfg = self.home / ".codex" / "hooks.json"
        cx_data = json.loads(cx_cfg.read_text(encoding="utf-8"))
        cx_data["hooks"]["Stop"][0]["hooks"][0]["command"] = (
            f'python -B -I -X utf8 "{self.home}/.ai-monitor/hook_observer.py" --platform codex'
        )
        cx_cfg.write_text(json.dumps(cx_data, indent=2), encoding="utf-8")
        self.assertEqual(self._run_uninstall(), 0)
        self.assertIn("-X utf8", cx_cfg.read_text(encoding="utf-8"))
        self.assertTrue((self.home / ".ai-monitor" / "hook_observer.py").is_file())

        # 7. R07 P2: Pre-existing invalid registry entries (settings.local.json, wrong Claude filename, relative path)
        #    MUST be rejected identically by BOTH install.py (without writing new hooks) AND uninstall.py!
        cx_cfg.write_text('{"marker": "before-bad-reg"}\n', encoding="utf-8")
        before_cx_bytes = cx_cfg.read_bytes()
        invalid_registries = [
            {"configs": [str(proj_local)]},
            {"configs": [str(self.home / ".claude" / "hooks.json")], "by_platform": {"claude": [str(self.home / ".claude" / "hooks.json")]}},
            {"configs": [".codex/hooks.json"]},
        ]
        for inv_reg in invalid_registries:
            reg_path.write_text(json.dumps(inv_reg) + "\n", encoding="utf-8")
            self.assertEqual(self._run_install(["--platforms", "codex"]), 1)
            self.assertEqual(cx_cfg.read_bytes(), before_cx_bytes)
            self.assertEqual(self._run_uninstall(), 1)
            self.assertTrue((self.home / ".ai-monitor" / "hook_observer.py").is_file())

        # Valid legacy configs-only registry format (without by_platform) continues to work in BOTH install and uninstall
        reg_path.write_text(json.dumps({"configs": [str(custom_codex / "hooks.json")]}) + "\n", encoding="utf-8")
        self.assertEqual(self._run_install(["--platforms", "codex"]), 0)
        self.assertEqual(self._run_uninstall(), 0)

    def test_r11_a12_a19_hermetic_env_eof_and_invalid_platform(self) -> None:
        self.assertEqual(self._run_install(["--platforms", "nonexistent_tool"]), 2)
        with (
            mock.patch.object(Path, "home", return_value=self.home),
            mock.patch.dict(os.environ, self._hermetic_env(), clear=True),
            mock.patch("builtins.input", side_effect=EOFError),
            mock.patch.object(sys, "argv", ["install.py", "--lang", "en"]),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(install_mod.main(), 0)
        self.assertFalse((self.home / ".ai-monitor" / "ai_monitor.pyw").exists())

        outer_xdg = self.root / "outer_host_xdg"
        (outer_xdg / "applications").mkdir(parents=True, exist_ok=True)
        canary_desktop = outer_xdg / "applications" / "ai-monitor.desktop"
        canary_raw = f"[Desktop Entry]\nType=Application\nExec=python3 {self.home}/.ai-monitor/ai_monitor.pyw\n"
        canary_desktop.write_text(canary_raw, encoding="utf-8")
        with mock.patch.dict(os.environ, {"XDG_DATA_HOME": str(outer_xdg)}, clear=False):
            with mock.patch.object(sys, "platform", "linux"):
                self.assertEqual(self._run_install(), 0)
                self.assertEqual(self._run_uninstall(), 0)
        self.assertEqual(canary_desktop.read_text(encoding="utf-8"), canary_raw)

    def test_a35_freedesktop_three_layer_exec_escaping_and_roundtrip(self) -> None:
        # Plain path needs no quotes
        self.assertEqual(install_mod.escape_freedesktop_exec_arg("/usr/bin/python3"), "/usr/bin/python3")
        # Spec check: single literal backslash inside quoted arg -> 4 backslashes in INI string; $ -> 2 backslashes before $
        self.assertEqual(install_mod.escape_freedesktop_exec_arg(r"/opt/a\b"), r'"/opt/a\\\\b"')
        self.assertEqual(install_mod.escape_freedesktop_exec_arg("/opt/$var"), r'"/opt/\\$var"')

        tricky = r'/home/user/My Apps/a\b"c$d`e#1*2?3~4|5%6/python3'
        escaped = install_mod.escape_freedesktop_exec_arg(tricky)
        self.assertEqual(install_mod.parse_freedesktop_exec_tokens(escaped), [tricky])
        self.assertEqual(uninstall_mod.parse_freedesktop_exec_tokens(escaped), [tricky])
        self.assertEqual(shlex.split(shlex.quote(tricky)), [tricky])
        with self.assertRaises(ValueError):
            install_mod.escape_freedesktop_exec_arg("/bad/newline\npath")

    def test_c01_modified_scripts_preserved_across_repeated_uninstalls_and_prerecord_backed_up(self) -> None:
        folder = self.home / ".ai-monitor"
        # 0 modified: clean removal across full uninstall
        self.assertEqual(self._run_install(), 0)
        self.assertEqual(self._run_uninstall(), 0)
        self.assertFalse(folder.exists())

        # 1 modified and 2 modified: original .installation.json and edited scripts survive BOTH uninstall runs
        for mod_names in (("ai_monitor.pyw",), ("ai_monitor.pyw", "hook_observer.py")):
            with self.subTest(modified=mod_names):
                self.assertEqual(self._run_install(), 0)
                expected_bytes: dict[str, bytes] = {}
                for name in mod_names:
                    p = folder / name
                    edited = p.read_bytes() + f"\n# user edit {name}\n".encode("utf-8")
                    p.write_bytes(edited)
                    expected_bytes[name] = edited
                self.assertEqual(self._run_uninstall(), 0)
                self.assertTrue((folder / ".installation.json").is_file())
                for name, raw in expected_bytes.items():
                    self.assertEqual((folder / name).read_bytes(), raw)
                # Second consecutive uninstall MUST still protect both modified scripts!
                self.assertEqual(self._run_uninstall(), 0)
                self.assertTrue((folder / ".installation.json").is_file())
                for name, raw in expected_bytes.items():
                    self.assertEqual((folder / name).read_bytes(), raw)
                # Clean up temp profile for next subtest
                for child in list(folder.iterdir()):
                    child.unlink()
                folder.rmdir()

        # Pre-record recognized pair (no .installation.json) must back up both scripts before unlinking
        folder.mkdir()
        orig_pair: dict[str, bytes] = {}
        for name in install_mod.CORE_FILES:
            raw = (PKG_ROOT / name).read_bytes() + b"\n# pre-record edit\n"
            (folder / name).write_bytes(raw)
            orig_pair[name] = raw
        self.assertEqual(self._run_uninstall(), 0)
        for name, raw in orig_pair.items():
            baks = list(folder.glob(f"{name}.bak-*"))
            self.assertEqual(len(baks), 1, name)
            self.assertEqual(baks[0].read_bytes(), raw)

    def test_c02_explicit_empty_platforms_rejected_before_any_modification(self) -> None:
        self.assertEqual(self._run_install(), 0)
        folder = self.home / ".ai-monitor"
        (folder / "settings.json").write_text('{"theme":"light"}\n', encoding="utf-8")
        (folder / "local_descriptions.json").write_text('{"tr":{}}\n', encoding="utf-8")
        watched = [
            self.home / ".gemini" / "config" / "hooks.json",
            self.home / ".codex" / "hooks.json",
            self.home / ".claude" / "settings.json",
            folder / "settings.json",
            folder / "local_descriptions.json",
            folder / "ai_monitor.pyw",
            folder / "hook_observer.py",
        ]
        before = {p: p.read_bytes() for p in watched}
        for bad_val in ("", "   ", ",", "codex,", ",claude", "unknown"):
            with self.subTest(bad_platforms=bad_val):
                self.assertEqual(self._run_install(["--platforms", bad_val]), 2)
                self.assertEqual(self._run_uninstall(["--platforms", bad_val]), 2)
                for p, raw in before.items():
                    self.assertEqual(p.read_bytes(), raw)

        # Single-platform uninstall still touches ONLY that platform and preserves prefs
        self.assertEqual(self._run_uninstall(["--platforms", "codex"]), 0)
        self.assertNotIn("hooks", json.loads((self.home / ".codex" / "hooks.json").read_text(encoding="utf-8")))
        self.assertIn("ai-monitor", json.loads((self.home / ".gemini" / "config" / "hooks.json").read_text(encoding="utf-8")))
        self.assertIn("hooks", json.loads((self.home / ".claude" / "settings.json").read_text(encoding="utf-8")))
        self.assertEqual((folder / "settings.json").read_bytes(), before[folder / "settings.json"])

    def test_c03_transient_unlink_permission_error_recovers_on_retry_and_reinstall(self) -> None:
        folder = self.home / ".ai-monitor"
        real_unlink = Path.unlink
        for fail_target in ("hook_observer.py", "settings.json", "ai_monitor.pyw", ".installation.json"):
            with self.subTest(fail_target=fail_target):
                self.assertEqual(self._run_install(), 0)
                (folder / "settings.json").write_text('{"theme":"dark"}\n', encoding="utf-8")
                tripped = {"hit": False}

                def flaky_unlink(path_self: Path, *args, **kwargs):
                    if path_self.parent == folder and path_self.name == fail_target and not tripped["hit"]:
                        tripped["hit"] = True
                        raise PermissionError(f"locked {fail_target}")
                    return real_unlink(path_self, *args, **kwargs)

                with mock.patch.object(Path, "unlink", autospec=True, side_effect=flaky_unlink):
                    self.assertEqual(self._run_uninstall(), 1)
                self.assertTrue((folder / ".installation.json").is_file())
                # Reinstall right after interrupted uninstall must succeed cleanly
                self.assertEqual(self._run_install(), 0)
                # Repeat failure then retry uninstall -> must succeed and clean up folder completely
                tripped["hit"] = False
                with mock.patch.object(Path, "unlink", autospec=True, side_effect=flaky_unlink):
                    self.assertEqual(self._run_uninstall(), 1)
                self.assertEqual(self._run_uninstall(), 0)
                self.assertFalse(folder.exists())

    def test_c04_customized_canonical_launcher_survives_second_uninstall_and_reinstall(self) -> None:
        folder = self.home / ".ai-monitor"
        script = folder / "ai_monitor.pyw"

        # 1. Windows .lnk edited to another canonical description ("AI Monitor")
        self.assertEqual(self._run_install(), 0)
        start_dir = self.home / "StartMenu"
        start_dir.mkdir(parents=True, exist_ok=True)
        lnk = start_dir / "AI Monitor.lnk"
        gui = install_mod._default_gui_python()
        orig_lnk = build_ms_shllink_bytes(gui, f'"{script}"', "AI Monitor / AI Izleme", str(self.home))
        edited_lnk = build_ms_shllink_bytes(gui, f'"{script}"', "AI Monitor", str(self.home))

        def fake_save_lnk(_cmd, *, env, **kwargs):
            Path(env["AIM_LNK"]).write_bytes(orig_lnk)

        with (
            mock.patch.object(sys, "platform", "win32"),
            mock.patch.object(install_mod.subprocess, "run", side_effect=fake_save_lnk),
        ):
            self.assertTrue(install_mod.create_windows_shortcut(lnk, gui, script, self.home, self.home))
            lnk.write_bytes(edited_lnk)
            self.assertEqual(self._run_uninstall(), 0)
            self.assertEqual(lnk.read_bytes(), edited_lnk)
            self.assertEqual(self._run_uninstall(), 0)
            self.assertEqual(lnk.read_bytes(), edited_lnk)
            self.assertFalse(install_mod.create_windows_shortcut(lnk, gui, script, self.home, self.home))
            self.assertEqual(lnk.read_bytes(), edited_lnk)

        # 2. Linux .desktop Name changed to another canonical title ("AI İzleme")
        with (
            mock.patch.object(sys, "platform", "linux"),
            mock.patch.dict(os.environ, self._hermetic_env(), clear=True),
        ):
            gui_l = install_mod._default_gui_python()
            ok, desk = install_mod.create_linux_desktop_entry(self.home, gui_l, script)
            self.assertTrue(ok)
            edited_desk = desk.read_bytes().replace(b"Name=AI Monitor\n", b"Name=AI \xc4\xb0zleme\n", 1)
            desk.write_bytes(edited_desk)
            self.assertEqual(self._run_uninstall(), 0)
            self.assertEqual(desk.read_bytes(), edited_desk)
            self.assertEqual(self._run_uninstall(), 0)
            self.assertEqual(desk.read_bytes(), edited_desk)
            self.assertFalse(install_mod.create_linux_desktop_entry(self.home, gui_l, script)[0])
            self.assertEqual(desk.read_bytes(), edited_desk)

    def test_c05_c06_equivalent_hook_paths_preserved_and_antigravity_disabled_kept(self) -> None:
        # C05: Keep-only path normalization preserves observer for '.' and '..' path variants without matching .bak
        self.assertEqual(self._run_install(["--platforms", "codex"]), 0)
        obs = self.home / ".ai-monitor" / "hook_observer.py"
        cx_cfg = self.home / ".codex" / "hooks.json"
        equiv_cmds = [
            f'python -I "{self.home}\\.ai-monitor\\.\\hook_observer.py" --platform codex',
            f'python -I "{self.home}\\.ai-monitor\\..\\.ai-monitor\\hook_observer.py" --platform codex',
            f'python -I "{self.home}/.ai-monitor/./hook_observer.py" --platform codex',
            'python -I "~/.ai-monitor/./hook_observer.py" --platform codex',
        ]
        for cmd in equiv_cmds:
            with self.subTest(cmd=cmd):
                self.assertEqual(self._run_install(["--platforms", "codex"]), 0)
                data = json.loads(cx_cfg.read_text(encoding="utf-8"))
                data["hooks"]["Stop"][0]["hooks"][0]["command"] = cmd
                cx_cfg.write_text(json.dumps(data), encoding="utf-8")
                self.assertEqual(self._run_uninstall(), 0)
                self.assertTrue(obs.is_file())
                self.assertEqual(json.loads(cx_cfg.read_text(encoding="utf-8"))["hooks"]["Stop"][0]["hooks"][0]["command"], cmd)
                cx_cfg.write_text("{}", encoding="utf-8")

        # Negative cases: .bak and foreign user must NOT match
        cx_cfg.write_text(
            json.dumps({
                "hooks": {
                    "Stop": [{"hooks": [
                        {"type": "command", "command": f'python -I "{self.home}/.ai-monitor/./hook_observer.py.bak"'},
                        {"type": "command", "command": 'python -I "/other/.ai-monitor/./hook_observer.py"'},
                    ]}]
                }
            }),
            encoding="utf-8",
        )
        self.assertFalse(uninstall_mod.config_still_references_script(cx_cfg, self.home, obs))

        # POSIX pure path test
        posix_home = PurePosixPath("/home/alice")
        posix_obs = posix_home / ".ai-monitor" / "hook_observer.py"
        target_set = {uninstall_mod._norm_keep_ref_path(str(posix_obs), True)}
        self.assertTrue(
            uninstall_mod._handler_references_script_conservatively(
                {"command": "python3 -I /home/alice/.ai-monitor/../.ai-monitor/./hook_observer.py"},
                posix_home,
                target_set,
            )
        )

        # C06: Antigravity enabled=False preference survives reinstalls; fresh and enabled=True remain True
        ag_cfg = self.home / ".gemini" / "config" / "hooks.json"
        ag_cfg.write_text('{"other_tool": {"enabled": true}}\n', encoding="utf-8")
        self.assertEqual(self._run_install(["--platforms", "antigravity"]), 0)
        d1 = json.loads(ag_cfg.read_text(encoding="utf-8"))
        self.assertIs(d1["ai-monitor"]["enabled"], True)
        self.assertEqual(d1["other_tool"], {"enabled": True})

        d1["ai-monitor"]["enabled"] = False
        ag_cfg.write_text(json.dumps(d1, indent=2), encoding="utf-8")
        self.assertEqual(self._run_install(), 0)
        self.assertIs(json.loads(ag_cfg.read_text(encoding="utf-8"))["ai-monitor"]["enabled"], False)
        self.assertEqual(self._run_install(["--platforms", "antigravity"]), 0)
        d2 = json.loads(ag_cfg.read_text(encoding="utf-8"))
        self.assertIs(d2["ai-monitor"]["enabled"], False)
        self.assertEqual(d2["other_tool"], {"enabled": True})

    def _seed_prerecord_with_edited_observer(self) -> tuple[Path, Path, Path, bytes, bytes]:
        folder = self.home / ".ai-monitor"
        folder.mkdir(parents=True, exist_ok=True)
        gui_bytes = (PKG_ROOT / "ai_monitor.pyw").read_bytes()
        obs_edited = (PKG_ROOT / "hook_observer.py").read_bytes() + b"\n# unique local observer edit D01\n"
        gui_path = folder / "ai_monitor.pyw"
        obs_path = folder / "hook_observer.py"
        gui_path.write_bytes(gui_bytes)
        obs_path.write_bytes(obs_edited)
        (folder / "settings.json").write_text('{"theme":"dark","lang":"tr"}\n', encoding="utf-8")
        self.assertFalse((folder / ".installation.json").exists())
        return folder, gui_path, obs_path, gui_bytes, obs_edited

    @staticmethod
    def _find_preserved_locations(folder: Path, filename: str, expected_bytes: bytes) -> list[Path]:
        expected_sha = hashlib.sha256(expected_bytes).hexdigest()
        hits: list[Path] = []
        candidates = [folder / filename, *sorted(folder.glob(f"{filename}.bak-*"))]
        for cand in candidates:
            if cand.is_file():
                raw = cand.read_bytes()
                if raw == expected_bytes and hashlib.sha256(raw).hexdigest() == expected_sha:
                    hits.append(cand)
        return hits

    def test_d01_path_a_prerecord_custom_hook_preserves_edited_observer_on_reinstall(self) -> None:
        folder, gui_path, observer, gui_orig, edited = self._seed_prerecord_with_edited_observer()
        codex_cfg = self.home / ".codex" / "hooks.json"
        custom_handler = {
            "type": "command",
            "command": f'python -I "{observer}" --platform codex',
        }
        codex_cfg.write_text(json.dumps({"hooks": {"Stop": [{"hooks": [custom_handler]}]}}), encoding="utf-8")

        self.assertEqual(self._run_uninstall(), 0)
        self.assertEqual(observer.read_bytes(), edited)
        self.assertFalse(gui_path.exists())
        self.assertEqual(len(list(folder.glob("ai_monitor.pyw.bak-*"))), 1)
        self.assertEqual(len(list(folder.glob("hook_observer.py.bak-*"))), 1)
        after_un_hooks = json.loads(codex_cfg.read_text(encoding="utf-8"))
        self.assertIn(custom_handler, after_un_hooks["hooks"]["Stop"][0]["hooks"])

        self.assertEqual(self._run_install(["--platforms", "codex"]), 0)
        after_in_hooks = json.loads(codex_cfg.read_text(encoding="utf-8"))
        stop_handlers = [h for grp in after_in_hooks["hooks"]["Stop"] for h in grp.get("hooks", [])]
        self.assertIn(custom_handler, stop_handlers)
        obs_preserved = self._find_preserved_locations(folder, "hook_observer.py", edited)
        self.assertTrue(obs_preserved, "Edited pre-record hook_observer.py bytes were lost on reinstall (Path A)")
        gui_preserved = self._find_preserved_locations(folder, "ai_monitor.pyw", gui_orig)
        self.assertTrue(gui_preserved)

    def test_d01_path_b_prerecord_interrupted_keep_data_uninstall_preserves_edited_observer(self) -> None:
        folder, gui_path, observer, gui_orig, edited = self._seed_prerecord_with_edited_observer()
        real_unlink = Path.unlink
        tripped = {"hit": False}

        def fail_first_gui_unlink(path_self: Path, *args, **kwargs):
            if path_self == gui_path and not tripped["hit"]:
                tripped["hit"] = True
                raise PermissionError("simulated locked ai_monitor.pyw")
            return real_unlink(path_self, *args, **kwargs)

        with mock.patch.object(Path, "unlink", autospec=True, side_effect=fail_first_gui_unlink):
            self.assertEqual(self._run_uninstall(["--keep-data"]), 1)
        self.assertTrue(gui_path.is_file())
        self.assertEqual(observer.read_bytes(), edited)

        self.assertEqual(self._run_install(["--platforms", "codex"]), 0)
        obs_preserved = self._find_preserved_locations(folder, "hook_observer.py", edited)
        self.assertTrue(obs_preserved, "Edited pre-record hook_observer.py bytes were lost on reinstall (Path B)")
        self.assertEqual(len(list(folder.glob("ai_monitor.pyw.bak-*"))), 1)
        self.assertEqual(len(list(folder.glob("hook_observer.py.bak-*"))), 1)
        self.assertTrue(self._find_preserved_locations(folder, "ai_monitor.pyw", gui_orig))

    def test_d01_second_script_backup_failure_aborts_without_record_or_script_loss(self) -> None:
        folder, gui_path, observer, gui_orig, edited = self._seed_prerecord_with_edited_observer()
        real_backup = uninstall_mod.create_unique_backup

        def fail_second_backup(path: Path, src_bytes: bytes) -> Path:
            if path == observer:
                raise PermissionError("simulated backup failure on observer")
            return real_backup(path, src_bytes)

        err_buf = io.StringIO()
        with mock.patch.object(uninstall_mod, "create_unique_backup", side_effect=fail_second_backup):
            rc = self._run_uninstall(["--keep-data"], stderr_buf=err_buf)
        self.assertEqual(rc, 1)
        self.assertFalse((folder / ".installation.json").exists())
        self.assertEqual(gui_path.read_bytes(), gui_orig)
        self.assertEqual(observer.read_bytes(), edited)

    def test_d01_controls_direct_upgrade_recorded_custom_hook_and_dry_run(self) -> None:
        # 1. Dry-run on pre-record --keep-data creates no backups and no .installation.json
        folder, _gui_path, observer, _gui_orig, edited = self._seed_prerecord_with_edited_observer()
        self.assertEqual(self._run_uninstall(["--keep-data", "--dry-run"]), 0)
        self.assertFalse((folder / ".installation.json").exists())
        self.assertEqual(list(folder.glob("*.bak-*")), [])

        # 2. Direct upgrade from pre-record creates exact backup of edited observer
        self.assertEqual(self._run_install(["--platforms", "codex"]), 0)
        obs_baks = list(folder.glob("hook_observer.py.bak-*"))
        self.assertEqual(len(obs_baks), 1)
        self.assertEqual(obs_baks[0].read_bytes(), edited)

        # 3. Recorded install + edited observer + custom hook: reinstall refuses with exit 1 and keeps edited observer
        self.assertEqual(self._run_uninstall(), 0)
        for bak in list(folder.glob("*.bak-*")):
            bak.unlink()
        if folder.exists() and not any(folder.iterdir()):
            folder.rmdir()
        self.assertEqual(self._run_install(["--platforms", "codex"]), 0)
        recorded_edit = observer.read_bytes() + b"\n# recorded local edit\n"
        observer.write_bytes(recorded_edit)
        codex_cfg = self.home / ".codex" / "hooks.json"
        custom_handler = {"type": "command", "command": f'python -I "{observer}" --platform codex'}
        codex_cfg.write_text(json.dumps({"hooks": {"Stop": [{"hooks": [custom_handler]}]}}), encoding="utf-8")
        self.assertEqual(self._run_uninstall(), 0)
        self.assertEqual(observer.read_bytes(), recorded_edit)
        self.assertEqual(self._run_install(["--platforms", "codex"]), 1)
        self.assertEqual(observer.read_bytes(), recorded_edit)

    def test_v11_skill_hashes_reserved_keep_data_and_full_uninstall(self) -> None:
        folder = self.home / ".ai-monitor"
        folder.mkdir(parents=True, exist_ok=True)
        sh_path = folder / "skill_hashes.json"
        foreign_bytes = b'{"version": 1, "hashes": {}}\n'
        sh_path.write_bytes(foreign_bytes)

        # 1. Unowned pre-existing skill_hashes.json without install ownership blocks clean install
        self.assertEqual(self._run_install(["--platforms", "codex"]), 1)
        self.assertEqual(sh_path.read_bytes(), foreign_bytes)
        sh_path.unlink()
        folder.rmdir()

        # 2. Normal install + created skill_hashes.json -> --keep-data preserves it, full uninstall removes it
        self.assertEqual(self._run_install(["--platforms", "codex"]), 0)
        sh_path.write_bytes(foreign_bytes)
        self.assertEqual(self._run_uninstall(["--keep-data"]), 0)
        self.assertTrue(sh_path.is_file())
        self.assertEqual(sh_path.read_bytes(), foreign_bytes)

        # 3. Reinstall and full uninstall cleanly removes skill_hashes.json and empty folder
        self.assertEqual(self._run_install(["--platforms", "codex"]), 0)
        self.assertEqual(self._run_uninstall(), 0)
        self.assertFalse(sh_path.exists())
        self.assertFalse(folder.exists())


if __name__ == "__main__":
    unittest.main()
