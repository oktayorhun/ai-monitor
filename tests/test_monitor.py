from __future__ import annotations

import contextlib
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

PKG_ROOT = Path(__file__).resolve().parents[1]


def load_monitor():
    loader = importlib.machinery.SourceFileLoader("ai_monitor_gui", str(PKG_ROOT / "ai_monitor.pyw"))
    spec = importlib.util.spec_from_loader("ai_monitor_gui", loader)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["ai_monitor_gui"] = mod
    spec.loader.exec_module(mod)
    return mod


mon = load_monitor()


class MonitorRegressionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.home = self.root / "home"
        self.base_dir = self.home / ".ai-monitor"
        self.gem_cfg = self.home / ".gemini" / "config"
        self.ag_brain = self.home / ".gemini" / "antigravity" / "brain"
        self.builtin_sk = self.home / ".gemini" / "antigravity" / "builtin" / "skills"
        self.codex_cfg = self.home / ".codex"
        self.claude_cfg = self.home / ".claude"
        for d in (self.home, self.base_dir):
            d.mkdir(parents=True, exist_ok=True)

        mon._HOOK_CFG_CACHE.clear()
        clean_env = {
            k: v
            for k, v in os.environ.items()
            if k not in ("CLAUDE_PROJECT_DIR", "CODEX_HOME", "CLAUDE_CONFIG_DIR", "XDG_DATA_HOME")
        }
        self.patches = [
            mock.patch.dict(os.environ, clean_env, clear=True),
            mock.patch.object(mon, "HOME", self.home),
            mock.patch.object(mon, "BASE_DIR", self.base_dir),
            mock.patch.object(mon, "LAST_ACTIVE_FILE", self.base_dir / "last_active.json"),
            mock.patch.object(mon, "PREFS_FILE", self.base_dir / "settings.json"),
            mock.patch.object(mon, "LOCAL_OVERRIDES_FILE", self.base_dir / "local_descriptions.json"),
            mock.patch.object(mon, "SKILL_HASHES_FILE", self.base_dir / "skill_hashes.json"),
            mock.patch.object(mon, "IPC_TOKEN_FILE", self.base_dir / ".ipc_token"),
            mock.patch.object(mon, "GEMINI_CONFIG", self.gem_cfg),
            mock.patch.object(mon, "AG_BRAIN_DIR", self.ag_brain),
            mock.patch.object(mon, "BUILTIN_SKILLS_DIR", self.builtin_sk),
            mock.patch.object(mon, "CODEX_CONFIG", self.codex_cfg),
            mock.patch.object(mon, "CLAUDE_CONFIG", self.claude_cfg),
        ]
        for p in self.patches:
            p.start()

    def tearDown(self) -> None:
        for p in reversed(self.patches):
            p.stop()
        self.tmp.cleanup()

    def _make_dir_link(self, link_path: Path, target_dir: Path) -> None:
        if sys.platform == "win32":
            proc = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(link_path), str(target_dir)],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0 or not link_path.exists():
                self.skipTest(f"Unable to create NTFS junction in test temp dir: {proc.stderr}")
        else:
            os.symlink(target_dir, link_path, target_is_directory=True)

    def _remove_dir_link(self, link_path: Path) -> None:
        if link_path.exists() or link_path.is_symlink():
            if sys.platform == "win32":
                os.rmdir(link_path)
            else:
                link_path.unlink()

    def test_i18n_symmetry_placeholders_and_no_em_dash(self) -> None:
        en_keys = set(mon.I18N["en"].keys())
        ph_re = re.compile(r"\{([a-zA-Z0-9_]+)\}")
        for lang in ("tr", "en", "fa", "ja"):
            self.assertEqual(set(mon.I18N[lang].keys()), en_keys, f"Key mismatch in {lang}")
            for k, val in mon.I18N[lang].items():
                self.assertTrue(isinstance(val, str) and val.strip(), f"Empty {lang}.{k}")
                self.assertNotIn("\u2014", val, f"Em-dash found in {lang}.{k}")
                self.assertEqual(
                    set(ph_re.findall(val)),
                    set(ph_re.findall(mon.I18N["en"][k])),
                    f"Placeholder mismatch in {lang}.{k}",
                )

        for p in PKG_ROOT.iterdir():
            if p.is_file():
                txt = p.read_text(encoding="utf-8")
                self.assertNotIn("\u2014", txt, f"Em-dash found in {p.name}")

    def test_a08_a40_hidden_dir_protocol_ref_and_traversal_block(self) -> None:
        ws = self.root / "proj"
        (ws / ".agents").mkdir(parents=True)
        hidden_proto = ws / ".agents" / "workflow-guide.md"
        hidden_proto.write_text("# Workflow Protocol\n", encoding="utf-8")

        outside = self.root / "secret.md"
        outside.write_text("# Secret\n", encoding="utf-8")

        rule = ws / "AGENTS.md"
        rule.write_text(
            "Read `.agents/workflow-guide.md`, `./.agents/workflow-guide.md`, and `../secret.md`.\n",
            encoding="utf-8",
        )
        refs = mon.extract_md_references_from_rule(rule, ws)
        self.assertEqual(len(refs), 1)
        self.assertEqual(refs[0].resolve(), hidden_proto.resolve())

    def test_b04_codex_stop_keeps_only_matching_session_usage(self) -> None:
        app = object.__new__(mon.IzlemePanosuApp)
        app.codex_project_names = {}
        app.codex_db_cached_state = {}
        app.codex_cached_key = ("", 0.0)
        app.codex_cached_state = {}
        cid = "thread-0010"
        sessions = self.codex_cfg / "sessions"
        sessions.mkdir(parents=True)
        path = sessions / f"rollout-2026-12-22T10-00-00-{cid}.jsonl"
        count = {
            "type": "token_count",
            "info": {"last_token_usage": {"input_tokens": 50, "output_tokens": 10}},
            "rate_limits": {"primary": {"used_percent": 25, "window_minutes": 300}},
        }
        path.write_text(
            json.dumps({"type": "session_meta", "payload": {"id": cid}}) + "\n"
            + json.dumps({"type": "event_msg", "payload": count}) + "\n",
            encoding="utf-8",
        )
        app.codex_sess_path = path
        mt = app.codex_sess_mtime = path.stat().st_mtime
        hook = {
            "conversation_id": cid, "last_event": "Stop", "running": False, "updated_at": mt + 1,
            "active_agents": {"worker": {"status": "recent"}},
        }
        # The hook may already be newer at startup. Repeated polls must reuse the parsed file.
        with mock.patch.object(mon, "read_codex_live_session", wraps=mon.read_codex_live_session) as read:
            for stamp in (mt + 1, mt, mt + 2):
                merged = app.merge_codex_state(dict(hook, updated_at=stamp), mt + 3)
                self.assertEqual(merged["usage"]["ctx_used"], 60)
                self.assertEqual(merged["usage"]["limit_5h_pct"], 25.0)
                self.assertEqual(merged["active_agents"], hook["active_agents"])
                self.assertFalse(merged["running"])
            self.assertEqual(read.call_count, 1)
        for other in ("", cid[:-1], "another-thread"):
            self.assertNotIn("usage", app.merge_codex_state(dict(hook, conversation_id=other), mt + 3))
        app.codex_db_cached_state = {"cloud_chat": True, "running": True, "conversation_id": "cloud"}
        cloud = app.merge_codex_state(hook, mt + 3)
        self.assertEqual(cloud["usage"], {"limit_5h_pct": 25.0})
        self.assertNotIn("usage", hook)
        app.codex_db_cached_state = {}
        app.codex_sess_path = None
        self.assertNotIn("usage", app.merge_codex_state(hook, mt + 3))

    def test_b05_codex_only_agent_starts_count_as_agents(self) -> None:
        calls = [
            ("wait_agent", {}), ("list_agents", {}), ("close_agent", {"name": "old"}),
            ("collaboration.send_message", {}), ("task_status", {"task_name": "status"}),
            ("spawn_agent", {"agent_type": "worker"}), ("functions.spawn_agent", {"task_name": "review"}),
            ("Agent", {"name": "editor"}), ("Task", {"subagent_type": "explorer"}),
        ]
        events = [
            {"type": "response_item", "payload": {"type": "function_call", "name": name, "arguments": json.dumps(args)}}
            for name, args in calls
        ]
        state = {"active_agents": {}, "active_skills": {}, "active_protocols": {}}
        mon._extract_codex_turn_activity(events, state, time.time())
        self.assertEqual(set(state["active_agents"]), {"worker", "review", "editor", "explorer"})

    def test_a11_corrupt_jsonl_and_timestamps_never_raise(self) -> None:
        sess = self.root / "rollout-test.jsonl"
        lines = [
            json.dumps({"type": "session_meta", "payload": "corrupt-string-payload"}),
            json.dumps({"type": "turn_context", "payload": 12345}),
            json.dumps({"type": "response_item", "payload": "bad"}),
            json.dumps(
                {
                    "type": "event_msg",
                    "payload": {
                        "type": "token_count",
                        "info": {
                            "last_token_usage": {"input_tokens": "not-a-number", "output_tokens": "NaN"},
                            "model_context_window": "bad",
                        },
                        "rate_limits": {"primary": {"used_percent": "inf", "window_minutes": "bad"}},
                    },
                }
            ),
            json.dumps(
                {
                    "type": "event_msg",
                    "payload": {
                        "type": "token_count",
                        "info": {
                            "last_token_usage": {"input_tokens": 50, "cached_input_tokens": 20, "output_tokens": 10},
                            "model_context_window": 200,
                        },
                        "rate_limits": {"primary": {"used_percent": 25, "window_minutes": 300}},
                    },
                }
            ),
        ]
        sess.write_text("\n".join(lines) + "\n", encoding="utf-8")
        st = mon.read_codex_live_session(sess, time.time())
        self.assertEqual(st["usage"]["in_tokens"], 30)
        self.assertEqual(st["usage"]["cache_tokens"], 20)
        self.assertEqual(st["usage"]["out_tokens"], 10)
        self.assertEqual(st["usage"]["limit_5h_pct"], 25.0)

    def test_b07_invalid_hook_time_never_keeps_activity_running(self) -> None:
        now = 10000.0
        for stamp in (None, "bad-ts", 0, -1, True, float("nan"), float("inf"), now + 900,
                      now - mon.HOOK_RUNNING_TIMEOUT_SEC, now - 1):
            with self.subTest(stamp=stamp):
                state = {"running": True, "active_skills": {"demo": {"status": "active"}}}
                if stamp is not None:
                    state["updated_at"] = stamp
                result = mon.IzlemePanosuApp.apply_hook_staleness(state, now)
                expected = stamp == now - 1
                self.assertIs(result["running"], expected)
                self.assertEqual(result["active_skills"]["demo"]["status"], "active" if expected else "recent")
                self.assertEqual(state["active_skills"]["demo"]["status"], "active")

    def test_b01_cached_antigravity_transcript_must_stay_inside_root(self) -> None:
        rel = Path(".system_generated") / "logs" / "transcript.jsonl"
        other = self.root / "unrelated"
        (other / rel).parent.mkdir(parents=True)
        (other / rel).write_text('{"input_tokens":84}', encoding="utf-8")
        for same_time in (True, False):
            with self.subTest(same_time=same_time), mock.patch.object(mon, "AG_BRAIN_DIR", self.ag_brain / str(same_time)):
                mon.AG_BRAIN_DIR.mkdir(parents=True)
                app = object.__new__(mon.IzlemePanosuApp)
                app.ag_fallback_tr = None
                app.ag_next_scan = 0.0
                app.usage_cache = {("claude", "control"): (1.0, {})}
                with tempfile.TemporaryDirectory(dir=mon.AG_BRAIN_DIR) as folder:
                    session = Path(folder)
                    original = session / rel
                    original.parent.mkdir(parents=True)
                    original.write_text('{"input_tokens":42}', encoding="utf-8")
                    os.utime(original, (100000, 100000))
                    self.assertEqual(app.read_antigravity_usage_cached({})["ctx_used"], 42)
                    self.assertEqual(app.ag_fallback_tr, original.resolve())
                stamp = 100000 if same_time else 200000
                os.utime(other / rel, (stamp, stamp))
                self._make_dir_link(session, other)
                try:
                    with mock.patch.object(mon, "read_jsonl_tail_lines") as read_tail:
                        self.assertEqual(app.read_antigravity_usage_cached({}), {})
                        read_tail.assert_not_called()
                    self.assertIsNone(app.ag_fallback_tr)
                    self.assertEqual(set(app.usage_cache), {("claude", "control")})
                    self.assertEqual(mon.read_jsonl_tail_lines(original), [])
                finally:
                    self._remove_dir_link(session)
                original.parent.mkdir(parents=True)
                original.write_text('{"input_tokens":63}', encoding="utf-8")
                os.utime(original, (100000, 100000))
                self.assertEqual(app.read_antigravity_usage_cached({})["ctx_used"], 63)
                self.assertEqual(app.read_antigravity_usage_cached({"conversation_id": "unknown"}), {})
                self.assertEqual(app.read_antigravity_usage_cached({"transcript_path": str(other / rel)}), {})

    def test_a22_a23_a25_a26_r06_platform_isolation_slugs_and_version_sort(self) -> None:
        # A22 + R06: Wrong --platform flag inside Codex hooks.json must NOT mark Codex connected
        self.codex_cfg.mkdir(parents=True, exist_ok=True)
        (self.codex_cfg / "hooks.json").write_text(
            json.dumps(
                {
                    "hooks": {
                        "Stop": [
                            {
                                "hooks": [
                                    {
                                        "type": "command",
                                        "command": f'python "{self.home}/.ai-monitor/hook_observer.py" --platform claude',
                                    }
                                ]
                            }
                        ]
                    }
                }
            ),
            encoding="utf-8",
        )
        self.claude_cfg.mkdir(parents=True, exist_ok=True)
        (self.claude_cfg / "settings.json").write_text(
            json.dumps(
                {
                    "hooks": {
                        "Stop": [
                            {
                                "hooks": [
                                    {
                                        "type": "command",
                                        "command": f"logger --ref {self.home}/.ai-monitor/hook_observer.py",
                                    }
                                ]
                            }
                        ]
                    }
                }
            ),
            encoding="utf-8",
        )
        self.gem_cfg.mkdir(parents=True, exist_ok=True)
        (self.gem_cfg / "hooks.json").write_text('{"ai-monitor": {"enabled": false}}\n', encoding="utf-8")
        self.assertFalse(mon.hook_config_has_monitor(self.codex_cfg / "hooks.json", "codex"))
        self.assertFalse(mon.hook_config_has_monitor(self.gem_cfg / "hooks.json", "antigravity"))
        self.assertFalse(mon.hook_config_has_monitor(self.claude_cfg / "settings.json", "claude"))
        self.assertEqual(mon.discover_connected_platforms(), ["antigravity"])

        versions = sorted(["1.2.0", "1.10.0", "1.9.0", "2.0.0"], key=mon.version_sort_key)
        self.assertEqual(versions, ["1.2.0", "1.9.0", "1.10.0", "2.0.0"])

        sk_dir = self.gem_cfg / "skills" / "clean-slug"
        sk_dir.mkdir(parents=True)
        (sk_dir / "SKILL.md").write_text("# Human Title With Spaces\nBody description.\n", encoding="utf-8")
        skills = mon.scan_skills_in_dir(self.gem_cfg / "skills")
        self.assertEqual(skills[0]["name"], "clean-slug")
        self.assertEqual(mon.format_copy_value("skill", skills[0]["name"], "antigravity"), "/clean-slug")
        self.assertEqual(mon.format_copy_value("protocol", "docs/My Plan.md", "antigravity"), '@"docs/My Plan.md"')

        cmd_dir = self.claude_cfg / "commands" / "review"
        cmd_dir.mkdir(parents=True)
        (cmd_dir / "security.md").write_text("# Security Audit Heading\nChecks code.\n", encoding="utf-8")
        cmds = mon.scan_claude_commands_dir(self.claude_cfg / "commands")
        self.assertEqual(cmds[0][0], "review:security")

        ws = self.root / "ws_iso"
        (ws / ".claude" / "rules").mkdir(parents=True)
        (ws / ".claude" / "rules" / "cl_only.md").write_text("# Claude rule\n", encoding="utf-8")
        (ws / "docs").mkdir(parents=True)
        (ws / "docs" / "claude_private.md").write_text("# Plain Note\nNo generic keywords.\n", encoding="utf-8")
        (ws / "CLAUDE.md").write_text("See `docs/claude_private.md`.\n", encoding="utf-8")
        (ws / ".codex" / "agents").mkdir(parents=True)
        (ws / ".codex" / "agents" / "reviewer.toml").write_text(
            'name = "reviewer"\ndescription = "project override"\n', encoding="utf-8"
        )
        (self.codex_cfg / "agents").mkdir(parents=True)
        (self.codex_cfg / "agents" / "reviewer.toml").write_text(
            'name = "reviewer"\ndescription = "global fallback"\n', encoding="utf-8"
        )
        (ws / ".claude" / "agents").mkdir(parents=True)
        (ws / ".claude" / "agents" / "cl_agent.md").write_text("---\nname: cl-agent\n---\n", encoding="utf-8")

        ag_rules, _, ag_agents, ag_protos = mon.discover_project_items("antigravity", str(ws), mon.I18N["en"])
        cx_rules, _, cx_agents, cx_protos = mon.discover_project_items("codex", str(ws), mon.I18N["en"])
        cl_rules, _, cl_agents, cl_protos = mon.discover_project_items("claude", str(ws), mon.I18N["en"])

        self.assertNotIn("cl_only.md", [r["name"] for r in ag_rules])
        self.assertNotIn("cl_only.md", [r["name"] for r in cx_rules])
        self.assertIn("cl_only.md", [r["name"] for r in cl_rules])
        self.assertIn("claude_private.md", [p["name"] for p in cl_protos])
        self.assertNotIn("claude_private.md", [p["name"] for p in cx_protos])
        self.assertNotIn("claude_private.md", [p["name"] for p in ag_protos])
        self.assertEqual([a["id"] for a in cx_agents], ["reviewer"])
        self.assertIn("project override", cx_agents[0]["desc"])
        self.assertEqual([a["id"] for a in cl_agents], ["cl-agent"])
        self.assertEqual(ag_agents, [])

    def test_b06_session_discovery_and_safe_cached_polling(self) -> None:
        sessions = self.codex_cfg / "sessions"
        today = sessions / "2026" / "12" / "22"
        today.mkdir(parents=True)
        archive = sessions / "archive"
        archive.mkdir()
        now = mon.datetime(2026, 12, 22, 12, 0)

        def rollout(folder: Path, tid: str, offset: int) -> Path:
            path = folder / f"rollout-2026-12-22T10-00-00-{tid}.jsonl"
            path.write_bytes(b"{}\n")
            ts = now.timestamp() + offset
            os.utime(path, (ts, ts))
            return path

        for i in range(40):
            rollout(today, f"other-{i}", -60)
        a = rollout(today, "thread-a", -15)
        b = rollout(today, "thread-b", -15)
        latest = rollout(today, "thread-new", -10)
        with mock.patch.object(mon, "_resolve_inside_boundary", wraps=mon._resolve_inside_boundary) as resolve:
            self.assertEqual(mon.find_newest_codex_session()[0], latest.resolve())
            self.assertEqual(resolve.call_count, 1)

        app = object.__new__(mon.IzlemePanosuApp)
        app.ram_bytes = {"codex": 1}
        app.codex_init_scanned = False
        app.codex_sess_path = None
        app.codex_db_cached_state = {"thread_id": "thread-a"}

        def poll(tick: int, expected: Path) -> tuple:
            app.poll_tick = tick
            sig = dict(app._codex_signature_items(now, now.timestamp()))
            self.assertEqual(app.codex_sess_path, expected.resolve())
            self.assertEqual(app.codex_sess_mtime, expected.stat().st_mtime)
            return sig["codex_live"]

        first = poll(1, a)
        with mock.patch.object(mon, "find_newest_codex_session", wraps=mon.find_newest_codex_session) as scan:
            self.assertEqual(poll(6, a), first)
            scan.assert_not_called()
            app.codex_db_cached_state = {"thread_id": "thread-b"}
            self.assertNotEqual(poll(7, b), first)  # Same mtime, different session.
            app.codex_db_cached_state = {}
            poll(8, latest)
            os.utime(a, (now.timestamp(), now.timestamp()))
            poll(12, a)  # Editing an older session need not change its directory timestamp.
            direct = rollout(sessions, "thread-direct", 10)
            os.utime(sessions, (now.timestamp(), now.timestamp()))
            poll(13, direct)
            direct.unlink()
            poll(14, a)

        app.codex_db_cached_state = {"thread_id": "thread-archive"}
        with mock.patch.object(mon, "_safe_rglob_files", wraps=mon._safe_rglob_files) as deep:
            poll(15, a)
            poll(18, a)
            self.assertEqual(deep.call_count, 1)
            historic = rollout(archive, "thread-archive", -80)
            poll(60, historic)
            poll(66, historic)
            self.assertEqual(deep.call_count, 2)

        # Replacing a previously selected folder with a link must invalidate even a pinned ID.
        outside = self.root / "external"
        outside.mkdir()
        rollout(outside, "thread-archive", 30)
        historic.unlink()
        archive.rmdir()
        self._make_dir_link(archive, outside)
        try:
            poll(67, a)
        finally:
            self._remove_dir_link(archive)

    def test_r09_a24_junction_isolation_in_project_plugins_and_sessions(self) -> None:
        # 1. Project .codex/agents junction pointing outside workspace
        ws = self.root / "ws_junc"
        (ws / ".codex").mkdir(parents=True)
        outside_agents = self.root / "outside_agents"
        outside_agents.mkdir(parents=True)
        (outside_agents / "secret.toml").write_text('name = "junction-leak"\n', encoding="utf-8")
        junc_agents = ws / ".codex" / "agents"

        # 2. Codex plugin version dir junction pointing outside ~/.codex
        outside_plug = self.root / "outside_plugin_ver"
        (outside_plug / "skills" / "leaked-plug-skill").mkdir(parents=True)
        (outside_plug / "skills" / "leaked-plug-skill" / "SKILL.md").write_text(
            "---\nname: leaked-plug-skill\n---\n", encoding="utf-8"
        )
        plug_parent = self.codex_cfg / "plugins" / "cache" / "mkt" / "demo-plug"
        plug_parent.mkdir(parents=True, exist_ok=True)
        junc_plug_ver = plug_parent / "2.0.0"

        # 3. Codex session date dir junction pointing outside ~/.codex
        outside_sess = self.root / "outside_sessions_day"
        outside_sess.mkdir(parents=True)
        (outside_sess / "rollout-2026-12-22-leaked.jsonl").write_text(
            json.dumps({"type": "session_meta", "payload": {"cwd": str(self.root / "leaked_ws")}}) + "\n",
            encoding="utf-8",
        )
        legit_day = self.codex_cfg / "sessions" / "2026" / "12" / "21"
        legit_day.mkdir(parents=True, exist_ok=True)
        older_active = legit_day / "rollout-2026-12-21T10-00-00-tid-preferred.jsonl"
        newer_other = legit_day / "rollout-2026-12-21T10-05-00-tid-other.jsonl"
        older_active.write_text("{}\n", encoding="utf-8")
        newer_other.write_text("{}\n", encoding="utf-8")
        now = time.time()
        os.utime(older_active, (now - 30, now - 30))
        os.utime(newer_other, (now - 5, now - 5))
        junc_day = self.codex_cfg / "sessions" / "2026" / "12" / "22"

        # 4. R09: CODEX_CONFIG/sqlite junction -> external codex.db MUST NOT be read
        outside_sql = self.root / "outside_sqlite"
        outside_sql.mkdir(parents=True)
        ext_db = outside_sql / "codex.db"
        con = sqlite3.connect(str(ext_db))
        try:
            con.execute(
                "CREATE TABLE local_thread_catalog "
                "(thread_id TEXT, display_title TEXT, source_updated_at REAL, cwd TEXT, source_kind TEXT, project_id TEXT)"
            )
            con.execute(
                "INSERT INTO local_thread_catalog VALUES ('tid-leak', 'Leaked Cloud', ?, '', 'chatgpt', 'g-p-1')",
                (time.time(),),
            )
            con.commit()
        finally:
            con.close()
        junc_sql = self.codex_cfg / "sqlite"

        # 5. R09: .codex-plugin subdir junction -> external plugin.json displayName MUST NOT be read
        outside_meta = self.root / "outside_plugin_meta"
        outside_meta.mkdir(parents=True)
        (outside_meta / "plugin.json").write_text(
            json.dumps({"interface": {"displayName": "Leaked External Plugin"}}), encoding="utf-8"
        )
        safe_ver = plug_parent / "1.0.0"
        safe_ver.mkdir(parents=True, exist_ok=True)
        junc_meta = safe_ver / ".codex-plugin"

        # 6. R09: CLAUDE_CONFIG root itself as a junction -> read_claude_usage_cached MUST return {}
        outside_claude = self.root / "outside_claude_root"
        (outside_claude / "projects" / "p1").mkdir(parents=True)
        ext_cl_tr = outside_claude / "projects" / "p1" / "cid-junc-root.jsonl"
        ext_cl_tr.write_text(
            json.dumps({"message": {"usage": {"input_tokens": 500, "output_tokens": 100}}}) + "\n",
            encoding="utf-8",
        )
        junc_claude_root = self.claude_cfg

        self._make_dir_link(junc_agents, outside_agents)
        try:
            self._make_dir_link(junc_plug_ver, outside_plug)
            self._make_dir_link(junc_day, outside_sess)
            self._make_dir_link(junc_sql, outside_sql)
            self._make_dir_link(junc_meta, outside_meta)
            self._make_dir_link(junc_claude_root, outside_claude)

            _, _, cx_agents, _ = mon.discover_project_items("codex", str(ws), mon.I18N["en"])
            self.assertEqual(cx_agents, [])

            _pers, cx_others, _plug_ag = mon.discover_platform_skills("codex")
            self.assertNotIn("leaked-plug-skill", [s["name"] for s in cx_others])

            disp_meta = mon.read_plugin_display_name(safe_ver, "demo-plug", boundary_root=self.codex_cfg)
            self.assertEqual(disp_meta, "Demo Plug")

            self.assertEqual(mon.read_codex_sqlite_activity({}, {}), {})
            self.assertEqual(mon.load_codex_project_maps(), ({}, {}))

            chosen_best, _ = mon.find_newest_codex_session()
            self.assertEqual(chosen_best, newer_other.resolve())

            chosen_pref, _ = mon.find_newest_codex_session(preferred_tid="tid-preferred")
            self.assertEqual(chosen_pref, older_active.resolve())

            dummy_app = object.__new__(mon.IzlemePanosuApp)
            dummy_app.claude_tr_cache = {}
            dummy_app.usage_cache = {}
            self.assertEqual(dummy_app.read_claude_usage_cached({"conversation_id": "cid-junc-root"}), {})
            self.assertEqual(dummy_app.read_claude_usage_cached({"transcript_path": str(ext_cl_tr)}), {})

            # 7. R09: BASE_DIR (~/.ai-monitor) itself as a junction -> prefs & local_descriptions MUST NOT be read!
            outside_base = self.root / "outside_ai_monitor_base"
            outside_base.mkdir(parents=True)
            (outside_base / "settings.json").write_text('{"theme": "light", "lang": "fa"}\n', encoding="utf-8")
            (outside_base / "local_descriptions.json").write_text(
                '{"en": {"demo": ["Leaked", "Leaked desc"]}}\n', encoding="utf-8"
            )
            (outside_base / "skill_hashes.json").write_text(
                json.dumps({"version": 1, "hashes": {"/tmp/x": {"sha256": "a" * 64, "first_seen": 1}}}) + "\n",
                encoding="utf-8",
            )
            junc_base = self.home / ".ai-monitor-junc-test"
            self._make_dir_link(junc_base, outside_base)
            try:
                with (
                    mock.patch.object(mon, "BASE_DIR", junc_base),
                    mock.patch.object(mon, "PREFS_FILE", junc_base / "settings.json"),
                    mock.patch.object(mon, "LOCAL_OVERRIDES_FILE", junc_base / "local_descriptions.json"),
                    mock.patch.object(mon, "SKILL_HASHES_FILE", junc_base / "skill_hashes.json"),
                ):
                    self.assertEqual(mon.load_local_skill_overrides(), {})
                    st_p, d_p, _raw_p = dummy_app.load_prefs_state_with_bytes()
                    self.assertEqual(st_p, "error")
                    self.assertEqual(d_p, {})
                    st_h, d_h, _raw_h = mon.load_skill_hashes_state_with_bytes()
                    self.assertEqual(st_h, "error")
                    self.assertEqual(d_h, {})
                    self.assertFalse(mon.save_skill_hashes({}, b""))
            finally:
                self._remove_dir_link(junc_base)
        finally:
            self._remove_dir_link(junc_claude_root)
            self._remove_dir_link(junc_meta)
            self._remove_dir_link(junc_sql)
            self._remove_dir_link(junc_day)
            self._remove_dir_link(junc_plug_ver)
            self._remove_dir_link(junc_agents)

    def test_r09m_state_polling_rejects_linked_roots_and_files_before_cache_reuse(self) -> None:
        app = object.__new__(mon.IzlemePanosuApp)
        app.platforms = ["antigravity", "claude"]
        app.selected_platform = "antigravity"
        app.hook_file_cache = {}
        app._sf_mt_cache = {}
        sf = mon.state_file_for("claude")
        la = mon.LAST_ACTIVE_FILE
        state = {"running": True, "updated_at": time.time(), "conversation_id": "local"}
        sf.write_text(json.dumps(state), encoding="utf-8")
        la.write_text('{"platform":"claude"}', encoding="utf-8")
        state_mt, last_mt = sf.stat().st_mtime, la.stat().st_mtime

        def warm_cache() -> None:
            app.poll_tick = 0
            sig = dict(app.state_files_signature())
            self.assertEqual(sig["claude"], state_mt)
            self.assertEqual(sig["last_active"], last_mt)
            self.assertEqual(app.read_hook_state_cached("claude"), state)
            with mock.patch.object(app, "read_json", side_effect=AssertionError("unexpected reread")):
                self.assertEqual(app.read_hook_state_cached("claude"), state)

        def check_blocked() -> None:
            # The same target has the same mtime. Neither direct reads nor polling may reuse it.
            self.assertEqual(app.read_hook_state_cached("claude"), {})
            self.assertNotIn("claude", app.hook_file_cache)
            app.hook_file_cache["claude"] = (state_mt, state)
            sig = dict(app.state_files_signature())
            self.assertEqual(sig["claude"], 0.0)
            self.assertEqual(sig["last_active"], 0.0)
            self.assertNotIn("claude_fresh", sig)
            self.assertNotIn("claude", app.hook_file_cache)

        for target in (self.base_dir, self.home):
            with self.subTest(link_target=target.name):
                warm_cache()
                app.poll_tick = 1  # Inactive Claude would normally reuse its timestamp.
                link = self.root / "redirect"
                self._make_dir_link(link, target)
                try:
                    base = link / self.base_dir.relative_to(target)
                    with mock.patch.multiple(mon, BASE_DIR=base, LAST_ACTIVE_FILE=base / la.name):
                        check_blocked()
                finally:
                    self._remove_dir_link(link)

        warm_cache()
        # File symlinks on Windows can require elevated privileges. Exercise the
        # reparse attribute directly there and use actual symlinks on POSIX.
        if sys.platform == "win32":
            real_lstat = os.lstat

            def linked_lstat(path, *args, **kwargs):
                info = real_lstat(path, *args, **kwargs)
                if path in (sf, la):
                    return mock.Mock(st_mode=info.st_mode, st_mtime=info.st_mtime, st_file_attributes=0x400)
                return info

            with mock.patch.object(os, "lstat", side_effect=linked_lstat):
                check_blocked()
        else:
            leaf_base = self.home / "linked-files"
            leaf_base.mkdir()
            for path in (sf, la):
                (leaf_base / path.name).symlink_to(path)
            with mock.patch.multiple(mon, BASE_DIR=leaf_base, LAST_ACTIVE_FILE=leaf_base / la.name):
                check_blocked()
        warm_cache()

    def test_r04_r08_settings_concurrent_edit_duplicate_keys_and_nonfinite_preserved(self) -> None:
        prefs_path = self.base_dir / "settings.json"
        big_valid = {"theme": "light", "lang": "ja", "custom_user_blob": "K" * 270000}
        prefs_path.write_text(json.dumps(big_valid), encoding="utf-8")

        try:
            root = mon.tk.Tk()
            root.withdraw()
        except Exception as exc:
            self.skipTest(f"Tk display unavailable: {exc}")

        app = None
        try:
            srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            srv.bind(("127.0.0.1", 0))
            app = mon.IzlemePanosuApp(root, wake_sock=srv)
            status_ok, loaded_ok = app.load_prefs_state()
            self.assertEqual(status_ok, "ok")
            self.assertEqual(loaded_ok["lang"], "ja")
            self.assertTrue(app.prefs_writable)
            app.save_prefs()
            saved_after = json.loads(prefs_path.read_text(encoding="utf-8"))
            self.assertEqual(len(saved_after["custom_user_blob"]), 270000)

            # R04 Case A: External edit happens at os.fsync AFTER load_prefs_state() -> external field MUST survive!
            prefs_path.write_text('{"theme": "dark", "ext_field": "v1"}\n', encoding="utf-8")
            real_fsync = os.fsync
            fsync_tripped = {"done": False}

            def fsync_inject_external(fd: int) -> None:
                real_fsync(fd)
                if not fsync_tripped["done"]:
                    fsync_tripped["done"] = True
                    prefs_path.write_text('{"theme": "dark", "ext_field": "v2_concurrent"}\n', encoding="utf-8")

            err_fsync = io.StringIO()
            with (
                mock.patch("os.fsync", side_effect=fsync_inject_external),
                contextlib.redirect_stderr(err_fsync),
            ):
                app.save_prefs()
            self.assertEqual(json.loads(prefs_path.read_text(encoding="utf-8"))["ext_field"], "v2_concurrent")
            self.assertIn("concurrent edit", err_fsync.getvalue().lower())

            # R04 Case B: External edit happens during PermissionError retry sleep in atomic_write_json -> preserved!
            prefs_path.write_text('{"theme": "dark", "retry_field": "before"}\n', encoding="utf-8")
            real_replace = os.replace
            rep_tripped = {"done": False}

            def replace_inject_external(src, dst):
                if Path(dst) == prefs_path and not rep_tripped["done"]:
                    rep_tripped["done"] = True
                    prefs_path.write_text('{"theme": "dark", "retry_field": "after_retry_edit"}\n', encoding="utf-8")
                    raise PermissionError("transient lock")
                return real_replace(src, dst)

            with (
                mock.patch("os.replace", side_effect=replace_inject_external),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                app.save_prefs()
            self.assertEqual(json.loads(prefs_path.read_text(encoding="utf-8"))["retry_field"], "after_retry_edit")
            app._close_wake_socket()
            app = None

            # R04 + R08 Case C: Corrupt JSON, duplicate keys, 1e400 overflow, and >2 MiB files stay byte-for-byte untouched
            unwritable_cases = [
                b"{bad-user-edited-json\n",
                b'{"dup": 1, "dup": 2, "theme": "dark"}\n',
                b'{"theme": "dark", "height": 1e400}\n',
                ('{"blob":"' + ("Z" * (mon.MAX_CONFIG_BYTES + 1024)) + '"}\n').encode("utf-8"),
            ]
            for raw_case in unwritable_cases:
                prefs_path.write_bytes(raw_case)
                digest_before = hashlib.sha256(raw_case).hexdigest()
                srv_c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                srv_c.bind(("127.0.0.1", 0))
                app = mon.IzlemePanosuApp(root, wake_sock=srv_c)
                self.assertFalse(app.prefs_writable)
                with contextlib.redirect_stderr(io.StringIO()):
                    app.toggle_theme()
                    app.save_prefs()
                self.assertEqual(hashlib.sha256(prefs_path.read_bytes()).hexdigest(), digest_before)
                app._close_wake_socket()
                app = None
        finally:
            if app is not None:
                app._close_wake_socket()
            try:
                root.destroy()
            except Exception:
                pass

    def test_a15_a16_a20_a24_a28_a31_r09_r10_tk_integration_and_ipc_security(self) -> None:
        (self.base_dir / "local_descriptions.json").write_text(
            json.dumps({"en": ["unexpected-list"], "tr": 999}),
            encoding="utf-8",
        )
        (self.base_dir / "state_antigravity.json").write_text(
            json.dumps(
                {
                    "platform": "antigravity",
                    "running": True,
                    "updated_at": time.time(),
                    "active_agents": {
                        "weird-agent": {
                            "desc": ["list", "desc"],
                            "type": 123,
                            "role": ["role-list"],
                            "status": ["active"],
                        }
                    },
                    "active_skills": {"weird-skill": {"status": 777}},
                }
            ),
            encoding="utf-8",
        )

        try:
            root = mon.tk.Tk()
            root.withdraw()
        except Exception as exc:
            self.skipTest(f"Tk display unavailable: {exc}")

        # R12 + A20 Part 1: Startup when ensure_ipc_token returns "" (uncreatable token) disables UDP QUIT from birth
        srv_notok = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        srv_notok.bind(("127.0.0.1", 0))
        port_notok = srv_notok.getsockname()[1]
        app_notok = None
        try:
            with mock.patch.object(mon, "ensure_ipc_token", return_value=""):
                app_notok = mon.IzlemePanosuApp(root, wake_sock=srv_notok)
            self.assertEqual(app_notok.ipc_token, "")
            cli0 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                cli0.settimeout(0.2)
                for attempt_msg in (b"AI_MONITOR_QUIT", b"AI_MONITOR_QUIT:"):
                    cli0.sendto(attempt_msg, ("127.0.0.1", port_notok))
                    with self.assertRaises(OSError):
                        cli0.recvfrom(64)
                self.assertFalse(app_notok._quit_requested)
            finally:
                cli0.close()
        finally:
            if app_notok is not None:
                app_notok._close_wake_socket()
            else:
                srv_notok.close()

        srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        app = None
        try:
            app = mon.IzlemePanosuApp(root, wake_sock=srv)

            # R09: _project_key must short-circuit remote UNC paths BEFORE calling os.path.isdir
            with mock.patch("os.path.isdir", side_effect=AssertionError("isdir must not be called on UNC path")):
                key_unc = app._project_key("antigravity", r"\\10.0.0.8\share\project")
            self.assertEqual(key_unc[3], 0.0)

            # A31: 12 theme & language rebuilds keep global Tcl command count bounded
            app.rebuild_ui()
            base_cmds = len(root.tk.splitlist(root.tk.call("info", "commands", "[0-9]*")))
            for i in range(12):
                app.toggle_theme()
                app.set_language(mon.LANG_ORDER[i % len(mon.LANG_ORDER)])
            after_cmds = len(root.tk.splitlist(root.tk.call("info", "commands", "[0-9]*")))
            self.assertLessEqual(after_cmds - base_cmds, 6)

            # A24: merge_codex_state must NOT mark empty or short-prefix passive hook as running, only exact full ID
            app.codex_sess_path = None
            app.codex_sess_mtime = 100.0
            app.codex_db_cached_state = {
                "platform": "codex",
                "running": True,
                "cloud_chat": False,
                "thread_id": "tid-thread-10",
                "updated_at": 200.0,
            }
            for non_matching_cid in ("tid-thread-B", "", "tid-thread-1"):
                passive_b = {
                    "platform": "codex",
                    "running": False,
                    "conversation_id": non_matching_cid,
                    "updated_at": 202.0,
                }
                self.assertFalse(app.merge_codex_state(passive_b, 203.0)["running"])
            exact_rollout = {
                "platform": "codex",
                "running": False,
                "conversation_id": "rollout-2026-12-21T10-00-00-tid-thread-10",
                "updated_at": 202.0,
            }
            self.assertTrue(app.merge_codex_state(exact_rollout, 203.0)["running"])

            # A15 & A16: Cloud chat clear AND ambiguous empty conversation_id clear keep distinct on-disk conversation intact
            (self.base_dir / "state_codex.json").write_text(
                json.dumps(
                    {
                        "platform": "codex",
                        "conversation_id": "local-cid",
                        "active_skills": {"keep-local-skill": {"status": "done", "ts": 50.0}},
                    }
                ),
                encoding="utf-8",
            )
            app.codex_cached_state = {
                "platform": "codex",
                "updated_at": 100.0,
                "usage": {"ctx_used": 80, "ctx_limit": 200, "limit_5h_pct": 21.0, "limit_7d_pct": 38.0},
            }
            app.codex_db_cached_state = {
                "platform": "codex",
                "running": True,
                "cloud_chat": True,
                "cloud_title": "Private Cloud Thread",
                "project_name": "CloudProj",
                "updated_at": 200.0,
                "active_skills": {},
                "active_agents": {},
                "active_protocols": {},
            }
            merged_cloud = app.merge_codex_state({}, 205.0)
            self.assertTrue(merged_cloud["cloud_chat"])
            self.assertNotIn("ctx_used", merged_cloud.get("usage", {}))

            app.platforms = ["antigravity", "codex"]
            app.selected_platform = "codex"
            app.states["codex"] = merged_cloud
            app.clear_highlights()
            # Also test local view with empty conversation_id while disk has "local-cid" -> memory-only clear!
            app.states["codex"] = {
                "platform": "codex",
                "cloud_chat": False,
                "conversation_id": "",
                "active_skills": {"mem-only": {"status": "recent", "ts": 60.0}},
            }
            app.clear_highlights()
            local_codex_after = json.loads((self.base_dir / "state_codex.json").read_text(encoding="utf-8"))
            self.assertIn("keep-local-skill", local_codex_after["active_skills"])

            # A15 P2: When BOTH active view and disk state have empty conversation_id, disk file stays untouched!
            empty_cid_raw = json.dumps(
                {
                    "platform": "codex",
                    "conversation_id": "",
                    "active_skills": {"keep-empty-cid": {"status": "done", "ts": 50.0}},
                }
            ).encode("utf-8")
            (self.base_dir / "state_codex.json").write_bytes(empty_cid_raw)
            empty_digest = hashlib.sha256(empty_cid_raw).hexdigest()
            app.states["codex"] = {
                "platform": "codex",
                "cloud_chat": False,
                "conversation_id": "",
                "active_skills": {"keep-empty-cid": {"status": "done", "ts": 50.0}},
            }
            app.clear_highlights()
            self.assertEqual(hashlib.sha256((self.base_dir / "state_codex.json").read_bytes()).hexdigest(), empty_digest)

            # Matching conversation_id clear DOES clear on-disk state and strips disallowed keys
            (self.base_dir / "state_antigravity.json").write_text(
                json.dumps(
                    {
                        "platform": "antigravity",
                        "conversation_id": "ag-c1",
                        "running": True,
                        "cloud_title": "should-be-stripped",
                        "active_skills": {"x": {"status": "active", "ts": 10.0}},
                    }
                ),
                encoding="utf-8",
            )
            app.selected_platform = "antigravity"
            app.states["antigravity"] = json.loads((self.base_dir / "state_antigravity.json").read_text(encoding="utf-8"))
            app.clear_highlights()
            saved_ag = json.loads((self.base_dir / "state_antigravity.json").read_text(encoding="utf-8"))
            self.assertNotIn("cloud_title", saved_ag)
            self.assertEqual(saved_ag["active_skills"], {})

            # A28: Explicit "gemini" model required for 1.05M ctx_limit
            old_tr = self.ag_brain / "conv-old" / ".system_generated" / "logs" / "transcript.jsonl"
            old_tr.parent.mkdir(parents=True)
            old_tr.write_text('{"input_tokens": 100, "output_tokens": 25}\n', encoding="utf-8")
            self.assertEqual(app.read_antigravity_usage_cached({"conversation_id": "conv-brand-new"}), {})
            self.assertEqual(app.read_antigravity_usage_cached({"conversation_id": "conv-old", "model": ""})["ctx_limit"], 0)
            self.assertEqual(
                app.read_antigravity_usage_cached({"conversation_id": "conv-old", "model": "gemini-2.5-pro"})["ctx_limit"],
                1_048_576,
            )

            # A20 Part 2: Valid token-authenticated WAKE and QUIT
            cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                cli.settimeout(0.5)
                cli.sendto(b"AI_MONITOR_WAKE", ("127.0.0.1", port))
                ack, _ = cli.recvfrom(64)
                self.assertEqual(ack, b"AI_MONITOR_ACK")

                cli.sendto(f"AI_MONITOR_QUIT:{app.ipc_token}".encode("ascii"), ("127.0.0.1", port))
                bye, _ = cli.recvfrom(64)
                self.assertEqual(bye, b"AI_MONITOR_BYE")
                self.assertTrue(app._quit_requested)
                app._poll_ipc_flags()
                self.assertTrue(app.quitting_no_save)
            finally:
                cli.close()
        finally:
            if app is not None:
                app._close_wake_socket()
            else:
                srv.close()
            try:
                root.destroy()
            except Exception:
                pass

    def test_r10_r04_invalid_utf8_hook_config_and_none_stderr_on_close(self) -> None:
        # R10: Non-UTF8 and UTF-16 bytes in one platform's hook file must NOT crash IzlemePanosuApp startup
        self.gem_cfg.mkdir(parents=True, exist_ok=True)
        (self.gem_cfg / "GEMINI.md").write_text("# Global rules\n", encoding="utf-8")
        self.codex_cfg.mkdir(parents=True, exist_ok=True)
        cx_hooks = self.codex_cfg / "hooks.json"

        for bad_bytes in (b"\xff\xfe\x00\x00not-utf8", '{"hooks":{}}'.encode("utf-16")):
            cx_hooks.write_bytes(bad_bytes)
            self.assertFalse(mon.hook_config_has_monitor(cx_hooks, "codex"))
            self.assertEqual(mon.discover_connected_platforms(), ["antigravity"])

        # R06 in monitor: Windows $alice path token parsing
        dollar_home = self.root / "$alice"
        h_dollar = {
            "type": "command",
            "command": f'python "{dollar_home}\\.ai-monitor\\hook_observer.py" --platform codex',
        }
        self.assertTrue(mon.is_our_single_handler(h_dollar, dollar_home, expected_platform="codex"))

        try:
            root = mon.tk.Tk()
            root.withdraw()
        except Exception as exc:
            self.skipTest(f"Tk display unavailable: {exc}")

        prefs_path = self.base_dir / "settings.json"
        orig_prefs = b'{"theme": "dark", "keep_on_close": true}\n'
        prefs_path.write_bytes(orig_prefs)

        srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        srv.bind(("127.0.0.1", 0))
        app = None
        try:
            # Startup succeeds cleanly even while ~/.codex/hooks.json has invalid UTF-8 bytes
            app = mon.IzlemePanosuApp(root, wake_sock=srv)
            self.assertIn("antigravity", app.platforms)

            # Once ~/.codex/hooks.json is replaced with valid UTF-8 hook, immediate cache invalidation detects Codex
            cx_hooks.write_text(
                json.dumps(
                    {
                        "hooks": {
                            "Stop": [
                                {
                                    "hooks": [
                                        {
                                            "type": "command",
                                            "command": f'python "{self.home}/.ai-monitor/hook_observer.py" --platform codex',
                                        }
                                    ]
                                }
                            ]
                        }
                    }
                ),
                encoding="utf-8",
            )
            self.assertTrue(mon.hook_config_has_monitor(cx_hooks, "codex"))

            # R04 P2: Under consoleless pythonw.exe (sys.stderr is None), save error in on_close() MUST still close Tk cleanly
            with (
                mock.patch.object(sys, "stderr", None),
                mock.patch("os.replace", side_effect=PermissionError("locked on close")),
            ):
                app.on_close()
            self.assertEqual(prefs_path.read_bytes(), orig_prefs)
            destroyed = False
            try:
                destroyed = not bool(root.winfo_exists())
            except mon.tk.TclError:
                destroyed = True
            self.assertTrue(destroyed)
            app = None
        finally:
            if app is not None:
                app._close_wake_socket()
            try:
                if root.winfo_exists():
                    root.destroy()
            except Exception:
                pass

    def test_c07_c08_c09_c10_c11_c12_c13_c16_c17_c20_c21_audit_regressions(self) -> None:
        # Attribution wording check across all 4 languages
        for lang in ("tr", "en", "fa", "ja"):
            cred = mon.I18N[lang]["info_credit"]
            self.assertIn("Oktay\u00A0Orhun", cred)
            self.assertIn("Google\u00A0Antigravity", cred)
            self.assertIn("OpenAI\u00A0Codex", cred)
            for forbidden in ("isteğiyle", "at the request of", "به سفارش", "の依頼により"):
                self.assertNotIn(forbidden, cred)

        # C20: Claude disableAllHooks=true prevents false hook connection without hiding real state file
        self.claude_cfg.mkdir(parents=True, exist_ok=True)
        cl_settings = self.claude_cfg / "settings.json"
        cl_settings.write_text(
            json.dumps({
                "disableAllHooks": True,
                "hooks": {"Stop": [{"hooks": [{"type": "command", "command": "python", "args": [str(self.home / ".ai-monitor" / "hook_observer.py"), "--platform", "claude"]}]}]},
            }),
            encoding="utf-8",
        )
        mon._HOOK_CFG_CACHE.clear()
        self.assertFalse(mon.hook_config_has_monitor(cl_settings, "claude"))
        self.assertNotIn("claude", mon.discover_connected_platforms())
        (self.base_dir / "state_claude.json").write_text('{"platform":"claude","running":false}\n', encoding="utf-8")
        self.assertIn("claude", mon.discover_connected_platforms())
        (self.base_dir / "state_claude.json").unlink()

        # C12 + C13: Plain text prompt mention never marks protocol read or injects $250/$HOME; same-basename protocols stay isolated
        ws = self.root / "proj_c12_c13"
        (ws / "docs").mkdir(parents=True)
        (ws / "audit.md").write_text("# Root Audit Protocol\n", encoding="utf-8")
        (ws / "docs" / "audit.md").write_text("# Docs Audit Protocol\n", encoding="utf-8")
        events_msg_only = [
            {
                "type": "response_item",
                "payload": {
                    "type": "message",
                    "role": "user",
                    "content": "Check audit.md, spend $250 in $HOME with $real-skill",
                },
            }
        ]
        st_msg = {"workspace": str(ws), "active_skills": {}, "active_agents": {}, "active_protocols": {}}
        mon._extract_codex_turn_activity(events_msg_only, st_msg, time.time())
        self.assertEqual(st_msg["active_protocols"], {})
        self.assertNotIn("250", st_msg["active_skills"])
        self.assertNotIn("HOME", st_msg["active_skills"])
        self.assertIn("real-skill", st_msg["active_skills"])
        self.assertEqual(st_msg["active_skills"]["real-skill"].get("source"), "prompt")

        events_tool_read = [
            {
                "type": "response_item",
                "payload": {
                    "type": "function_call",
                    "name": "read_file",
                    "arguments": json.dumps({"path": str(ws / "audit.md")}),
                },
            }
        ]
        st_tool = {"workspace": str(ws), "active_skills": {}, "active_agents": {}, "active_protocols": {}}
        mon._extract_codex_turn_activity(events_tool_read, st_tool, time.time())
        self.assertEqual(set(st_tool["active_protocols"]), {"audit.md"})

        protos = [
            {"name": "audit.md", "rel": "audit.md"},
            {"name": "audit.md", "rel": "docs/audit.md"},
        ]
        bc = {"audit.md": 2}
        self.assertIsNotNone(mon.IzlemePanosuApp._match_protocol(protos[0], st_tool["active_protocols"], bc))
        self.assertIsNone(mon.IzlemePanosuApp._match_protocol(protos[1], st_tool["active_protocols"], bc))
        docs_only = {"docs/audit.md": {"rel": "docs/audit.md", "status": "active", "action": "read"}}
        self.assertIsNone(mon.IzlemePanosuApp._match_protocol(protos[0], docs_only, bc))
        self.assertIsNotNone(mon.IzlemePanosuApp._match_protocol(protos[1], docs_only, bc))

        # C16: Codex usage window buckets and zero-limit percentage handling
        u_60_1440 = mon._extract_codex_usage([
            {
                "type": "event_msg",
                "payload": {
                    "type": "token_count",
                    "info": {"last_token_usage": {"input_tokens": 1000, "output_tokens": 234}, "model_context_window": 0},
                    "rate_limits": {
                        "primary": {"used_percent": 15, "window_minutes": 60},
                        "secondary": {"used_percent": 40, "window_minutes": 1440},
                    },
                },
            }
        ])
        self.assertIsNone(u_60_1440["limit_5h_pct"])
        self.assertIsNone(u_60_1440["limit_7d_pct"])
        self.assertEqual([(e["window_minutes"], e["pct"]) for e in u_60_1440["extra_limits"]], [(60, 15.0), (1440, 40.0)])

        # C08: Unrecognized/empty/truncated Codex JSONL never overrides valid hook state
        sessions = self.codex_cfg / "sessions"
        sessions.mkdir(parents=True, exist_ok=True)
        bad_empty = sessions / "empty.jsonl"
        bad_empty.write_text("", encoding="utf-8")
        bad_notes = sessions / "notes.jsonl"
        bad_notes.write_text('{"debug": 1}\n', encoding="utf-8")
        self.assertEqual(mon.read_codex_live_session(bad_empty, time.time()), {})
        self.assertEqual(mon.read_codex_live_session(bad_notes, time.time()), {})

        # C17: Antigravity auto-fallback discovers newer transcript B while explicit conversation_id A stays on A
        rel_tr = Path(".system_generated") / "logs" / "transcript.jsonl"
        tr_a = self.ag_brain / "conv-a" / rel_tr
        tr_a.parent.mkdir(parents=True)
        tr_a.write_text('{"input_tokens": 42}\n', encoding="utf-8")
        os.utime(tr_a, (100000, 100000))
        app_c17 = object.__new__(mon.IzlemePanosuApp)
        app_c17.ag_fallback_tr = None
        app_c17.ag_next_scan = 0.0
        app_c17.ag_brain_dir_mt = -1.0
        app_c17.usage_cache = {}
        clock = {"t": 1000.0}
        with mock.patch.object(mon.time, "monotonic", side_effect=lambda: clock["t"]):
            self.assertEqual(app_c17.read_antigravity_usage_cached({})["ctx_used"], 42)
            tr_b = self.ag_brain / "conv-b" / rel_tr
            tr_b.parent.mkdir(parents=True)
            tr_b.write_text('{"input_tokens": 63}\n', encoding="utf-8")
            os.utime(tr_b, (200000, 200000))
            clock["t"] += 60.0
            self.assertEqual(app_c17.read_antigravity_usage_cached({})["ctx_used"], 63)
            self.assertEqual(app_c17.read_antigravity_usage_cached({"conversation_id": "conv-a"})["ctx_used"], 42)

        # Tk-backed regressions: C07, C08 merge, C09 SQLite removal/restore, C10 Codex Clear + token_count, C11 lock race, C16 bar, C21 height
        try:
            root = mon.tk.Tk()
            root.withdraw()
        except Exception as exc:
            self.skipTest(f"Tk display unavailable: {exc}")

        srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        srv.bind(("127.0.0.1", 0))
        app = None
        try:
            (self.codex_cfg / "AGENTS.md").write_text("# Global Codex Rules\n", encoding="utf-8")
            (self.codex_cfg / "agents").mkdir(parents=True, exist_ok=True)
            (self.codex_cfg / "sqlite").mkdir(parents=True, exist_ok=True)
            db_p = self.codex_cfg / "sqlite" / "codex.db"
            con = sqlite3.connect(str(db_p))
            try:
                con.execute(
                    "CREATE TABLE local_thread_catalog "
                    "(thread_id TEXT, display_title TEXT, source_updated_at REAL, cwd TEXT, source_kind TEXT, project_id TEXT)"
                )
                con.execute(
                    "INSERT INTO local_thread_catalog VALUES ('cloud-c09', 'Cloud Thread', ?, '', 'chatgpt', '')",
                    (time.time(),),
                )
                con.commit()
            finally:
                con.close()
            db_orig_mt = db_p.stat().st_mtime

            app = mon.IzlemePanosuApp(root, wake_sock=srv)
            app.platforms = ["antigravity", "codex"]
            app.selected_platform = "codex"

            # C07: Removing global AGENTS.md and adding global TOML agent refreshes cached project view
            app.states["codex"] = {"platform": "codex", "workspace": str(ws), "cloud_chat": False}
            r_before, _, ag_before, _ = app.get_project_items_cached("codex", str(ws), mon.I18N["en"])
            self.assertTrue(any(r["name"] == "AGENTS.md" and r["exists"] for r in r_before))
            self.assertEqual(ag_before, [])
            (self.codex_cfg / "AGENTS.md").unlink()
            (self.codex_cfg / "agents" / "added.toml").write_text('name = "added-agent"\ndescription = "fresh"\n', encoding="utf-8")
            self.assertTrue(app.project_files_changed())
            r_after, _, ag_after, _ = app.get_project_items_cached("codex", str(ws), mon.I18N["en"])
            self.assertFalse(any(r["name"] == "AGENTS.md" and r["exists"] for r in r_after))
            self.assertEqual([a["id"] for a in ag_after], ["added-agent"])

            # C08 in merge_codex_state: invalid newer JSONL preserves valid hook state until valid JSONL written
            hook_valid = {
                "platform": "codex",
                "running": True,
                "conversation_id": "cx-hook-valid",
                "workspace": str(ws),
                "project_name": ws.name,
                "updated_at": 100.0,
                "active_skills": {"hook-sk": {"status": "active", "ts": 100.0}},
            }
            app.codex_db_cached_state = {}
            app.codex_db_cached_mtime = -1.0
            app.codex_sess_path = bad_notes
            app.codex_sess_mtime = 200.0
            merged_invalid = app.merge_codex_state(hook_valid, 205.0)
            self.assertEqual(merged_invalid["conversation_id"], "cx-hook-valid")
            self.assertIn("hook-sk", merged_invalid["active_skills"])
            self.assertTrue(merged_invalid["running"])

            # C09: Disappearing codex.db clears cloud cache; restoring with exact same timestamp re-reads it
            app.load_and_refresh(force=True)
            self.assertTrue(app.codex_db_cached_state.get("cloud_chat"))
            moved_db = self.root / "moved_codex.db"
            db_p.replace(moved_db)
            app.poll_tick = 5
            app.load_and_refresh(force=False)
            self.assertEqual(app.codex_db_cached_state, {})
            self.assertEqual(app.codex_db_cached_mtime, -1.0)
            moved_db.replace(db_p)
            os.utime(db_p, (db_orig_mt, db_orig_mt))
            app.poll_tick = 11
            app.load_and_refresh(force=False)
            self.assertTrue(app.codex_db_cached_state.get("cloud_chat"))
            db_p.unlink()
            app.codex_db_cached_state = {}

            # C10: Clear Codex JSONL skill, append only token_count -> stays hidden; append new skill -> only new skill appears
            sk_dir1 = self.codex_cfg / "skills" / "first-sk"
            sk_dir1.mkdir(parents=True)
            sk_f1 = sk_dir1 / "SKILL.md"
            sk_f1.write_text("---\nname: first-sk\n---\n", encoding="utf-8")
            sk_dir2 = self.codex_cfg / "skills" / "second-sk"
            sk_dir2.mkdir(parents=True)
            sk_f2 = sk_dir2 / "SKILL.md"
            sk_f2.write_text("---\nname: second-sk\n---\n", encoding="utf-8")
            sess_c10 = sessions / "rollout-2026-12-22T12-00-00-c10-thread.jsonl"
            sess_c10.write_text(
                json.dumps({"type": "session_meta", "payload": {"id": "c10-thread", "cwd": str(ws)}}) + "\n"
                + json.dumps({"type": "response_item", "payload": {"type": "function_call", "name": "read_file", "arguments": json.dumps({"path": str(sk_f1)})}}) + "\n",
                encoding="utf-8",
            )
            mt0 = time.time() - 5.0
            os.utime(sess_c10, (mt0, mt0))
            app.codex_sess_path = sess_c10
            app.codex_sess_mtime = mt0
            app.states["codex"] = app.merge_codex_state({}, mt0 + 1.0)
            self.assertIn("first-sk", app.states["codex"]["active_skills"])
            app.clear_highlights()
            self.assertEqual(app.states["codex"]["active_skills"], {})

            with sess_c10.open("a", encoding="utf-8") as f:
                f.write(
                    json.dumps({
                        "type": "event_msg",
                        "payload": {
                            "type": "token_count",
                            "info": {"last_token_usage": {"input_tokens": 1200, "output_tokens": 34}, "model_context_window": 0},
                            "rate_limits": {"secondary": {"used_percent": 33, "window_minutes": 10080}},
                        },
                    }) + "\n"
                )
            mt1 = time.time() + 1.0
            os.utime(sess_c10, (mt1, mt1))
            app.codex_sess_mtime = mt1
            st_after_tok = app.apply_clear_mask("codex", app.merge_codex_state({}, mt1 + 0.5))
            self.assertEqual(st_after_tok["active_skills"], {})
            self.assertEqual(st_after_tok["usage"]["ctx_used"], 1234)
            self.assertEqual(st_after_tok["usage"]["limit_7d_pct"], 33.0)

            # C16 metrics bar: ctx_limit=0 + weekly-only shows tokens + 7d without "(0%)"
            app.lang = "en"
            app.states["codex"] = st_after_tok
            app._last_metrics_sig = ()
            app.update_metrics_bar()
            bar_txt = app.lbl_tokens.cget("text")
            self.assertNotIn("0%", bar_txt)
            self.assertIn("7d: 33%", bar_txt)

            with sess_c10.open("a", encoding="utf-8") as f:
                f.write(
                    json.dumps({"type": "response_item", "payload": {"type": "function_call", "name": "read_file", "arguments": json.dumps({"path": str(sk_f2)})}}) + "\n"
                )
            mt2 = mt1 + 2.0
            os.utime(sess_c10, (mt2, mt2))
            app.codex_sess_mtime = mt2
            st_after_new = app.apply_clear_mask("codex", app.merge_codex_state({}, mt2 + 0.5))
            self.assertEqual(set(st_after_new["active_skills"]), {"second-sk"})

            # C11: Event written right before lock acquisition in clear_highlights survives both disk and memory
            ag_sf = self.base_dir / "state_antigravity.json"
            ag_sf.write_text(
                json.dumps({
                    "platform": "antigravity",
                    "conversation_id": "ag-c11",
                    "running": True,
                    "updated_at": 100.0,
                    "active_skills": {"old-sk": {"status": "active", "ts": 100.0}},
                }),
                encoding="utf-8",
            )
            app.selected_platform = "antigravity"
            app.states["antigravity"] = json.loads(ag_sf.read_text(encoding="utf-8"))
            real_lock = mon.platform_state_lock

            @contextlib.contextmanager
            def inject_before_lock(plat: str, timeout_sec: float = 0.35):
                if plat == "antigravity":
                    future_ts = time.time() + 10.0
                    ag_sf.write_text(
                        json.dumps({
                            "platform": "antigravity",
                            "conversation_id": "ag-c11",
                            "running": True,
                            "updated_at": future_ts,
                            "active_skills": {
                                "old-sk": {"status": "active", "ts": 100.0},
                                "fresh-sk": {"status": "active", "ts": future_ts},
                            },
                        }),
                        encoding="utf-8",
                    )
                with real_lock(plat, timeout_sec=timeout_sec) as ok_l:
                    yield ok_l

            with mock.patch.object(mon, "platform_state_lock", side_effect=inject_before_lock):
                app.clear_highlights()
            disk_c11 = json.loads(ag_sf.read_text(encoding="utf-8"))
            self.assertNotIn("old-sk", disk_c11["active_skills"])
            self.assertIn("fresh-sk", disk_c11["active_skills"])
            self.assertTrue(disk_c11["running"])
            self.assertIn("fresh-sk", app.states["antigravity"]["active_skills"])

            # C21: Window heights 200, 260, 640 persist across save, reopen, collapse, and expand
            for test_h in (200, 260, 640):
                with self.subTest(height=test_h):
                    app.collapsed = False
                    with mock.patch.object(app.root, "winfo_height", return_value=test_h):
                        app.save_prefs()
                        app.toggle_collapse()
                    self.assertTrue(app.collapsed)
                    self.assertEqual(app.saved_height, test_h)
                    saved_p = json.loads((self.base_dir / "settings.json").read_text(encoding="utf-8"))
                    self.assertEqual(saved_p["height"], test_h)
                    app.toggle_collapse()
                    self.assertFalse(app.collapsed)
                    self.assertEqual(app.saved_height, test_h)
                    self.assertEqual(app._safe_int(saved_p.get("height"), 640, mon.MIN_OPEN_HEIGHT, 4000), test_h)
        finally:
            if app is not None:
                app._close_wake_socket()
            else:
                srv.close()
            try:
                if root.winfo_exists():
                    root.destroy()
            except Exception:
                pass

    def test_v11_skill_integrity_timestomp_approve_and_clear_isolation(self) -> None:
        # Prepare Antigravity personal skill, drawer plugin skill, and project skill
        ag_hooks = self.gem_cfg / "hooks.json"
        ag_hooks.parent.mkdir(parents=True, exist_ok=True)
        ag_hooks.write_text(
            json.dumps({"hooks": {"ai-monitor": {"PreToolUse": [{"command": "python hook_observer.py --platform antigravity"}]}}}),
            encoding="utf-8",
        )
        p_skill = self.gem_cfg / "skills" / "safe-skill" / "SKILL.md"
        p_skill.parent.mkdir(parents=True, exist_ok=True)
        p_orig = b"---\nname: safe-skill\ndescription: Clean original body.\n---\nBody V1!\n"
        p_skill.write_bytes(p_orig)

        d_skill = self.gem_cfg / "plugins" / "demo-plug" / "skills" / "drw-skill" / "SKILL.md"
        d_skill.parent.mkdir(parents=True, exist_ok=True)
        d_orig = b"---\nname: drw-skill\ndescription: Drawer original.\n---\nDrawer V1!\n"
        d_skill.write_bytes(d_orig)

        ws = self.root / "proj_v11"
        pr_skill = ws / ".agents" / "skills" / "proj-skill" / "SKILL.md"
        pr_skill.parent.mkdir(parents=True, exist_ok=True)
        pr_orig = b"---\nname: proj-skill\ndescription: Project original.\n---\nProj V1!\n"
        pr_skill.write_bytes(pr_orig)

        ag_sf = mon.state_file_for("antigravity")
        ag_sf.write_text(
            json.dumps({
                "platform": "antigravity",
                "conversation_id": "cid-v11",
                "running": False,
                "workspace": str(ws),
                "project_name": ws.name,
                "updated_at": time.time(),
            }),
            encoding="utf-8",
        )

        def collect_labels(widget) -> list[str]:
            out: list[str] = []
            try:
                txt = widget.cget("text")
                if isinstance(txt, str) and txt:
                    out.append(txt)
            except Exception:
                pass
            for ch in widget.winfo_children():
                out.extend(collect_labels(ch))
            return out

        root = mon.tk.Tk()
        root.withdraw()
        srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        srv.bind(("127.0.0.1", 0))
        app = None
        try:
            with mock.patch.object(mon.IzlemePanosuApp, "schedule_poll", lambda _self: None):
                app = mon.IzlemePanosuApp(root, srv)
            app.lang = "en"
            app.last_render_sig = ""
            app.last_body_sig = ""
            app.render_all()

            # 1. First launch records baseline hashes with ZERO false alarms and NO Approve button
            self.assertTrue((self.base_dir / "skill_hashes.json").is_file())
            for sk_p in (p_skill, d_skill, pr_skill):
                info = app.skill_integrity_for({"path": str(sk_p.resolve())})
                self.assertFalse(info.get("changed"))
                self.assertTrue(bool(info.get("mtime")))
            lbls_clean = collect_labels(app.inner)
            self.assertNotIn(app.tr("approve_changes"), lbls_clean)
            self.assertNotIn(app.tr("tag_changed"), lbls_clean)

            # 2. Quiet swap with TIMESTOMPING (same byte length + exact original mtime restored!)
            for sk_p, new_bytes in (
                (p_skill, b"---\nname: safe-skill\ndescription: Clean original body.\n---\nBody V2!\n"),
                (d_skill, b"---\nname: drw-skill\ndescription: Drawer original.\n---\nDrawer V2!\n"),
                (pr_skill, b"---\nname: proj-skill\ndescription: Project original.\n---\nProj V2!\n"),
            ):
                orig_st = sk_p.stat()
                self.assertEqual(len(new_bytes), orig_st.st_size)
                sk_p.write_bytes(new_bytes)
                os.utime(sk_p, ns=(orig_st.st_atime_ns, orig_st.st_mtime_ns))

            # Advance poll tick to trigger periodic content-hash check even though mtime/size did not change
            app.poll_tick += mon.SKILL_INTEGRITY_POLL_TICKS
            app.load_and_refresh(force=False)

            for sk_p in (p_skill, d_skill, pr_skill):
                info = app.skill_integrity_for({"path": str(sk_p.resolve())})
                self.assertTrue(info.get("changed"), f"Timestomped swap missed for {sk_p}")
            tip = app.format_skill_tooltip("desc", {"path": str(p_skill.resolve())})
            self.assertIn(app.tr("mtime_label"), tip)
            self.assertIn(app.tr("skill_changed_warn"), tip)

            lbls_alert = collect_labels(app.inner)
            self.assertIn(app.tr("approve_changes"), lbls_alert)
            self.assertIn(app.tr("tag_changed"), lbls_alert)
            # Drawer skill must be surfaced to front list automatically on tampering
            self.assertIn("drw-skill", lbls_alert)

            # 3. Clear Highlights (Sifirla) MUST NOT dismiss integrity alerts
            app.clear_highlights()
            self.assertTrue(app.skill_integrity_for({"path": str(p_skill.resolve())}).get("changed"))
            self.assertIn(app.tr("approve_changes"), collect_labels(app.inner))

            # 4. Explicit Approve updates baseline and removes alerts & Approve button
            self.assertTrue(app.approve_changed_skills())
            for sk_p in (p_skill, d_skill, pr_skill):
                self.assertFalse(app.skill_integrity_for({"path": str(sk_p.resolve())}).get("changed"))
            lbls_after = collect_labels(app.inner)
            self.assertNotIn(app.tr("approve_changes"), lbls_after)
            self.assertNotIn(app.tr("tag_changed"), lbls_after)
        finally:
            if app is not None:
                app._close_wake_socket()
            else:
                srv.close()
            try:
                if root.winfo_exists():
                    root.destroy()
            except Exception:
                pass

    def test_v11_skill_integrity_guards_corrupt_oversized_and_concurrent_edit(self) -> None:
        p_skill = self.gem_cfg / "skills" / "guard-skill" / "SKILL.md"
        p_skill.parent.mkdir(parents=True, exist_ok=True)
        p_skill.write_text("---\nname: guard-skill\ndescription: Guard.\n---\nOK\n", encoding="utf-8")
        items = [{"name": "guard-skill", "path": str(p_skill.resolve())}]
        roots = mon.trusted_global_roots()

        # 1. Corrupt hash file (duplicate keys / wrong schema) is NEVER overwritten
        corrupt_raw = '{"version": 1, "version": 1, "hashes": {}}\n'
        (self.base_dir / "skill_hashes.json").write_text(corrupt_raw, encoding="utf-8")
        st_h, _d, _b = mon.load_skill_hashes_state_with_bytes()
        self.assertEqual(st_h, "error")
        res = mon.evaluate_skill_integrity(items, roots, persist_new_baselines=True)
        self.assertFalse(res[mon.normalize_skill_hash_key(p_skill.resolve())]["changed"])
        self.assertEqual((self.base_dir / "skill_hashes.json").read_text(encoding="utf-8"), corrupt_raw)

        # 2. Valid baseline -> bloating file past MAX_SKILL_HASH_BYTES flags changed + unreadable
        (self.base_dir / "skill_hashes.json").unlink()
        res1 = mon.evaluate_skill_integrity(items, roots, persist_new_baselines=True)
        self.assertFalse(res1[mon.normalize_skill_hash_key(p_skill.resolve())]["changed"])
        p_skill.write_bytes(b"A" * (mon.MAX_SKILL_HASH_BYTES + 128))
        res2 = mon.evaluate_skill_integrity(items, roots, persist_new_baselines=True)
        info2 = res2[mon.normalize_skill_hash_key(p_skill.resolve())]
        self.assertTrue(info2["changed"])
        self.assertTrue(info2["unreadable"])

        # 3. Concurrent external edit blocks save_skill_hashes without clobbering
        st_ok, hashes_ok, orig_b = mon.load_skill_hashes_state_with_bytes()
        self.assertEqual(st_ok, "ok")
        external = json.dumps({"version": 1, "hashes": {"ext": {"sha256": "b" * 64, "first_seen": 2}}}) + "\n"
        (self.base_dir / "skill_hashes.json").write_text(external, encoding="utf-8")
        self.assertFalse(mon.save_skill_hashes(hashes_ok, orig_b))
        self.assertEqual((self.base_dir / "skill_hashes.json").read_text(encoding="utf-8"), external)

        # 4. Existing 0-byte or whitespace-only skill_hashes.json is treated as 'error', never fresh 'absent'
        for raw_bad in (b"", b"   \n\t  "):
            (self.base_dir / "skill_hashes.json").write_bytes(raw_bad)
            st_b, d_b, _ = mon.load_skill_hashes_state_with_bytes()
            self.assertEqual(st_b, "error")
            self.assertEqual(d_b, {})
            # Must NOT auto-create trusted baseline on disk
            p_skill.write_text("---\nname: guard-skill\ndescription: Guard.\n---\nOK\n", encoding="utf-8")
            res_b = mon.evaluate_skill_integrity(items, roots, persist_new_baselines=True)
            self.assertTrue(res_b[mon.normalize_skill_hash_key(p_skill.resolve())]["unreadable"])
            self.assertEqual((self.base_dir / "skill_hashes.json").read_bytes(), raw_bad)

    def test_v11_p1_truncated_whitespace_or_corrupt_hashes_preserve_active_alerts_and_collapse(self) -> None:
        ag_hooks = self.gem_cfg / "hooks.json"
        ag_hooks.parent.mkdir(parents=True, exist_ok=True)
        ag_hooks.write_text(
            json.dumps({"hooks": {"ai-monitor": {"PreToolUse": [{"command": "python hook_observer.py --platform antigravity"}]}}}),
            encoding="utf-8",
        )
        cx_hooks = self.codex_cfg / "hooks.json"
        cx_hooks.parent.mkdir(parents=True, exist_ok=True)
        cx_hooks.write_text(
            json.dumps({"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "python hook_observer.py --platform codex"}]}]}}),
            encoding="utf-8",
        )
        p_skill = self.gem_cfg / "skills" / "swap-skill" / "SKILL.md"
        p_skill.parent.mkdir(parents=True, exist_ok=True)
        p_skill.write_bytes(b"---\nname: swap-skill\ndescription: Orig.\n---\nV1\n")
        cx_skill = self.codex_cfg / "skills" / "cx-skill" / "SKILL.md"
        cx_skill.parent.mkdir(parents=True, exist_ok=True)
        cx_skill.write_bytes(b"---\nname: cx-skill\ndescription: Codex skill.\n---\nCX1\n")

        def collect_labels(widget) -> list[str]:
            out: list[str] = []
            try:
                txt = widget.cget("text")
                if isinstance(txt, str) and txt:
                    out.append(txt)
            except Exception:
                pass
            for ch in widget.winfo_children():
                out.extend(collect_labels(ch))
            return out

        root = mon.tk.Tk()
        root.withdraw()
        srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        srv.bind(("127.0.0.1", 0))
        app = None
        try:
            with mock.patch.object(mon.IzlemePanosuApp, "schedule_poll", lambda _self: None):
                app = mon.IzlemePanosuApp(root, srv)
            app.lang = "en"
            app.selected_platform = "antigravity"
            app.verify_current_platform_skills(force_disk=True)
            app.last_render_sig = ""
            app.last_body_sig = ""
            app.render_all()

            # 1. Tamper skill -> alert & Approve visible
            p_skill.write_bytes(b"---\nname: swap-skill\ndescription: Orig.\n---\nV2\n")
            app.poll_tick += mon.SKILL_INTEGRITY_POLL_TICKS
            app.load_and_refresh(force=False)
            self.assertTrue(app.skill_integrity_for({"path": str(p_skill.resolve())}).get("changed"))
            self.assertIn(app.tr("approve_changes"), collect_labels(app.inner))

            # 2. Truncate skill_hashes.json to 0 bytes, whitespace, and duplicate-key corrupt JSON:
            #    across 132+ refresh ticks AND platform tab switches, alert & Approve MUST stay and file MUST NOT be overwritten!
            sh_file = self.base_dir / "skill_hashes.json"
            for bad_payload in (b"", b"   \n\t\n", b'{"version": 1, "version": 1, "hashes": {}}\n'):
                sh_file.write_bytes(bad_payload)
                for _ in range(3):
                    app.poll_tick += mon.SKILL_INTEGRITY_POLL_TICKS
                    app.load_and_refresh(force=False)
                self.assertEqual(sh_file.read_bytes(), bad_payload)
                self.assertTrue(app.skill_integrity_for({"path": str(p_skill.resolve())}).get("changed"))
                self.assertIn(app.tr("approve_changes"), collect_labels(app.inner))
                self.assertFalse(app.approve_changed_skills())
                self.assertEqual(sh_file.read_bytes(), bad_payload)
                # Switch to Codex (which has its own skill) and back to Antigravity: alert must survive tab switch
                app.select_platform("codex")
                app.select_platform("antigravity")
                self.assertTrue(app.skill_integrity_for({"path": str(p_skill.resolve())}).get("changed"))
                self.assertIn(app.tr("approve_changes"), collect_labels(app.inner))

            # 2b. Delete skill_hashes.json completely while Antigravity alert is active ->
            #     switching to Codex (with cx-skill) MUST NOT recreate skill_hashes.json, and returning
            #     to Antigravity MUST keep the alert and Approve button intact!
            sh_file.unlink()
            for _ in range(3):
                app.poll_tick += mon.SKILL_INTEGRITY_POLL_TICKS
                app.load_and_refresh(force=False)
            self.assertFalse(sh_file.exists())
            app.select_platform("codex")
            self.assertFalse(sh_file.exists())
            app.select_platform("antigravity")
            self.assertFalse(sh_file.exists())
            self.assertTrue(app.skill_integrity_for({"path": str(p_skill.resolve())}).get("changed"))
            self.assertIn(app.tr("approve_changes"), collect_labels(app.inner))

            # 3. Collapse button works cleanly from normal AND simulated zoomed state without clipping
            app.toggle_collapse()
            self.assertTrue(app.collapsed)
            self.assertEqual(app.btn_collapse.cget("text"), "+")
            app.toggle_collapse()
            self.assertFalse(app.collapsed)
            self.assertEqual(app.btn_collapse.cget("text"), "–")

            state_calls: list[str] = []

            def fake_state(val=None):
                if val is None:
                    return "zoomed"
                state_calls.append(val)
                return ""

            with mock.patch.object(app.root, "state", side_effect=fake_state):
                app.toggle_collapse()
            self.assertIn("normal", state_calls)
            self.assertTrue(app.collapsed)
            app.toggle_collapse()
            self.assertFalse(app.collapsed)
        finally:
            if app is not None:
                app._close_wake_socket()
            else:
                srv.close()
            try:
                if root.winfo_exists():
                    root.destroy()
            except Exception:
                pass


if __name__ == "__main__":
    unittest.main()
