from __future__ import annotations

import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

PKG_ROOT = Path(__file__).resolve().parents[1]


def load_observer():
    spec = importlib.util.spec_from_file_location("ai_monitor_observer", str(PKG_ROOT / "hook_observer.py"))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["ai_monitor_observer"] = mod
    spec.loader.exec_module(mod)
    return mod


obs = load_observer()


class HookObserverRegressionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.home = self.root / "home"
        self.base_dir = self.home / ".ai-monitor"
        self.ws = self.root / "workspace"
        (self.home / ".gemini" / "config" / "skills" / "trusted-skill").mkdir(parents=True)
        (self.home / ".gemini" / "config" / "skills" / "trusted-skill" / "SKILL.md").write_text(
            "---\nname: trusted-skill\n---\n", encoding="utf-8"
        )
        self.ws.mkdir(parents=True)
        (self.ws / "project-status.md").write_text("# Status\n", encoding="utf-8")

        self.outside = self.root / "outside"
        (self.outside / "agents").mkdir(parents=True)
        (self.outside / "agents" / "secret_agent.toml").write_text('name = "leaked-agent"\n', encoding="utf-8")
        (self.outside / "outside_doc.md").write_text("# Secret\n", encoding="utf-8")

        clean_env = {
            k: v
            for k, v in os.environ.items()
            if k not in ("CLAUDE_PROJECT_DIR", "CODEX_HOME", "CLAUDE_CONFIG_DIR")
        }
        self.patches = [
            mock.patch.dict(os.environ, clean_env, clear=True),
            mock.patch.object(obs, "HOME", self.home),
            mock.patch.object(obs, "BASE_DIR", self.base_dir),
            mock.patch.object(obs, "LAST_ACTIVE_FILE", self.base_dir / "last_active.json"),
        ]
        for p in self.patches:
            p.start()

    def tearDown(self) -> None:
        for p in reversed(self.patches):
            p.stop()
        self.tmp.cleanup()

    def test_a08_enforces_trusted_roots_and_blocks_remote_or_outside_paths(self) -> None:
        trusted_sk = self.home / ".gemini" / "config" / "skills" / "trusted-skill" / "SKILL.md"
        untrusted_toml = self.outside / "agents" / "secret_agent.toml"
        untrusted_md = self.outside / "outside_doc.md"

        obs.process_event(
            "antigravity",
            {
                "hookEventName": "PreToolUse",
                "conversationId": "conv-1",
                "workspacePaths": [str(self.ws)],
                "toolCall": {
                    "name": "read_file",
                    "args": {
                        "p1": str(trusted_sk),
                        "p2": str(untrusted_toml),
                        "p3": str(untrusted_md),
                        "p4": r"\\10.0.0.5\share\SKILL.md",
                        "p5": str(self.ws / "project-status.md"),
                    },
                },
            },
        )
        st = obs.load_state("antigravity")
        self.assertIn("trusted-skill", st["active_skills"])
        self.assertNotIn("leaked-agent", st["active_agents"])
        self.assertIn("project-status.md", st["active_protocols"])
        self.assertEqual(len(st["active_protocols"]), 1)
        self.assertEqual(st["active_protocols"]["project-status.md"]["action"], "read")

    def test_b05_agent_names_and_paths_are_platform_independent(self) -> None:
        for prefix in ("/project/agents/", "D:\\project\\agents\\"):
            for filename in ("README.md", "config.toml", "AGENTS.md", "SKILL.md"):
                self.assertFalse(obs.is_custom_agent_file(prefix + filename))
            for filename in ("reviewer.md", "developer.toml"):
                self.assertTrue(obs.is_custom_agent_file(prefix + filename))
        state = obs.default_state("codex")
        for tool in ("wait_agent", "list_agents", "list_subagents", "close_subagent"):
            obs.detect_tool_activity(state, tool, {"name": "management"}, 1.0)
        self.assertEqual(state["active_agents"], {})
        for tool in ("spawn_agent", "collaboration.spawn_agent", "Task", "Agent"):
            obs.detect_tool_activity(state, tool, {"agent_type": tool + "-role"}, 2.0)
            self.assertIn(tool.lower() + "-role", state["active_agents"])

    def test_a14_oversized_stop_mentioning_pretooluse_and_bad_cli_args_exit_zero(self) -> None:
        self.assertEqual(obs.parse_cli_platform(["--platform"]), "antigravity")
        self.assertEqual(obs.parse_cli_platform(["--unknown-flag"]), "antigravity")
        self.assertEqual(obs.parse_cli_platform(["--platform=claude"]), "claude")

        big_body = "PreToolUse mentioned in prose " * 22000
        raw_json = json.dumps(
            {
                "hookEventName": "Stop",
                "conversationId": "conv-big",
                "cwd": str(self.ws),
                "prose": big_body,
            }
        ).encode("utf-8")
        self.assertGreater(len(raw_json), 524288)

        stdout_buf = io.StringIO()
        with (
            mock.patch.object(sys, "argv", ["hook_observer.py", "--platform", "claude"]),
            mock.patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(raw_json), encoding="utf-8")),
            mock.patch.object(sys, "stdout", stdout_buf),
        ):
            rc = obs.main()
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(stdout_buf.getvalue()), {})

    def test_a16_a27_r11_conversation_reset_and_claude_project_dir_isolation(self) -> None:
        obs.process_event(
            "antigravity",
            {
                "hookEventName": "PreToolUse",
                "conversationId": "conv-old",
                "transcriptPath": str(self.home / ".gemini" / "antigravity-cli" / "old.jsonl"),
                "modelName": "claude-opus",
                "workspacePaths": [str(self.ws)],
                "toolCall": {
                    "name": "invoke_subagent",
                    "args": {
                        "Subagents": [
                            {"TypeName": "research", "Role": "Code Scanner"},
                            {"TypeName": "browser", "Role": "UI Verifier"},
                        ]
                    },
                },
            },
        )
        st1 = obs.load_state("antigravity")
        self.assertIn("research", st1["active_agents"])
        self.assertIn("browser", st1["active_agents"])

        out_busy = obs.process_event(
            "antigravity",
            {"hookEventName": "Stop", "conversationId": "conv-old", "fullyIdle": False},
        )
        self.assertEqual(out_busy, {"decision": "allow"})
        self.assertTrue(obs.load_state("antigravity")["running"])

        # R11: Even when CLAUDE_PROJECT_DIR is set in environment, Antigravity and Codex MUST NOT inherit it
        claude_only_dir = self.root / "claude_env_proj"
        claude_only_dir.mkdir(parents=True, exist_ok=True)
        with mock.patch.dict(os.environ, {"CLAUDE_PROJECT_DIR": str(claude_only_dir)}, clear=False):
            obs.process_event("antigravity", {"hookEventName": "SessionStart", "conversationId": "conv-no-ws"})
            obs.process_event("codex", {"hookEventName": "SessionStart", "conversationId": "cx-no-ws"})
            obs.process_event("claude", {"hookEventName": "SessionStart", "conversationId": "cl-env-ws"})

        st_ag = obs.load_state("antigravity")
        self.assertEqual(st_ag["workspace"], "")
        self.assertEqual(st_ag["project_name"], "")
        self.assertEqual(st_ag["transcript_path"], "")
        self.assertEqual(st_ag["model"], "")
        self.assertEqual(st_ag["active_agents"], {})

        st_cx = obs.load_state("codex")
        self.assertEqual(st_cx["workspace"], "")

        st_cl = obs.load_state("claude")
        self.assertEqual(st_cl["workspace"], os.path.normpath(str(claude_only_dir)))

    def test_e01_e02_corrupt_timestamp_tolerance_and_bounded_state_readback(self) -> None:
        # E01: Non-numeric timestamp in existing active_skills must not block turn_id increment on next turn
        self.base_dir.mkdir(parents=True, exist_ok=True)
        (self.base_dir / "state_codex.json").write_text(
            json.dumps(
                {
                    "platform": "codex",
                    "conversation_id": "cx-1",
                    "turn_id": 2,
                    "active_skills": {"broken-ts-skill": {"status": "active", "ts": "not-a-float"}},
                    "active_agents": {"broken-ts-agent": {"status": "active", "ts": ["bad"]}},
                }
            ),
            encoding="utf-8",
        )
        obs.process_event(
            "codex",
            {"hookEventName": "UserPromptSubmit", "conversationId": "cx-1", "prompt": "hello $valid-skill"},
        )
        st_after_turn = obs.load_state("codex")
        self.assertEqual(st_after_turn["turn_id"], 3)
        self.assertIn("valid-skill", st_after_turn["active_skills"])

        # E02: Extreme 270 KB skill name input must be bounded before write so load_state can always read it back
        huge_skill = "S" * 270000
        obs.process_event(
            "claude",
            {
                "hookEventName": "PreToolUse",
                "conversationId": "cl-huge",
                "toolCall": {"name": "Skill", "args": {"skill": huge_skill}},
            },
        )
        st_file = self.base_dir / "state_claude.json"
        self.assertLess(st_file.stat().st_size, obs.MAX_STATE_BYTES)
        st_readback = obs.load_state("claude")
        self.assertIn("S" * 160, st_readback["active_skills"])

    def test_a21_concurrent_hook_events_and_lock_timeout_safety(self) -> None:
        (self.home / ".gemini" / "config" / "skills" / "skill-b").mkdir(parents=True)
        sk_b = self.home / ".gemini" / "config" / "skills" / "skill-b" / "SKILL.md"
        sk_b.write_text("---\nname: skill-b\n---\n", encoding="utf-8")
        sk_a = self.home / ".gemini" / "config" / "skills" / "trusted-skill" / "SKILL.md"

        obs.process_event(
            "antigravity",
            {"hookEventName": "SessionStart", "conversationId": "c1", "workspacePaths": [str(self.ws)]},
        )

        barrier = threading.Barrier(2)

        def worker(skill_file: Path) -> None:
            barrier.wait()
            obs.process_event(
                "antigravity",
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": "c1",
                    "workspacePaths": [str(self.ws)],
                    "toolCall": {"name": "read_file", "args": {"Path": str(skill_file)}},
                },
            )

        t1 = threading.Thread(target=worker, args=(sk_a,))
        t2 = threading.Thread(target=worker, args=(sk_b,))
        t1.start()
        t2.start()
        t1.join()
        t2.join()

        final_st = obs.load_state("antigravity")
        self.assertIn("trusted-skill", final_st["active_skills"])
        self.assertIn("skill-b", final_st["active_skills"])

        before_bytes = (self.base_dir / "state_antigravity.json").read_bytes()
        lock_path = obs.lock_file_for("antigravity")
        lock_path.write_text("held", encoding="utf-8")
        try:
            orig_lock = obs.platform_state_lock

            def fast_timeout_lock(plat: str, timeout_sec: float = 0.03):
                return orig_lock(plat, timeout_sec=0.03)

            with mock.patch.object(obs, "platform_state_lock", side_effect=fast_timeout_lock):
                out = obs.process_event(
                    "antigravity",
                    {
                        "hookEventName": "PreToolUse",
                        "conversationId": "c1",
                        "workspacePaths": [str(self.ws)],
                        "toolCall": {"name": "Skill", "args": {"skill": "should-not-write"}},
                    },
                )
            self.assertEqual(out, {"decision": "allow"})
            self.assertEqual((self.base_dir / "state_antigravity.json").read_bytes(), before_bytes)
        finally:
            lock_path.unlink(missing_ok=True)

    def test_a34_python310_toml_fallback_unescapes_unicode_and_multiline(self) -> None:
        toml_file = self.ws / "reviewer.toml"
        toml_file.write_text(
            'name = "denet\\u00e7i"\ndescription = """Sat\\u0131r 1\nSat\\u0131r 2"""\n',
            encoding="utf-8",
        )
        with mock.patch.object(obs, "tomllib", None):
            self.assertEqual(obs.parse_md_name(toml_file), "denetçi")

    def test_r09_workspace_root_junction_consistent_for_abs_and_rel_paths(self) -> None:
        ws_real = self.root / "ws_real_r09"
        sk_rel = Path(".agents") / "skills" / "ws-skill" / "SKILL.md"
        sk_abs_real = ws_real / sk_rel
        sk_abs_real.parent.mkdir(parents=True, exist_ok=True)
        sk_abs_real.write_text("---\nname: ws-skill\n---\n", encoding="utf-8")

        ws_junc = self.root / "ws_junc_r09"
        if sys.platform == "win32":
            proc = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(ws_junc), str(ws_real)],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0 or not ws_junc.exists():
                self.skipTest(f"Unable to create NTFS junction in test temp dir: {proc.stderr}")
        else:
            os.symlink(ws_real, ws_junc, target_is_directory=True)

        try:
            cases = [
                ("normal_abs", ws_real, str(sk_abs_real), True),
                ("normal_rel", ws_real, sk_rel.as_posix(), True),
                ("junc_abs", ws_junc, str(ws_junc / sk_rel), False),
                ("junc_rel", ws_junc, sk_rel.as_posix(), False),
            ]
            for label, ws_path, arg_path, expected in cases:
                st_file = self.base_dir / "state_antigravity.json"
                if st_file.exists():
                    st_file.unlink()
                obs.process_event(
                    "antigravity",
                    {
                        "hookEventName": "PreToolUse",
                        "conversationId": f"conv-{label}",
                        "workspacePaths": [str(ws_path)],
                        "toolCall": {"name": "read_file", "args": {"Path": arg_path}},
                    },
                )
                st = obs.load_state("antigravity")
                self.assertEqual("ws-skill" in st["active_skills"], expected, label)
        finally:
            if sys.platform == "win32":
                os.rmdir(ws_junc)
            else:
                ws_junc.unlink()

    def test_c12_c22_codex_prompt_filter_and_claude_namespaced_commands(self) -> None:
        obs.process_event(
            "codex",
            {
                "hookEventName": "UserPromptSubmit",
                "conversationId": "cx-c12",
                "prompt": "Spend $250 from $HOME using $demo-skill",
            },
        )
        st_cx = obs.load_state("codex")
        self.assertNotIn("250", st_cx["active_skills"])
        self.assertNotIn("HOME", st_cx["active_skills"])
        self.assertIn("demo-skill", st_cx["active_skills"])
        self.assertEqual(st_cx["active_skills"]["demo-skill"].get("source"), "prompt")

        for cmd_text, key_expected in (("/team:review", "team:review"), ("/team:status", "team:status"), ("/status", None)):
            obs.process_event(
                "claude",
                {"hookEventName": "UserPromptSubmit", "conversationId": f"cl-{cmd_text}", "prompt": cmd_text},
            )
            st_cl = obs.load_state("claude")
            if key_expected:
                self.assertIn(key_expected, st_cl["active_skills"])
            else:
                self.assertEqual(st_cl["active_skills"], {})

    def test_c14_claude_subagent_lifecycle_preserved_across_posttooluse(self) -> None:
        cid = "cl-c14"
        # Single agent lifecycle
        obs.process_event(
            "claude",
            {"hookEventName": "PreToolUse", "conversationId": cid, "tool_name": "Agent", "tool_input": {"subagent_type": "Explore"}},
        )
        obs.process_event(
            "claude",
            {"hookEventName": "SubagentStart", "conversationId": cid, "agent_type": "Explore", "agent_id": "ag-1"},
        )
        obs.process_event(
            "claude",
            {"hookEventName": "SubagentStop", "conversationId": cid, "agent_type": "Explore", "agent_id": "ag-1"},
        )
        obs.process_event(
            "claude",
            {"hookEventName": "PostToolUse", "conversationId": cid, "tool_name": "Agent", "tool_input": {"subagent_type": "Explore"}},
        )
        self.assertEqual(obs.load_state("claude")["active_agents"]["explore"]["status"], "recent")

        # Two concurrent agents of the same type finishing in different order
        obs.process_event(
            "claude",
            {"hookEventName": "SubagentStart", "conversationId": cid, "agent_type": "Explore", "agent_id": "ag-a"},
        )
        obs.process_event(
            "claude",
            {"hookEventName": "SubagentStart", "conversationId": cid, "agent_type": "Explore", "agent_id": "ag-b"},
        )
        obs.process_event(
            "claude",
            {"hookEventName": "SubagentStop", "conversationId": cid, "agent_type": "Explore", "agent_id": "ag-a"},
        )
        obs.process_event(
            "claude",
            {"hookEventName": "PostToolUse", "conversationId": cid, "tool_name": "Agent", "tool_input": {"subagent_type": "Explore"}},
        )
        mid = obs.load_state("claude")["active_agents"]["explore"]
        self.assertEqual(mid["status"], "active")
        self.assertEqual(mid["ids"], ["ag-b"])

        obs.process_event(
            "claude",
            {"hookEventName": "SubagentStop", "conversationId": cid, "agent_type": "Explore", "agent_id": "ag-b"},
        )
        obs.process_event(
            "claude",
            {"hookEventName": "PostToolUse", "conversationId": cid, "tool_name": "Agent", "tool_input": {"subagent_type": "Explore"}},
        )
        end_ag = obs.load_state("claude")["active_agents"]["explore"]
        self.assertEqual(end_ag["status"], "recent")
        self.assertEqual(end_ag["ids"], [])

    def test_c15_c18_c19_oversized_metadata_late_stop_and_live_lock_protection(self) -> None:
        # C15: Small vs >525 KB Stop(fullyIdle=False) and PreInvocation(invocationNum=3) produce identical turn/running state
        def run_main_payload(obj: dict) -> tuple[int, dict, dict]:
            raw = json.dumps(obj).encode("utf-8")
            out_buf = io.StringIO()
            with (
                mock.patch.object(sys, "argv", ["hook_observer.py", "--platform", "antigravity"]),
                mock.patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(raw), encoding="utf-8")),
                mock.patch.object(sys, "stdout", out_buf),
            ):
                rc = obs.main()
            return rc, json.loads(out_buf.getvalue()), obs.load_state("antigravity")

        big_pad = "x" * 540000
        rc0, _, st0 = run_main_payload({"hookEventName": "PreInvocation", "conversationId": "c15", "invocationNum": 0})
        self.assertEqual(rc0, 0)
        self.assertEqual(st0["turn_id"], 1)

        rc1, _, st1 = run_main_payload({"hookEventName": "PreInvocation", "conversationId": "c15", "prose": big_pad, "invocationNum": 3})
        self.assertEqual(rc1, 0)
        self.assertEqual(st1["turn_id"], 1)
        self.assertTrue(st1["running"])

        rc2, resp2, st2 = run_main_payload({"hookEventName": "Stop", "conversationId": "c15", "prose": big_pad, "fullyIdle": False})
        self.assertEqual(rc2, 0)
        self.assertEqual(resp2, {"decision": "allow"})
        self.assertTrue(st2["running"])
        self.assertEqual(st2["last_event"], "Stop:busy")

        # C18: Late Stop from older conversation A must NOT wipe active conversation B
        obs.process_event("antigravity", {"hookEventName": "PreInvocation", "conversationId": "conv-A", "invocationNum": 0})
        obs.process_event("antigravity", {"hookEventName": "PreInvocation", "conversationId": "conv-B", "invocationNum": 0})
        obs.process_event(
            "antigravity",
            {"hookEventName": "PreToolUse", "conversationId": "conv-B", "toolCall": {"name": "Skill", "args": {"skill": "active-b"}}},
        )
        out_late = obs.process_event("antigravity", {"hookEventName": "Stop", "conversationId": "conv-A", "fullyIdle": True})
        self.assertEqual(out_late, {"decision": "allow"})
        st_b = obs.load_state("antigravity")
        self.assertEqual(st_b["conversation_id"], "conv-B")
        self.assertTrue(st_b["running"])
        self.assertIn("active-b", st_b["active_skills"])

        obs.process_event("antigravity", {"hookEventName": "Stop", "conversationId": "conv-B", "fullyIdle": True})
        self.assertFalse(obs.load_state("antigravity")["running"])

        # C19: Live lock older than 4s MUST NOT be stolen; dead-PID lock older than 4s MUST recover
        lock_p = obs.lock_file_for("codex")
        with obs.platform_state_lock("codex", timeout_sec=0.1) as got1:
            self.assertTrue(got1)
            old_ts = os.path.getmtime(lock_p) - 10.0
            os.utime(lock_p, (old_ts, old_ts))
            with obs.platform_state_lock("codex", timeout_sec=0.04) as got2:
                self.assertFalse(got2)
            self.assertTrue(lock_p.is_file())
        self.assertFalse(lock_p.exists())

        self.base_dir.mkdir(parents=True, exist_ok=True)
        lock_p.write_text("99999999:deadtoken", encoding="utf-8")
        dead_ts = os.path.getmtime(lock_p) - 10.0
        os.utime(lock_p, (dead_ts, dead_ts))
        with obs.platform_state_lock("codex", timeout_sec=0.1) as got_dead:
            self.assertTrue(got_dead)
        self.assertFalse(lock_p.exists())


if __name__ == "__main__":
    unittest.main()
