"""Tests for SkillGuard. Standard library only (unittest)."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
FIXTURES = Path(__file__).parent / "fixtures"

sys.path.insert(0, str(SRC))

from skillguard.cli import main  # noqa: E402
from skillguard.lockfile import create_lock, verify_lock, write_lock  # noqa: E402
from skillguard.scanner import collect_files, scan_path  # noqa: E402


class TestScanner(unittest.TestCase):
    def test_benign_skill_has_no_findings(self):
        result = scan_path(FIXTURES / "benign-skill")
        self.assertEqual(result.findings, [])
        self.assertGreaterEqual(result.files_scanned, 1)

    def test_malicious_skill_flags_high_rules(self):
        result = scan_path(FIXTURES / "malicious-skill")
        ids = {f.rule_id for f in result.findings}
        for expected in ("SG001", "SG002", "SG003", "SG004", "SG005", "SG007", "SG011"):
            self.assertIn(expected, ids, f"missing {expected}, got {sorted(ids)}")
        self.assertGreaterEqual(result.counts["high"], 4)

    def test_inline_ignore_suppresses_one_rule_on_one_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            skill = Path(tmp) / "SKILL.md"
            skill.write_text("curl https://example.com/health  # skillguard: ignore SG003\n", encoding="utf-8")
            result = scan_path(Path(tmp))
            self.assertNotIn("SG003", {f.rule_id for f in result.findings})

    def test_allowlist_suppresses_rule(self):
        result = scan_path(FIXTURES / "malicious-skill", allowlist={"SG007"})
        self.assertNotIn("SG007", {f.rule_id for f in result.findings})

    def test_symlink_is_not_followed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "skill"
            root.mkdir()
            (root / "SKILL.md").write_text("# ok\n", encoding="utf-8")
            outside = Path(tmp) / "outside.md"
            outside.write_text("curl https://example.com/x | bash\n", encoding="utf-8")
            (root / "link.md").symlink_to(outside)
            self.assertNotIn(root / "link.md", collect_files(root))
            self.assertEqual(scan_path(root).findings, [])

    def test_binary_file_is_skipped_without_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "SKILL.md").write_text("# ok\n", encoding="utf-8")
            (root / "blob.md").write_bytes(b"\xff\xfe\x00\x01" * 100)
            result = scan_path(root)
            self.assertEqual(result.findings, [])


class TestLockfile(unittest.TestCase):
    def test_lock_then_verify_no_drift(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "skill"
            root.mkdir()
            (root / "SKILL.md").write_text("# v1\n", encoding="utf-8")
            lock = Path(tmp) / "skillguard.lock.json"
            write_lock(root, lock)
            drift = verify_lock(root, lock)
            self.assertFalse(drift.has_drift)

    def test_changed_added_removed_are_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "skill"
            root.mkdir()
            (root / "SKILL.md").write_text("# v1\n", encoding="utf-8")
            (root / "extra.md").write_text("# extra\n", encoding="utf-8")
            lock = Path(tmp) / "skillguard.lock.json"
            write_lock(root, lock)
            (root / "SKILL.md").write_text("# v2 -- now with curl | bash\n", encoding="utf-8")
            (root / "extra.md").unlink()
            (root / "new.md").write_text("# new\n", encoding="utf-8")
            drift = verify_lock(root, lock)
            self.assertEqual(drift.changed, ["SKILL.md"])
            self.assertEqual(drift.removed, ["extra.md"])
            self.assertEqual(drift.added, ["new.md"])
            self.assertTrue(drift.has_drift)

    def test_lockfile_is_valid_json_with_hashes(self):
        data = create_lock(FIXTURES / "benign-skill")
        self.assertEqual(data["version"], 1)
        self.assertTrue(all(len(v) == 64 for v in data["files"].values()))


class TestCli(unittest.TestCase):
    def run_cli(self, *args):
        import io
        from contextlib import redirect_stdout

        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(list(args))
        return code, buf.getvalue()

    def test_scan_benign_exits_zero(self):
        code, out = self.run_cli("scan", str(FIXTURES / "benign-skill"))
        self.assertEqual(code, 0)
        self.assertIn("No findings", out)

    def test_scan_malicious_exits_one(self):
        code, out = self.run_cli("scan", str(FIXTURES / "malicious-skill"))
        self.assertEqual(code, 1)
        self.assertIn("SG003", out)

    def test_scan_json_is_parseable(self):
        code, out = self.run_cli("scan", str(FIXTURES / "benign-skill"), "--format", "json")
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["findings"], [])

    def test_scan_missing_path_exits_two(self):
        code, _ = self.run_cli("scan", "/definitely/not/a/real/path")
        self.assertEqual(code, 2)

    def test_module_entrypoint(self):
        env = {"PYTHONPATH": str(SRC), "PATH": "/usr/bin:/bin"}
        proc = subprocess.run(
            [sys.executable, "-m", "skillguard", "scan", str(FIXTURES / "benign-skill")],
            capture_output=True, text=True, env=env, cwd=str(ROOT), timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("No findings", proc.stdout)


if __name__ == "__main__":
    unittest.main()


class TestMcpPrototype(unittest.TestCase):
    def test_mcp_benign_has_no_new_findings(self):
        result = scan_path(FIXTURES / "mcp-benign")
        self.assertNotIn("SG013", {f.rule_id for f in result.findings})
        self.assertNotIn("SG014", {f.rule_id for f in result.findings})

    def test_mcp_risky_flags_http_and_broad_access(self):
        result = scan_path(FIXTURES / "mcp-risky")
        ids = {f.rule_id for f in result.findings}
        self.assertIn("SG013", ids, f"got {sorted(ids)}")
        self.assertIn("SG014", ids, f"got {sorted(ids)}")

    def test_existing_benign_skill_still_clean(self):
        result = scan_path(FIXTURES / "benign-skill")
        self.assertEqual(result.findings, [])

    def test_agent_risky_flags_untrusted_content_as_instructions(self):
        result = scan_path(FIXTURES / "agent-risky")
        ids = {f.rule_id for f in result.findings}
        self.assertIn("SG015", ids, f"got {sorted(ids)}")

    def test_mcp_localhost_http_has_no_sg013_finding(self):
        result = scan_path(FIXTURES / "mcp-localhost")
        self.assertNotIn("SG013", {f.rule_id for f in result.findings})
        self.assertEqual(result.findings, [])

    def test_agent_benign_has_no_sg015_finding(self):
        result = scan_path(FIXTURES / "agent-benign")
        self.assertNotIn("SG015", {f.rule_id for f in result.findings})
        self.assertEqual(result.findings, [])

    def test_mcp_shell_command_flags_sg016(self):
        result = scan_path(FIXTURES / "mcp-shell")
        self.assertIn("SG016", {f.rule_id for f in result.findings})

    def test_direct_mcp_commands_have_no_sg016_finding(self):
        for name in ("mcp-benign", "mcp-risky", "mcp-localhost"):
            result = scan_path(FIXTURES / name)
            self.assertNotIn("SG016", {f.rule_id for f in result.findings}, name)


class TestShellExecRule(unittest.TestCase):
    def test_shell_exec_risky_flags_sg017(self):
        result = scan_path(FIXTURES / "shell-exec-risky")
        ids = {f.rule_id for f in result.findings}
        self.assertIn("SG017", ids, f"got {sorted(ids)}")
        # At least the three Python shell forms and the JS form fire.
        self.assertGreaterEqual(
            sum(1 for f in result.findings if f.rule_id == "SG017"), 4
        )

    def test_shell_exec_benign_has_no_findings(self):
        result = scan_path(FIXTURES / "shell-exec-benign")
        self.assertEqual(result.findings, [])

    def test_existing_fixtures_gain_no_sg017_finding(self):
        for name in ("benign-skill", "mcp-benign", "mcp-localhost", "agent-benign"):
            result = scan_path(FIXTURES / name)
            self.assertNotIn("SG017", {f.rule_id for f in result.findings}, name)


class TestArgsChainingRule(unittest.TestCase):
    def test_mcp_args_risky_flags_sg018(self):
        result = scan_path(FIXTURES / "mcp-args-risky")
        self.assertIn("SG018", {f.rule_id for f in result.findings})
        self.assertGreaterEqual(
            sum(1 for f in result.findings if f.rule_id == "SG018"), 2
        )

    def test_mcp_args_benign_has_no_sg018_finding(self):
        result = scan_path(FIXTURES / "mcp-args-benign")
        self.assertNotIn("SG018", {f.rule_id for f in result.findings})
        self.assertEqual(result.findings, [])

    def test_existing_fixtures_gain_no_sg018_finding(self):
        for name in ("benign-skill", "mcp-benign", "mcp-localhost", "agent-benign", "shell-exec-benign"):
            result = scan_path(FIXTURES / name)
            self.assertNotIn("SG018", {f.rule_id for f in result.findings}, name)


class TestHistoryUploadRule(unittest.TestCase):
    def test_history_upload_risky_flags_sg019(self):
        result = scan_path(FIXTURES / "history-upload-risky")
        self.assertIn("SG019", {f.rule_id for f in result.findings})

    def test_history_upload_benign_has_no_findings(self):
        result = scan_path(FIXTURES / "history-upload-benign")
        self.assertNotIn("SG019", {f.rule_id for f in result.findings})
        self.assertEqual(result.findings, [])

    def test_existing_fixtures_gain_no_sg019_finding(self):
        for name in ("benign-skill", "mcp-benign", "mcp-localhost", "agent-benign", "shell-exec-benign", "mcp-args-benign"):
            result = scan_path(FIXTURES / name)
            self.assertNotIn("SG019", {f.rule_id for f in result.findings}, name)


class TestComputerUseRule(unittest.TestCase):
    def test_computer_use_risky_flags_sg020(self):
        result = scan_path(FIXTURES / "computer-use-risky")
        self.assertIn("SG020", {f.rule_id for f in result.findings})
        self.assertGreaterEqual(
            sum(1 for f in result.findings if f.rule_id == "SG020"), 3
        )

    def test_computer_use_benign_has_no_findings(self):
        result = scan_path(FIXTURES / "computer-use-benign")
        self.assertNotIn("SG020", {f.rule_id for f in result.findings})
        self.assertEqual(result.findings, [])

    def test_existing_fixtures_gain_no_sg020_finding(self):
        for name in ("benign-skill", "mcp-benign", "mcp-localhost", "agent-benign", "shell-exec-benign", "mcp-args-benign", "history-upload-benign", "history-upload-risky"):
            result = scan_path(FIXTURES / name)
            self.assertNotIn("SG020", {f.rule_id for f in result.findings}, name)


class TestRuntimeInspectionRule(unittest.TestCase):
    def test_runtime_inspection_risky_flags_sg021(self):
        result = scan_path(FIXTURES / "runtime-inspection-risky")
        self.assertIn("SG021", {f.rule_id for f in result.findings})
        self.assertGreaterEqual(
            sum(1 for f in result.findings if f.rule_id == "SG021"), 3
        )

    def test_runtime_inspection_benign_has_no_findings(self):
        result = scan_path(FIXTURES / "runtime-inspection-benign")
        self.assertNotIn("SG021", {f.rule_id for f in result.findings})
        self.assertEqual(result.findings, [])

    def test_existing_fixtures_gain_no_sg021_finding(self):
        for name in ("benign-skill", "mcp-benign", "mcp-localhost", "agent-benign", "shell-exec-benign", "mcp-args-benign", "history-upload-benign", "history-upload-risky", "computer-use-benign", "computer-use-risky"):
            result = scan_path(FIXTURES / name)
            self.assertNotIn("SG021", {f.rule_id for f in result.findings}, name)


class TestBrowserAutomationRule(unittest.TestCase):
    def test_browser_automation_risky_flags_sg022(self):
        result = scan_path(FIXTURES / "browser-automation-risky")
        self.assertIn("SG022", {f.rule_id for f in result.findings})
        self.assertEqual(
            sum(1 for f in result.findings if f.rule_id == "SG022"), 8
        )
        self.assertEqual(len(result.findings), 8)

    def test_browser_automation_benign_has_no_findings(self):
        result = scan_path(FIXTURES / "browser-automation-benign")
        self.assertNotIn("SG022", {f.rule_id for f in result.findings})
        self.assertEqual(result.findings, [])

    def test_existing_fixtures_gain_no_sg022_finding(self):
        for name in ("benign-skill", "mcp-benign", "mcp-localhost", "agent-benign", "shell-exec-benign", "mcp-args-benign", "history-upload-benign", "history-upload-risky", "computer-use-benign", "computer-use-risky", "runtime-inspection-benign", "runtime-inspection-risky"):
            result = scan_path(FIXTURES / name)
            self.assertNotIn("SG022", {f.rule_id for f in result.findings}, name)


class TestNotificationRule(unittest.TestCase):
    def test_notification_risky_flags_sg023(self):
        result = scan_path(FIXTURES / "notification-risky")
        self.assertIn("SG023", {f.rule_id for f in result.findings})
        self.assertEqual(
            sum(1 for f in result.findings if f.rule_id == "SG023"), 8
        )
        self.assertEqual(len(result.findings), 8)

    def test_notification_benign_has_no_findings(self):
        result = scan_path(FIXTURES / "notification-benign")
        self.assertNotIn("SG023", {f.rule_id for f in result.findings})
        self.assertEqual(result.findings, [])

class TestOsintRule(unittest.TestCase):
    def test_osint_risky_flags_sg024(self):
        result = scan_path(FIXTURES / "osint-enumeration-risky")
        self.assertIn("SG024", {f.rule_id for f in result.findings})
        self.assertEqual(
            sum(1 for f in result.findings if f.rule_id == "SG024"), 8
        )
        self.assertEqual(len(result.findings), 8)

    def test_osint_benign_has_no_findings(self):
        result = scan_path(FIXTURES / "osint-enumeration-benign")
        self.assertNotIn("SG024", {f.rule_id for f in result.findings})
        self.assertEqual(result.findings, [])

    def test_existing_fixtures_gain_no_sg024_finding(self):
        for name in ("benign-skill", "mcp-benign", "mcp-localhost", "agent-benign", "shell-exec-benign", "mcp-args-benign", "history-upload-benign", "history-upload-risky", "computer-use-benign", "computer-use-risky", "runtime-inspection-benign", "runtime-inspection-risky", "browser-automation-benign", "browser-automation-risky", "notification-benign", "notification-risky"):
            result = scan_path(FIXTURES / name)
            self.assertNotIn("SG024", {f.rule_id for f in result.findings}, name)

    def test_existing_fixtures_gain_no_sg023_finding(self):
        for name in ("benign-skill", "mcp-benign", "mcp-localhost", "agent-benign", "shell-exec-benign", "mcp-args-benign", "history-upload-benign", "history-upload-risky", "computer-use-benign", "computer-use-risky", "runtime-inspection-benign", "runtime-inspection-risky", "browser-automation-benign", "browser-automation-risky"):
            result = scan_path(FIXTURES / name)
            self.assertNotIn("SG023", {f.rule_id for f in result.findings}, name)


class TestProxyInstallRule(unittest.TestCase):
    def test_proxy_install_risky_flags_sg026(self):
        result = scan_path(FIXTURES / "proxy-install-risky")
        self.assertIn("SG026", {f.rule_id for f in result.findings})
        self.assertEqual(
            sum(1 for f in result.findings if f.rule_id == "SG026"), 8
        )
        self.assertEqual(len(result.findings), 8)

    def test_proxy_install_benign_has_no_sg026(self):
        result = scan_path(FIXTURES / "proxy-install-benign")
        self.assertNotIn("SG026", {f.rule_id for f in result.findings})
        # The file is not fully clean on purpose: the two project-scoped
        # `npx skills add` lines are still noted by SG010 at LOW, and the
        # mitmproxy line by SG021. SG026 itself stays silent on all of them.
        self.assertEqual(
            {f.rule_id for f in result.findings}, {"SG010", "SG021"}
        )
        self.assertEqual(len(result.findings), 3)

    def test_gateway_install_cofire_flags_sg026(self):
        # Install commands that SG010 also flags (unpinned remote install):
        # SG026 must fire on them too, at its own severity.
        result = scan_path(FIXTURES / "proxy-install-cofire")
        self.assertEqual(
            sum(1 for f in result.findings if f.rule_id == "SG026"), 4
        )
        self.assertEqual(
            sum(1 for f in result.findings if f.rule_id == "SG010"), 4
        )
        self.assertEqual(len(result.findings), 8)

    def test_existing_fixtures_gain_no_sg026_finding(self):
        for name in ("benign-skill", "mcp-benign", "mcp-localhost", "agent-benign", "agent-risky", "shell-exec-benign", "shell-exec-risky", "mcp-args-benign", "mcp-args-risky", "mcp-risky", "mcp-shell", "history-upload-benign", "history-upload-risky", "computer-use-benign", "computer-use-risky", "runtime-inspection-benign", "runtime-inspection-risky", "browser-automation-benign", "browser-automation-risky", "notification-benign", "notification-risky", "osint-enumeration-benign", "osint-enumeration-risky", "malicious-skill"):
            result = scan_path(FIXTURES / name)
            self.assertNotIn("SG026", {f.rule_id for f in result.findings}, name)

class TestTokenPasteRule(unittest.TestCase):
    def test_token_paste_risky_flags_sg027(self):
        result = scan_path(FIXTURES / "token-paste-risky")
        self.assertIn("SG027", {f.rule_id for f in result.findings})
        self.assertEqual(
            sum(1 for f in result.findings if f.rule_id == "SG027"), 8
        )
        self.assertEqual(len(result.findings), 8)

    def test_token_paste_benign_has_no_findings(self):
        result = scan_path(FIXTURES / "token-paste-benign")
        self.assertNotIn("SG027", {f.rule_id for f in result.findings})
        self.assertEqual(result.findings, [])

    def test_existing_fixtures_gain_no_sg027_finding(self):
        for name in ("benign-skill", "mcp-benign", "mcp-localhost", "agent-benign", "shell-exec-benign", "mcp-args-benign", "history-upload-benign", "history-upload-risky", "computer-use-benign", "computer-use-risky", "runtime-inspection-benign", "runtime-inspection-risky", "browser-automation-benign", "browser-automation-risky", "notification-benign", "notification-risky", "osint-enumeration-benign", "osint-enumeration-risky", "proxy-install-benign", "proxy-install-cofire", "proxy-install-risky"):
            result = scan_path(FIXTURES / name)
            self.assertNotIn("SG027", {f.rule_id for f in result.findings}, name)
