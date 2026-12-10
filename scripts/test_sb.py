#!/usr/bin/env python3
"""Plain python3 tests for sb.py. No pytest, no network, no real fingerprint.

Run: python3 test_sb.py
"""

import importlib
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import sb  # noqa: E402


def fresh_project(tmp: Path):
    """Minimal Claude OS skeleton + team/ scaffold, no signing (tests bypass
    signature checks by monkeypatching verify_all where needed)."""
    (tmp / "CLAUDE.md").write_text("# fake\n")
    (tmp / "context").mkdir()
    (tmp / "context" / "finances.md").write_text("secret\n")
    (tmp / "context" / "business.md").write_text("biz\n")
    (tmp / "journal" / "logbooks").mkdir(parents=True)
    (tmp / "journal" / "logbooks" / "ads.md").write_text("ads\n")
    (tmp / "outputs" / "content").mkdir(parents=True)
    (tmp / "team").mkdir()
    os.environ["CLAUDE_PROJECT_DIR"] = str(tmp)
    importlib.reload(sb)
    sb.save_json_plain(sb.AREAS, {
        "version": 1,
        "areas": {
            "core": {"paths": ["context/business.md", "journal/"]},
            "finance": {"paths": ["context/finances.md"]},
            "marketing": {"paths": ["journal/logbooks/ads.md"]},
            "content": {"paths": ["outputs/content/"]},
            "team": {"paths": ["team/"]},
        },
        "external": {},
    })
    sb.save_json_plain(sb.ROLES, {
        "version": 1,
        "roles": {"admin": ["all"], "guest": ["core", "content"]},
    })
    return sb


class TestSlugify(unittest.TestCase):
    def test_basic(self):
        self.assertEqual(sb.slugify("Andrés Guevara"), "andres-guevara")

    def test_unique_id(self):
        self.assertEqual(sb.unique_id("andres", ["andres"]), "andres-2")
        self.assertEqual(sb.unique_id("andres", []), "andres")


class TestAreaOf(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.sb = fresh_project(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_specific_beats_general(self):
        self.assertEqual(self.sb.area_of("journal/logbooks/ads.md"), "marketing")
        self.assertEqual(self.sb.area_of("journal/daily/2026-09-06.md"), "core")

    def test_unknown_area(self):
        self.assertIsNone(self.sb.area_of("random.md"))

    def test_team_area(self):
        self.assertEqual(self.sb.area_of("team/roles.json"), "team")


class TestFingerprint(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.sb = fresh_project(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_unknown_fingerprint_returns_none(self):
        self.sb.save_json_plain(self.sb.MEMBERS, {
            "version": 1, "members": [], "default_role": "guest", "pending": [],
        })
        member, status = self.sb.current_member()
        self.assertIsNone(member)
        self.assertEqual(status, "empty")

    def test_known_fingerprint_resolves(self):
        fake_fp = "sha256:deadbeef"
        self.sb.save_json_plain(self.sb.MEMBERS, {
            "version": 1,
            "members": [{
                "id": "andres", "name": "Andres", "role": "admin",
                "fingerprints": [fake_fp], "added": "2026-01-01",
                "added_by": "init", "active": True,
            }],
            "default_role": "guest", "pending": [],
        })
        self.sb.fingerprint = lambda: fake_fp
        member, status = self.sb.current_member()
        self.assertEqual(status, "known")
        self.assertEqual(member["id"], "andres")

    def test_unrecognised_fingerprint_is_unknown(self):
        self.sb.save_json_plain(self.sb.MEMBERS, {
            "version": 1,
            "members": [{
                "id": "andres", "name": "Andres", "role": "admin",
                "fingerprints": ["sha256:aaa"], "added": "2026-01-01",
                "added_by": "init", "active": True,
            }],
            "default_role": "guest", "pending": [],
        })
        self.sb.fingerprint = lambda: "sha256:bbb"
        member, status = self.sb.current_member()
        self.assertIsNone(member)
        self.assertEqual(status, "unknown")


class TestGateMatrix(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.sb = fresh_project(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _admin(self):
        self.sb.save_json_plain(self.sb.MEMBERS, {
            "version": 1,
            "members": [{
                "id": "andres", "name": "Andres", "role": "admin",
                "fingerprints": ["sha256:admin"], "added": "2026-01-01",
                "added_by": "init", "active": True,
            }, {
                "id": "claudia", "name": "Claudia", "role": "guest",
                "fingerprints": ["sha256:claudia"], "added": "2026-01-01",
                "added_by": "andres", "active": True,
            }],
            "default_role": "guest", "pending": [],
        })

    def test_guest_denied_finance_allowed_content(self):
        self._admin()
        self.assertFalse(self.sb.allowed("guest", "finance"))
        self.assertTrue(self.sb.allowed("guest", "content"))
        self.assertTrue(self.sb.allowed("admin", "finance"))

    def test_visitor_only_core(self):
        self.assertTrue(self.sb.allowed(self.sb.VISITOR_ROLE, "core"))
        self.assertFalse(self.sb.allowed(self.sb.VISITOR_ROLE, "finance"))


class TestBashPathExtraction(unittest.TestCase):
    def test_extracts_relative_path(self):
        cands = sb._bash_candidate_paths("cat context/finances.md")
        self.assertIn("context/finances.md", cands)

    def test_ignores_url(self):
        cands = sb._bash_candidate_paths("curl https://x.com/a.md")
        self.assertNotIn("https://x.com/a.md", cands)

    def test_ignores_flag(self):
        cands = sb._bash_candidate_paths("ls --with/slash")
        self.assertNotIn("--with/slash", cands)

    def test_sed_inplace(self):
        cands = sb._bash_candidate_paths("sed -i '' s/x/y/ context/finances.md")
        self.assertIn("context/finances.md", cands)
        self.assertTrue(sb._bash_is_writeish("sed -i '' s/x/y/ context/finances.md"))


class TestDenyRuleMerge(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.sb = fresh_project(self.tmp)
        self.home = Path(tempfile.mkdtemp())
        self._orig_home = Path.home
        Path.home = staticmethod(lambda: self.home)
        importlib.reload(self.sb)

    def tearDown(self):
        Path.home = self._orig_home
        shutil.rmtree(self.tmp, ignore_errors=True)
        shutil.rmtree(self.home, ignore_errors=True)

    def test_preserves_unrelated_keys_and_replaces_old_deny(self):
        self.sb.save_json_plain(self.sb.CLAUDE_USER_SETTINGS,
                                 {"model": "sonnet", "permissions": {"deny": ["Read(/old)"]}})
        self.sb.save_json_plain(self.sb.DENY_MANAGED_FILE, ["Read(/old)"])
        self.sb._settings_merge_deny(["Read(/new)"])
        out = self.sb.load_json(self.sb.CLAUDE_USER_SETTINGS)
        self.assertEqual(out["model"], "sonnet")
        self.assertNotIn("Read(/old)", out["permissions"]["deny"])
        self.assertIn("Read(/new)", out["permissions"]["deny"])


class TestPreToolUseHookIntegration(unittest.TestCase):
    """Exercises hook_pre_tool_use end to end (area resolution + gate +
    logging) with a monkeypatched fingerprint, instead of the insecure
    'edit me.json to pretend to be someone else' shortcut. me.json is a
    display cache only; identity is always fingerprint -> members.json, and
    a hand-edited me.json must never change who Claude thinks you are."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.sb = fresh_project(self.tmp)
        self.sb.save_json_plain(self.sb.MEMBERS, {
            "version": 1,
            "members": [{
                "id": "andres", "name": "Andres", "role": "admin",
                "fingerprints": ["sha256:admin"], "added": "2026-01-01",
                "added_by": "init", "active": True,
            }, {
                "id": "claudia", "name": "Claudia", "role": "guest",
                "fingerprints": ["sha256:claudia"], "added": "2026-01-01",
                "added_by": "andres", "active": True,
            }],
            "default_role": "guest", "pending": [],
        })

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run_hook(self, as_fingerprint, payload):
        self.sb.fingerprint = lambda: as_fingerprint
        self.sb._read_stdin_json = lambda: payload
        return self.sb.hook_pre_tool_use(None)

    def test_guest_denied_finance_read(self):
        rc = self._run_hook("sha256:claudia", {
            "tool_name": "Read",
            "tool_input": {"file_path": str(self.tmp / "context/finances.md")},
            "session_id": "t1",
        })
        self.assertEqual(rc, 2)
        log = (self.sb.ACTIVITY / "claudia" / f"{self.sb.today()}.jsonl").read_text()
        self.assertIn("denied", log)
        self.assertIn("finance", log)

    def test_guest_denied_bash_cat_finance(self):
        rc = self._run_hook("sha256:claudia", {
            "tool_name": "Bash",
            "tool_input": {"command": "cat context/finances.md"},
            "session_id": "t1",
        })
        self.assertEqual(rc, 2)

    def test_guest_allowed_content_edit(self):
        (self.tmp / "outputs" / "content" / "x.md").write_text("hi")
        rc = self._run_hook("sha256:claudia", {
            "tool_name": "Edit",
            "tool_input": {"file_path": str(self.tmp / "outputs/content/x.md")},
            "session_id": "t1",
        })
        self.assertEqual(rc, 0)

    def test_team_file_write_denied_for_admin_too(self):
        rc = self._run_hook("sha256:admin", {
            "tool_name": "Edit",
            "tool_input": {"file_path": str(self.sb.ROLES)},
            "session_id": "t1",
        })
        self.assertEqual(rc, 2)

    def test_hand_edited_me_json_does_not_grant_admin(self):
        """The exact attack the naive CLI shortcut would have opened: a guest
        edits their own me.json to say member=andres. Identity must ignore
        it and still resolve by fingerprint."""
        self.sb.save_me("andres", "sha256:claudia")  # guest's machine, forged cache
        self.sb.fingerprint = lambda: "sha256:claudia"  # this machine really is claudia's
        member, status = self.sb.current_member()
        self.assertEqual(status, "known")
        self.assertEqual(member["id"], "claudia")  # not andres
        self.assertNotEqual(member["role"], "admin")


class TestStopHook(unittest.TestCase):
    """The false-positive this guards against: a Drive/Dropbox sync (or a
    fresh clone, or this very test's own file writes) stamps every
    pre-existing file with today's mtime. A naive 'modified today' check
    would flag the whole template on the first session. The gate must
    compare against this session's own start time, not the calendar day."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.sb = fresh_project(self.tmp)
        self.sb.save_json_plain(self.sb.MEMBERS, {
            "version": 1,
            "members": [{
                "id": "andres", "name": "Andres", "role": "admin",
                "fingerprints": ["sha256:admin"], "added": "2026-01-01",
                "added_by": "init", "active": True,
            }],
            "default_role": "guest", "pending": [],
        })
        self.sb.fingerprint = lambda: "sha256:admin"
        # Signing is exercised by TestSign / the CLI phase-1 checks; here we
        # are testing the stop-hook's own logic, so keep verification out of
        # the way rather than standing up a real key pair per test.
        self.sb.verify_all = lambda: {"members.json": True, "roles.json": True, "areas.json": True}
        (self.tmp / "journal" / "sessions").mkdir(parents=True, exist_ok=True)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _start_session(self, session_id):
        self.sb._read_stdin_json = lambda: {"session_id": session_id}
        self.sb.hook_session_start(None)

    def test_preexisting_file_with_todays_mtime_is_not_flagged(self):
        # Simulates a Drive sync: file exists with "now" mtime BEFORE the
        # session starts.
        (self.tmp / "journal" / "sessions" / "2026-09-01-old.md").write_text("# old\nno author\n")
        self._start_session("s1")
        self.sb._read_stdin_json = lambda: {"stop_hook_active": False, "session_id": "s1"}
        rc = self.sb.hook_stop(None)
        self.assertEqual(rc, 0)

    def test_file_created_after_session_start_without_author_is_flagged(self):
        self._start_session("s2")
        (self.tmp / "journal" / "sessions" / "2026-09-02-new.md").write_text("# new\nno author\n")
        self.sb._read_stdin_json = lambda: {"stop_hook_active": False, "session_id": "s2"}
        rc = self.sb.hook_stop(None)
        self.assertEqual(rc, 2)

    def test_file_created_after_session_start_with_author_passes(self):
        self._start_session("s3")
        (self.tmp / "journal" / "sessions" / "2026-09-02-new.md").write_text(
            "---\nauthor: andres\n---\n# new\n")
        self.sb._read_stdin_json = lambda: {"stop_hook_active": False, "session_id": "s3"}
        rc = self.sb.hook_stop(None)
        self.assertEqual(rc, 0)

    def test_blocks_at_most_once_per_session(self):
        self._start_session("s4")
        (self.tmp / "journal" / "sessions" / "2026-09-02-new.md").write_text("# new\nno author\n")
        self.sb._read_stdin_json = lambda: {"stop_hook_active": False, "session_id": "s4"}
        self.assertEqual(self.sb.hook_stop(None), 2)
        self.assertEqual(self.sb.hook_stop(None), 0)


class TestTransport(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        fresh_project(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_not_chosen(self):
        probs = sb.transport_problems(None)
        self.assertTrue(any("No transport" in p for p in probs))

    def test_github_without_repo_or_autosync(self):
        probs = " ".join(sb.transport_problems("github"))
        self.assertIn("No git repository", probs)
        self.assertIn("git-autosync", probs)

    def test_github_ready(self):
        import subprocess
        subprocess.run(["git", "init", "-q", str(self.tmp)], check=True)
        subprocess.run(["git", "-C", str(self.tmp), "remote", "add", "origin",
                        "https://github.com/x/y.git"], check=True)
        (self.tmp / ".claude").mkdir(exist_ok=True)
        (self.tmp / ".claude" / "settings.json").write_text(
            '{"hooks": {"Stop": [{"hooks": [{"command": "bash .claude/skills/git-autosync/scripts/git-autosync.sh turn"}]}]}}')
        self.assertEqual(sb.transport_problems("github"), [])

    def test_drive_with_git_is_flagged(self):
        (self.tmp / ".git").mkdir()
        probs = " ".join(sb.transport_problems("drive"))
        self.assertIn("corrupts .git", probs)

    def test_cloud_folder_detection(self):
        self.assertTrue(sb.in_cloud_folder(Path("/Users/a/Library/CloudStorage/GoogleDrive-x/My Drive/ws")))
        self.assertTrue(sb.in_cloud_folder(Path("/Users/a/Dropbox/ws")))
        self.assertFalse(sb.in_cloud_folder(Path("/Users/a/code/ws")))

    def test_invite_text_per_transport(self):
        self.assertIn("git clone", sb.invite_text("Ana", "github"))
        self.assertIn("Dropbox", sb.invite_text("Ana", "dropbox"))
        self.assertIn("answer exactly: Ana", sb.invite_text("Ana", "drive"))

    def test_gitignore_add_is_idempotent(self):
        sb._gitignore_add(["context/finances.md"])
        sb._gitignore_add(["context/finances.md"])
        text = (self.tmp / ".gitignore").read_text()
        self.assertEqual(text.count("/context/finances.md"), 1)


class TestSyncConflicts(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        fresh_project(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def names(self):
        return sorted(p.name for p in sb.find_sync_conflicts())

    def test_dropbox_and_drive_names(self):
        d = self.tmp / "journal"
        (d / "plan.md").write_text("a")
        (d / "plan (1).md").write_text("b")              # Drive twin
        (d / "plan 2.md").write_text("c")                # iCloud twin
        (d / "notes (conflicted copy).md").write_text("d")  # Dropbox
        (d / "x [Conflict].md").write_text("e")
        self.assertEqual(self.names(), ["notes (conflicted copy).md", "plan (1).md",
                                        "plan 2.md", "x [Conflict].md"])

    def test_numbered_file_without_original_is_not_flagged(self):
        (self.tmp / "journal" / "reel 2.md").write_text("legit")
        (self.tmp / "journal" / "conflict-resolution.md").write_text("legit")
        self.assertEqual(self.names(), [])

    def test_git_dir_is_skipped(self):
        g = self.tmp / ".git"; g.mkdir()
        (g / "HEAD").write_text("x"); (g / "HEAD (1)").write_text("y")
        self.assertEqual(self.names(), [])


class TestSyncGrace(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        fresh_project(self.tmp)
        os.environ["SHARED_BRAIN_SYNC_RETRIES"] = "0"
        importlib.reload(sb)
        self.fails = {"members.json": False, "roles.json": True, "areas.json": True}
        sb.verify_all = lambda: dict(self.fails)

    def tearDown(self):
        os.environ.pop("SHARED_BRAIN_SYNC_RETRIES", None)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def touch(self, age_s):
        f = sb.MEMBERS
        f.write_text("{}")
        t = __import__("time").time() - age_s
        os.utime(f, (t, t))

    def test_fresh_mismatch_is_syncing(self):
        self.touch(0)  # ctime is now
        self.assertEqual(sb.verify_settled()[1], "syncing")

    def test_old_mismatch_is_tampered(self):
        self.touch(0)
        sb.SYNC_GRACE_S = 0
        self.assertEqual(sb.verify_settled()[1], "tampered")

    def test_all_ok(self):
        self.fails["members.json"] = True
        self.assertEqual(sb.verify_settled()[1], "ok")

    def test_retry_catches_a_late_signature(self):
        calls = {"n": 0}
        def flaky():
            calls["n"] += 1
            return {"members.json": calls["n"] > 1, "roles.json": True, "areas.json": True}
        sb.verify_all = flaky
        sb.SYNC_RETRIES, sb.SYNC_RETRY_SLEEP_S = 3, 0
        self.touch(0)
        self.assertEqual(sb.verify_settled()[1], "ok")


if __name__ == "__main__":
    unittest.main(verbosity=2)
