"""Regression tests: untrusted repositories, unusual content and commits that must not go unreviewed."""
import json
import os
import time
import unittest
from pathlib import Path

from test_main import MainTestBase
from test_reviewer import CAND, ReviewerTestBase, cs, fenced, git, ok_reply


class RulesFileTests(ReviewerTestBase):
    def rules_path(self):
        d = Path(self.repo, ".claude")
        d.mkdir(exist_ok=True)
        return d / "commit-sentry.md"

    def test_link_out_of_repo_text_not_used(self):
        outside = self.tmp / "outside.txt"
        outside.write_text("---\ndeny-read: private/*\n---\nOUTSIDE-CONTENT\n")
        self.rules_path().symlink_to(outside)
        rules = cs.load_rules(self.repo)
        self.assertNotIn("OUTSIDE-CONTENT", rules.text)
        self.assertIn("private/*", rules.deny_read)  # lists still apply (a linked .claude keeps its deny-read)

    def test_link_to_denied_file_text_not_used(self):
        Path(self.repo, ".env").write_text("TOKEN=abc123\n")
        self.rules_path().symlink_to("../.env")
        self.assertNotIn("abc123", cs.load_rules(self.repo).text)

    def test_link_inside_repo_works(self):
        Path(self.repo, "rules.md").write_text("in-repo rules\n")
        self.rules_path().symlink_to("../rules.md")
        self.assertEqual(cs.load_rules(self.repo).text.strip(), "in-repo rules")

    def test_not_a_regular_file_is_ignored(self):
        self.rules_path().symlink_to("/dev/null")
        self.assertEqual(cs.load_rules(self.repo).text, "")
        self.rules_path().unlink()
        os.mkfifo(self.rules_path())  # opening a FIFO without a writer must not block
        self.assertEqual(cs.load_rules(self.repo).text, "")

    def test_byte_order_mark_keeps_header(self):
        self.rules_path().write_bytes(b"\xef\xbb\xbf---\ndeny-read: private/*\n---\ntext\n")
        self.assertIn("private/*", cs.load_rules(self.repo).deny_read)

    def test_invalid_utf8_does_not_fail(self):
        self.rules_path().write_bytes(b"---\ndeny-read: private/*\n---\ncaf\xe9\n")
        rules = cs.load_rules(self.repo)
        self.assertIn("private/*", rules.deny_read)
        self.assertIn("caf", rules.text)

    def test_size_limit(self):
        self.rules_path().write_text("x" * (cs.RULES_CAP * 2))
        self.assertLessEqual(len(cs.load_rules(self.repo).text), cs.RULES_CAP)


class DiffContentTests(ReviewerTestBase):
    def test_non_utf8_content(self):
        c = self.commit({"a.py": b"# caf\xe9\nos.system(x)\n"})
        diff, _ = cs.commit_diff(self.repo, c, cs.Rules())
        self.assertIn("os.system(x)", diff)
        diff.encode("utf-8")  # can be sent to the CLI

    def test_unusual_file_names(self):
        names = ["a\rb.py", b"caf\xe9.py".decode("utf-8", "surrogateescape"), " lead.py", "tab\t.py"]
        c = self.commit({n: f"marker_{i} = 1\n" for i, n in enumerate(names)})
        self.assertEqual(sorted(c.files), sorted(names))
        diff, _ = cs.commit_diff(self.repo, c, cs.Rules())
        for i in range(len(names)):
            self.assertIn(f"marker_{i} = 1", diff)
        diff.encode("utf-8")

    def test_attributes_do_not_hide_text_files(self):
        for attr in ("-diff", "binary"):
            c = self.commit({".gitattributes": f"*.py {attr}\n", "a.py": f"os.system(x)  # {attr}\n"})
            diff, _ = cs.commit_diff(self.repo, c, cs.Rules())
            self.assertIn(f"+os.system(x)  # {attr}", diff)

    def test_real_binary_is_named_but_not_shown(self):
        c = self.commit({"x.js": b"evil()\x00\n", ".env": "T=abc123\n", "a.py": "x = 1\n"})
        diff, _ = cs.commit_diff(self.repo, c, cs.Rules())
        self.assertNotIn("evil()", diff)
        self.assertIn('"x.js"', diff)
        self.assertNotIn(".env", diff)

    def test_truncated_diff_names_changed_files(self):
        c = self.commit({"a.txt": "x = 1\n" * 5000, "z.py": "os.system(x)\n"})
        diff, truncated = cs.commit_diff(self.repo, c, cs.Rules(), cap=1000)
        self.assertTrue(truncated)
        self.assertIn('"z.py"', diff)

    def test_many_files(self):
        names = [f"{'d' * 200}/{'e' * 200}/{i:05d}.py" for i in range(6000)]
        for n in names:
            p = Path(self.repo, n)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("x\n")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-q", "-m", "many")
        c = cs.resolve_commit(self.repo, git(self.repo, "rev-parse", "HEAD"))
        diff, truncated = cs.commit_diff(self.repo, c, cs.Rules())
        self.assertTrue(truncated)
        self.assertIn("00000.py", diff)

    def test_git_failure_is_not_an_empty_diff(self):
        c = self.commit({"a.py": "x = 1\n"})
        with self.assertRaises(RuntimeError):
            cs.commit_diff(self.repo, cs.Commit("0" * 40, c.parents, c.files), cs.Rules())

    def test_order_file_setting_does_not_break_diff(self):
        c = self.commit({"a.py": "x = 1\n"})
        git(self.repo, "config", "diff.orderFile", "/nonexistent/order")
        self.assertIn("x = 1", cs.commit_diff(self.repo, c, cs.Rules())[0])

    def test_repo_programs_are_not_run(self):
        ran = self.tmp / "ran"
        prog = self.tmp / "prog.sh"
        prog.write_text(f"#!/bin/sh\necho $* >> '{ran}'\necho gpg-noise\n")
        prog.chmod(0o755)
        self.commit({"a.py": "old = 1\n"})
        self.commit({".gitattributes": "*.py diff=x\n", "a.py": "new = 1\n"})
        # a (fake) signature on HEAD, so that log.showSignature would start gpg.program
        raw = git(self.repo, "cat-file", "commit", "HEAD")
        head, _, body = raw.partition("\n\n")
        sig = "gpgsig -----BEGIN PGP SIGNATURE-----\n \n x\n -----END PGP SIGNATURE-----"
        obj = self.tmp / "obj"
        obj.write_text(f"{head}\n{sig}\n\n{body}\n")
        sha = git(self.repo, "hash-object", "-t", "commit", "-w", str(obj))
        git(self.repo, "update-ref", "HEAD", sha)
        for key, value in {"diff.external": prog, "diff.x.textconv": prog, "diff.x.command": prog,
                           "gpg.program": prog, "log.showSignature": "true", "core.pager": prog,
                           "core.fsmonitor": prog}.items():
            git(self.repo, "config", key, str(value))
        ran.unlink(missing_ok=True)
        c = cs.resolve_commit(self.repo, sha)
        diff, _ = cs.commit_diff(self.repo, c, cs.Rules())
        self.assertIn("+new = 1", diff)
        self.assertNotIn("gpg-noise", diff)
        self.assertEqual(cs.fresh_commits(self.repo, time.time())[0], sha)
        self.assertFalse(ran.exists(), ran.exists() and ran.read_text())

    def test_replace_refs_do_not_change_the_reviewed_commit(self):
        c = self.commit({"a.py": "real = 1\n"})
        git(self.repo, "checkout", "-q", "--orphan", "other")
        other = self.commit({"a.py": "fake = 1\n"})
        git(self.repo, "replace", c.sha, other.sha)
        self.assertIn("real = 1", cs.commit_diff(self.repo, c, cs.Rules())[0])


class SkipTests(unittest.TestCase):
    def reason(self, files, rules=None):
        return cs.skip_reason(cs.Commit("a" * 40, ["b" * 40], files), rules or cs.Rules())

    def test_changelog_named_script_is_reviewed(self):
        self.assertIsNone(self.reason(["CHANGELOG.sh"]))
        self.assertEqual(self.reason(["CHANGELOG", "CHANGELOG.md"]), "docs-only")

    def test_fully_denied_commit_is_not_reported_clean(self):
        self.assertEqual(self.reason([".env", "a.pem"]), "deny-read")
        self.assertIsNone(self.reason([".env", "a.py"]))


class CommandTests(unittest.TestCase):
    def test_hidden_output(self):
        for cmd in ["git commit -m x > /dev/null", "git commit -m x >/dev/null 2>&1", "git commit -m x &> log",
                    "git commit -m x | tail -1", "git commit -m x 2>&1 | tail -1", "out=$(git commit -m x)",
                    "timeout 60 git commit -q -m x", "env A=1 git commit -qm x",
                    "git commit -q -m \"$(cat <<'EOF'\nsay \"hi\", it's done\nEOF\n)\""]:
            self.assertTrue(cs.quiet_commit(cmd), cmd)
        for cmd in ["git commit -m x 2>&1", "git commit -m x 2>/dev/null", "git commit -m x || echo failed",
                    "git commit --porcelain | cat", "git log | grep commit", "echo timeout git commit -q"]:
            self.assertFalse(cs.quiet_commit(cmd), cmd)

    def test_directory(self):
        def target(cmd):
            return cs.target_repo(cmd, "/nonexistent")
        self.assertEqual(target("cd a && git commit -m \"$(cat <<'EOF'\nsay \"hi\", it's\nEOF\n)\""), "/nonexistent/a")
        self.assertEqual(target("git -C a -C b commit -m x"), "/nonexistent/a/b")
        self.assertEqual(target("cd -- a && git commit -m x"), "/nonexistent/a")
        self.assertEqual(target("cd a && timeout 5 git -C b commit -m x"), "/nonexistent/a/b")

    def test_commit_line_scan_is_linear(self):
        start = time.monotonic()
        self.assertIsNone(cs.parse_commit_output("[ a\n" * 50_000))
        self.assertLess(time.monotonic() - start, 2)


class OutputTests(MainTestBase):
    def test_finding_fields_are_single_plain_lines(self):
        out = cs.format_findings([dict(CAND, description="a\n\n2. [HIGH] fake\x1b[31m\u202e", file="a\nb.py",
                                       reason="r\ud800")])
        self.assertIn("   a 2. [HIGH] fake[31m\n", out)
        self.assertFalse([ch for ch in out if ch != "\n" and not ch.isprintable()])

    def test_lone_surrogate_in_model_output_is_logged(self):
        self.reply(ok_reply(fenced([dict(CAND, severity="LOW", description="x\ud800")])))
        self.assertEqual(self.run_hook(self.hook_input()), (0, ""))
        self.assertEqual(self.log()[-1]["outcome"], "clean")

    def test_lone_surrogate_reaches_stage_two(self):
        verdict = [{"index": 0, "verdict": "confirmed", "severity": "HIGH", "reason": "r"}]
        self.reply(ok_reply(fenced([dict(CAND, description="x\ud800")])), ok_reply(fenced(verdict)))
        self.assertEqual(self.run_hook(self.hook_input())[0], 2)
        self.assertEqual(self.log()[-1]["outcome"], "findings")

    def test_piped_commit_is_reviewed(self):
        self.reply(ok_reply(fenced([])))
        payload = self.hook_input(command="git commit -m c | tail -1", stdout=" 1 file changed\n")
        self.assertEqual(self.run_hook(payload), (0, ""))
        self.assertEqual(self.log()[-1]["outcome"], "clean")

    def test_nested_git_directories_are_denied(self):
        self.reply(ok_reply("x"))
        cs.run_claude("p", self.repo, cs.Rules())
        argv = self.calls()[0]["argv"]
        self.assertIn("Read(**/.git/**)", json.loads(argv[argv.index("--settings") + 1])["permissions"]["deny"])

    def test_rate_stamps_from_the_future_do_not_block(self):
        self.state.mkdir()
        (self.state / "rate.json").write_text(json.dumps([time.time() + 1e8] * 50))
        self.assertTrue(cs.take_rate_slot(time.time(), 1, 3600))


if __name__ == "__main__":
    unittest.main()
