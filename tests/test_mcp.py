from __future__ import annotations

import asyncio
import concurrent.futures
import dataclasses
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from agent import URL, Patches, Worker
from ledger import Ledger, cost
from project import Scope, relative
from settings import FLASH, PRO, Policy, Refused, credential, sensitive

BASE = Path(__file__).resolve().parents[1]


class Fixture:
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.home = Path(t.name).resolve()
        self.root = self.home / "project"
        self.src = self.root / "src"
        self.src.mkdir(parents=True)
        self.main = self.src / "main.py"
        self.main.write_bytes(b"value = 1\n")
        self.cfg = self.home / "policy.toml"
        self.cfg.write_text(
            (BASE / "policy.example.toml").read_text("utf-8")
            + "\n[projects.demo]\nroot = '"
            + self.root.as_posix()
            + "'\nexclude = ['clients/', 'forbidden.py']\n",
            encoding="utf-8",
        )
        self.policy = Policy.load(self.cfg)
        self.ledger = Ledger(self.home / "usage.sqlite3")
        self.sent = []
        self.args = ("demo", ["src/main.py"], "请阅读并给出行号")

    def scope(self, *names, coding=False):
        return Scope(self.policy, "demo", list(names), coding)

    @staticmethod
    def result(answer="done", calls=None):
        msg = {"role": "assistant", "content": answer}
        if calls:
            msg.update(tool_calls=calls, reasoning_content="private-reasoning-placeholder")
        return {
            "choices": [{"message": msg, "finish_reason": "tool_calls" if calls else "stop"}],
            "usage": {
                "prompt_tokens": 1000,
                "completion_tokens": 100,
                "prompt_cache_hit_tokens": 100,
            },
        }

    @staticmethod
    def call(i, op, **args):
        return {
            "id": "call_" + str(i),
            "type": "function",
            "function": {"name": op, "arguments": json.dumps(args)},
        }

    def worker(self, *responses):
        def reply(req):
            self.assertEqual(str(req.url), URL)
            self.assertEqual(req.headers["Authorization"], "Bearer mock-key")
            self.assertEqual(req.method, "POST")
            self.assertNotIn(b"mock-key", req.content)
            self.assertNotIn(str(self.root), req.content.decode())
            self.sent.append(json.loads(req.content))
            r = responses[len(self.sent) - 1]
            if isinstance(r, Exception):
                raise r
            return r if isinstance(r, httpx.Response) else httpx.Response(200, json=r)

        return Worker(self.home, lambda: "mock-key", httpx.MockTransport(reply))


class Safety(Fixture, unittest.TestCase):
    def test_unconfigured_default_deny(self):
        p = Policy.load(BASE / "policy.example.toml")
        self.assertEqual(p.projects, {})
        with self.assertRaises(Refused):
            Scope(p, "demo", ["."], False)

    def test_bad_config_rejected(self):
        for s in (
            "",
            "[projects]",
            self.cfg.read_text("utf-8").replace("10.0", "-1.0"),
            self.cfg.read_text("utf-8").replace("exclude =", "typo ="),
        ):
            self.cfg.write_text(s, "utf-8")
            with self.assertRaises(Refused):
                Policy.load(self.cfg)

    def test_absolute_unc_ads_devices_hidden_escape(self):
        for n in (
            "",
            r"C:\temp\x.py",
            "//nas/site/test.py",
            r"..\escape.py",
            "a/../file.py",
            "/tmp/file.py",
            "a/./file.py",
            "secret.txt",
            "main.py:stream",
            "NUL.txt",
            "aux.py",
            "a./f.py",
            "x /f.py",
            ".env",
            "a/.git/config",
            ".ssh/id_rsa",
            "SRC~1/x.py",
            "test\0.py",
            "file\na.py",
            "a//test.py",
        ):
            with self.subTest(n=n), self.assertRaises(Refused):
                relative(n)

    def test_reject_or_skip_secrets_and_ignored(self):
        (self.root / ".gitignore").write_text("omit.py\n", encoding="utf-8")
        (self.src / ".gitignore").write_text("skip*.txt\n", encoding="utf-8")
        for d in ("clients", "node_modules", "private"):
            (self.src / d).mkdir()
            (self.src / d / "notes.py").write_text("blocked-data", encoding="utf-8")
        for name, data in {
            "skip_this.txt": b"blocked-data",
            "payload.txt": b"user_password = 'abc123'",
            "other.log": b"sk-" + b"t" * 26,
            "file.txt": b"hi\x00",
            ".env.local": b"blocked-data",
            "forbidden.py": b"blocked-data",
            "omit.py": b"blocked-data",
            "personal.txt": b"example@example.com",
            "cookie.txt": b"blocked-data",
            "test.pem": b"blocked-data",
            "secrets.py": b"blocked-data",
            "binary.py": b"\x80\x85",
            "file.json": b'{"api_key":"abcdefg"}',
            "huge.py": b"x" * 530000,
        }.items():
            (self.src / name).write_bytes(data)
            with self.subTest(name=name), self.assertRaises(Refused):
                self.scope("src/" + name)
        s = self.scope("src")
        self.assertEqual(list(s.source), ["src/main.py"])
        self.assertEqual(s.context()["contents"], {})
        self.assertGreater(s.blocked, 6)

    def test_windows_paths_and_unicode(self):
        (self.src / "测试.py").write_text("n = 10\n", encoding="utf-8")
        self.assertIn("src/测试.py", self.scope(r"src\测试.py").context()["contents"])

    def test_ignore_cannot_be_bypassed_by_capitalization(self):
        (self.src / "FORBIDDEN.PY").write_text("blocked-data", encoding="utf-8")
        (self.src / ".gitignore").write_text("MAIN.py\n", encoding="utf-8")
        for name in ("src/FORBIDDEN.PY", "src/main.py"):
            with self.assertRaises(Refused):
                self.scope(name)

    def test_sensitive_content_beyond_requested_lines_not_sent(self):
        (self.src / "more.py").write_text(
            "x=1\n" * 4000 + "secret = 'blocked-data'", encoding="utf-8"
        )
        s = self.scope("src")
        self.assertNotIn("src/more.py", s.context()["files"])

    def test_new_file_needs_explicit_authorization_and_existing_parent(self):
        s = self.scope("src", coding=True)
        with self.assertRaises(Refused):
            s.operate("stage_edit", dict(path="src/test.py", before="", after="test()"))
        with self.assertRaises(Refused):
            self.scope("src/missing/test.py", coding=True)
        n = self.scope("src/test.py", coding=True)
        n.operate("stage_edit", dict(path="src/test.py", before="", after="test()"))
        self.assertFalse((self.src / "test.py").exists())
        self.assertIn("+test()", n.patch())

    def test_hard_link(self):
        target = self.home / "outside.py"
        target.write_text("outside", encoding="utf-8")
        os.link(target, self.src / "linked.py")
        with self.assertRaises(Refused):
            self.scope("src/linked.py")
        self.assertNotIn("src/linked.py", self.scope("src").source)

    def test_symlink_or_junction(self):
        outside = self.home / "outside"
        outside.mkdir()
        (outside / "test.py").write_text("outside", encoding="utf-8")
        link = self.src / "nested"
        if os.name == "nt":
            import _winapi

            _winapi.CreateJunction(str(outside), str(link))
        else:
            link.symlink_to(outside, target_is_directory=True)
        with self.assertRaises(Refused):
            self.scope("src/nested/test.py")
        self.assertNotIn("src/nested/test.py", self.scope("src").source)

    def test_sensitive_strings(self):
        for value in [
            "-----BEGIN " + "RSA PRIVATE KEY-----",
            "Authorization: Bearer abcdefghijk",
            "password=123",
            "mysql://alice:passwd@dbhost",
            "ghp_" + "a" * 30,
            "key sk-" + "b" * 26,
            "张三 13800000000",
            "contact: hello@mail.net",
            "auth_token = 'abcd'",
            "ClientSecret: xyz123",
            "x?token=asdsf",
        ]:
            with self.subTest(value=value[:4]):
                self.assertTrue(sensitive(value))

    def test_scope_does_not_expand(self):
        (self.src / "also.py").write_text("other", encoding="utf-8")
        s = self.scope("src/main.py")
        with self.assertRaises(Refused):
            s.operate("read_lines", {"path": "src/also.py"})
        with self.assertRaises(Refused):
            s.operate("stage_edit", {"path": "src/main.py", "before": "1", "after": "2"})
        self.assertEqual(s.operate("find_text", {"text": "value"})["hits"][0][1], 1)

    def test_snapshot_bounds(self):
        (self.src / "b.py").write_bytes(b"x" * 3000)
        for p in (
            dataclasses.replace(self.policy, files=1),
            dataclasses.replace(self.policy, total_bytes=2048),
        ):
            with self.assertRaises(Refused):
                Scope(p, "demo", ["src"], False)

    def test_credential_read_is_lazy_and_scoped(self):
        key = "sk-" + "z" * 24
        with patch(
            "win32cred.CredRead", return_value={"CredentialBlob": key.encode("utf-16-le")}
        ) as read:
            w = Worker(self.home)
            w.usage()
            read.assert_not_called()
            self.assertEqual(credential(), key)
            read.assert_called_once()
        with patch("win32cred.CredRead", side_effect=Exception("sensitive-error")):
            with self.assertRaises(Refused) as e:
                credential()
            self.assertNotIn("sensitive-error", str(e.exception))

    def test_real_git_patch_crlf_and_new_file(self):
        self.main.write_bytes(b"value = 1\r\nx = 2\r\n")
        s = self.scope("src/main.py", "src/new file.py", coding=True)
        s.context()
        s.operate("stage_edit", dict(path="src/main.py", before="value = 1\n", after="value = 3\n"))
        s.operate("stage_edit", dict(path="src/new file.py", before="", after="result = 3"))
        diff = s.patch()
        self.assertIn("+value = 3\r\n", diff)
        self.assertIn("/dev/null", diff)
        self.assertFalse((self.src / "new file.py").exists())
        p = subprocess.run(
            ["git", "-c", "core.autocrlf=false", "apply", "--check", "--no-index", "-"],
            input=diff.encode(),
            cwd=self.root,
            capture_output=True,
        )
        self.assertEqual(p.returncode, 0, p.stderr)

    def test_unique_match_and_sensitive_diff(self):
        s = self.scope("src/main.py", coding=True)
        s.context()
        for before, after in [
            ("x", "y"),
            ("", "insertion"),
            ("value", "password"),
            ("value", "sk-" + "c" * 24),
        ]:
            with self.assertRaises(Refused):
                s.operate("stage_edit", dict(path="src/main.py", before=before, after=after))
        self.assertEqual(s.patch(), "")

    def test_patch_pagination_and_expiry(self):
        p = Patches()
        text = "a" * 8000
        a = p.offer(text)
        ref = a["patch_id"]
        self.assertEqual("".join(p.page(ref, n)["text"] for n in range(1, a["pages"] + 1)), text)
        with self.assertRaises(Refused):
            p.page(ref, 10)
        with patch("agent.time.monotonic", return_value=10**12):
            with self.assertRaises(Refused):
                p.page(ref, 1)


class Billing(Fixture, unittest.TestCase):
    def test_math_and_ledger(self):
        self.assertEqual(cost(self.policy, FLASH, 1_000_000, 1_000_000, 0), 40000)
        self.assertEqual(cost(self.policy, PRO, 0, 0, 1000000), 27000000)
        self.assertEqual(cost(self.policy, PRO, 1000000, 1000000, 0), 300000)
        with patch("ledger.day", return_value="2026-11-01"):
            rid = self.ledger.reserve(self.policy, "a", PRO, 1000, 2000)
            self.ledger.settle(self.policy, rid, PRO, dict(prompt_tokens=100, completion_tokens=10))
            with self.assertRaises(Refused):
                self.ledger.settle(
                    self.policy, rid, PRO, dict(prompt_tokens=100, completion_tokens=10)
                )
        with patch("ledger.day", return_value="2026-11-02"):
            r = self.ledger.stats(self.policy)
            self.assertEqual(r["today"], {})
            self.assertEqual(r["all_time"][PRO]["estimate_cny"], "0.001170")

    def test_atomic_parallel_reservation(self):
        p = dataclasses.replace(self.policy, daily=20000)

        def attempt(n):
            try:
                Ledger(self.ledger.path).reserve(p, str(n), FLASH, 1000, 800)
                return 1
            except Refused:
                return 0

        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            self.assertEqual(sum(pool.map(attempt, range(12))), 1)

    def test_per_job_cap(self):
        p = dataclasses.replace(self.policy, task=20000)
        self.ledger.reserve(p, "j", FLASH, 1000, 800)
        with self.assertRaises(Refused):
            self.ledger.reserve(p, "j", FLASH, 1000, 800)
        self.ledger.reserve(p, "new", FLASH, 1000, 800)


class Network(Fixture, unittest.IsolatedAsyncioTestCase):
    async def test_preview_and_empty_stats_are_local_and_read_only(self):
        w = self.worker()
        with patch.object(w, "key_source", side_effect=AssertionError("no key")):
            self.assertEqual(w.usage()["today"], {})
            p = await w.preview(*self.args, "flash")
            self.assertFalse(p["sent"])
            self.assertNotIn("value = 1", str(p))
            self.assertEqual(p["eligible_files"], 1)
            self.assertEqual(p["inline_files"], 1)
            self.assertGreater(float(p["first_reservation_cny"]), 0)
        self.assertFalse(self.ledger.path.exists())
        self.assertFalse(self.sent)

    async def test_preview_matches_billed_reservation(self):
        w = self.worker(httpx.ReadTimeout("mock"))
        p = await w.preview(*self.args, "patch")
        with self.assertRaises(Refused):
            await w.run(PRO, *self.args, coding=True)
        self.assertEqual(p["first_reservation_cny"], w.usage()["today"][PRO]["held_cny"])

    async def test_cache_identical_scope_and_refresh(self):
        w = self.worker(self.result("first"), self.result("second"))
        self.assertFalse((await w.run(FLASH, *self.args))["cached"])
        self.assertTrue((await w.preview(*self.args, "flash"))["cache_hit"])
        hit = await w.run(FLASH, *self.args)
        self.assertTrue(hit["cached"])
        self.assertEqual(hit["usage"][FLASH]["calls"], 0)
        self.assertEqual(len(self.sent), 1)
        self.assertEqual((await w.run(FLASH, *self.args, refresh=True))["summary"], "second")
        self.assertEqual(len(self.sent), 2)
        self.assertEqual(w.usage()["today"][FLASH]["calls"], 2)

    async def test_miss_after_same_size_file_change_or_task_change(self):
        w = self.worker(self.result("a"), self.result("b"), self.result("c"))
        await w.run(FLASH, *self.args)
        self.main.write_bytes(b"value = 2\n")
        self.assertFalse((await w.preview(*self.args, "flash"))["cache_hit"])
        self.assertEqual((await w.run(FLASH, *self.args))["summary"], "b")
        self.assertEqual((await w.run(FLASH, "demo", ["src/main.py"], "new"))["summary"], "c")

    async def test_cache_respects_scope_and_expiry(self):
        w = self.worker(self.result("one"), self.result("two"))
        await w.run(FLASH, *self.args)
        with patch("agent.time.monotonic", return_value=10**12):
            self.assertIsNone(w.cache.get(next(iter(w.cache.items))))
        await w.run(FLASH, *self.args)
        (self.src / ".gitignore").write_text("main.py\n", encoding="utf-8")
        with self.assertRaises(Refused):
            await w.run(FLASH, *self.args)
        self.assertEqual(len(self.sent), 2)

    async def test_zero_disables_cache_and_patch_never_cached(self):
        self.cfg.write_text(
            self.cfg.read_text("utf-8").replace("cache_seconds = 300", "cache_seconds = 0"),
            encoding="utf-8",
        )
        w = self.worker(*[self.result() for _ in range(4)])
        for _ in range(2):
            await w.run(FLASH, *self.args)
        self.cfg.write_text(
            self.cfg.read_text("utf-8").replace("cache_seconds = 0", "cache_seconds = 300"),
            encoding="utf-8",
        )
        for _ in range(2):
            await w.run(PRO, *self.args, coding=True)
        self.assertEqual(len(self.sent), 4)
        self.assertFalse(w.cache.items)

    async def test_revocation_during_call_stops_second_request(self):
        def response(request):
            self.sent.append(1)
            self.cfg.write_text((BASE / "policy.example.toml").read_text("utf-8"), encoding="utf-8")
            return httpx.Response(
                200, json=self.result(None, [self.call(1, "find_text", text="value")])
            )

        w = Worker(self.home, lambda: "mock-key", httpx.MockTransport(response))
        with self.assertRaisesRegex(Refused, "变更"):
            await w.run(FLASH, *self.args)
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(w.usage()["today"][FLASH]["calls"], 1)
        self.assertEqual(w.usage()["projects"], [])

    async def test_patch_rejected_if_baseline_changes_during_request(self):
        def reply(req):
            self.sent.append(1)
            if len(self.sent) == 1:
                data = self.result(
                    None, [self.call(1, "stage_edit", path="src/main.py", before="1", after="2")]
                )
            else:
                self.main.write_bytes(b"value = 4\n")
                data = self.result()
            return httpx.Response(200, json=data)

        w = Worker(self.home, lambda: "mock-key", httpx.MockTransport(reply))
        with self.assertRaisesRegex(Refused, "过期"):
            await w.run(PRO, *self.args, coding=True)
        self.assertFalse(w.patches.items)
        self.assertEqual(self.main.read_bytes(), b"value = 4\n")

    async def test_large_patch_invalidated_after_revocation(self):
        w = self.worker(
            self.result(
                None, [self.call(1, "stage_edit", path="src/main.py", before="1", after="x" * 4000)]
            ),
            self.result(),
        )
        proposal = (await w.run(PRO, *self.args, coding=True))["proposal"]
        ref = proposal["patch_id"]
        self.assertTrue((await w.patch_page(ref, 1))["more"])
        self.cfg.write_text((BASE / "policy.example.toml").read_text("utf-8"), encoding="utf-8")
        with self.assertRaises(Refused):
            await w.patch_page(ref, 2)
        self.assertNotIn(ref, w.patches.items)

    async def test_cache_rejected_after_revocation(self):
        w = self.worker(self.result("summary"))
        await w.run(FLASH, *self.args)
        self.cfg.write_text((BASE / "policy.example.toml").read_text("utf-8"), encoding="utf-8")
        with self.assertRaises(Refused):
            await w.run(FLASH, *self.args)
        self.assertFalse(w.cache.items)
        self.assertEqual(len(self.sent), 1)

    async def test_reserved_names_filtered_even_without_key_content(self):
        w = self.worker()
        for filename in ("api.txt", "policy.toml", "usage.sqlite3.txt"):
            (self.src / filename).write_text("ordinary text", encoding="utf-8")
            with self.assertRaises(Refused):
                await w.run(FLASH, "demo", ["src/" + filename], "read")
        self.assertFalse(self.sent)

    async def test_local_preview_denies_unauthorized_and_unsafe_inputs(self):
        w = self.worker()
        for args in [
            ("unknown", ["."], "task"),
            ("demo", ["../x.py"], "task"),
            ("demo", ["src/main.py"], "password=unsafe"),
        ]:
            with self.assertRaises(Refused):
                await w.preview(*args, "flash")
        self.assertFalse(self.sent)

    async def test_flash_summary_budget_and_privacy(self):
        w = self.worker(self.result("short " + "x" * 2600))
        result = await w.run(FLASH, *self.args)
        self.assertLess(len(result["summary"]), 1530)
        self.assertEqual(result["usage"][FLASH]["estimate_cny"], "0.002604")
        self.assertEqual(self.sent[0]["model"], FLASH)
        self.assertIn("value = 1", self.sent[0]["messages"][1]["content"])
        self.assertEqual(self.sent[0]["reasoning_effort"], "low")
        self.assertNotIn("stage_edit", str(self.sent))
        self.assertNotIn(b"value = 1", self.ledger.path.read_bytes())
        self.assertNotIn(b"mock-key", self.ledger.path.read_bytes())

    async def test_pro_analysis_no_write(self):
        w = self.worker(self.result())
        result = await w.run(PRO, *self.args)
        self.assertNotIn("proposal", result)
        self.assertNotIn("stage_edit", str(self.sent))
        self.assertEqual(self.sent[0]["model"], PRO)

    async def test_multi_step_read_edit_create_and_review(self):
        path = "src/main.py"
        w = self.worker(
            self.result(None, [self.call(1, "read_lines", path=path, start=1, count=99)]),
            self.result(
                None,
                [
                    self.call(2, "stage_edit", path=path, before="value = 1", after="value = 2"),
                    self.call(3, "stage_edit", path="new.py", before="", after="x = 3\n"),
                ],
            ),
            self.result("结果 src/main.py:1"),
        )
        result = await w.run(PRO, "demo", ["src", "new.py"], "改写代码", True)
        self.assertNotIn("value = 1", str(self.sent[0]))
        self.assertIn("value = 1", self.sent[1]["messages"][-1]["content"])
        self.assertIn("private-reasoning-placeholder", str(self.sent[1]))
        self.assertNotIn("private-reasoning-placeholder", str(result))
        self.assertIn("+value = 2", result["proposal"]["diff"])
        self.assertIn("+x = 3", result["proposal"]["diff"])
        self.assertFalse(result["applied"])
        self.assertEqual(self.main.read_bytes(), b"value = 1\n")
        self.assertFalse((self.root / "new.py").exists())

    async def test_no_send_for_bad_task_policy_and_secret(self):
        w = self.worker()
        for args in [
            ("other", ["."], "task"),
            ("demo", ["../x.py"], "task"),
            ("demo", ["src/main.py"], "password=secret"),
        ]:
            with self.assertRaises(Refused):
                await w.run(FLASH, *args)
        self.main.write_text("api_key = 'blocked-data'\n", encoding="utf-8")
        with self.assertRaises(Refused):
            await w.run(FLASH, *self.args)
        self.assertEqual(self.sent, [])

    async def test_no_send_on_budget_exhaustion(self):
        self.cfg.write_text(self.cfg.read_text("utf-8").replace("3.0", "0.001"), encoding="utf-8")
        with self.assertRaises(Refused):
            await self.worker().run(FLASH, *self.args)
        self.assertFalse(self.sent)

    async def test_missing_credential_never_requests(self):
        w = self.worker()
        w.key_source = credential
        with patch("win32cred.CredRead", side_effect=OSError("no-key")), self.assertRaises(Refused):
            await w.run(FLASH, *self.args)
        self.assertEqual(self.sent, [])

    async def test_disallowed_file_data_never_appears_on_wire(self):
        (self.src / "log.txt").write_text("blocked-data\npassword=abcdef", encoding="utf-8")
        (self.src / "forbidden.py").write_text("blocked-data", encoding="utf-8")
        w = self.worker(
            self.result(None, [self.call(1, "find_text", text="value")]), self.result("answer")
        )
        await w.run(FLASH, "demo", ["src"], "查找赋值")
        self.assertEqual(len(self.sent), 2)
        self.assertNotIn("blocked-data", str(self.sent))
        self.assertNotIn("log.txt", str(self.sent))
        self.assertNotIn("forbidden.py", str(self.sent))

    async def test_turn_cap(self):
        w = self.worker(
            *[self.result(None, [self.call(i, "find_text", text="value")]) for i in range(4)]
        )
        with self.assertRaises(Refused):
            await w.run(FLASH, *self.args)
        self.assertEqual(len(self.sent), 4)
        self.assertNotIn("tools", self.sent[-1])

    async def test_excess_usage_stops_followup(self):
        r = self.result(None, [self.call(1, "find_text", text="value")])
        r["usage"]["completion_tokens"] = 100000
        w = self.worker(r)
        with self.assertRaises(Refused):
            await w.run(FLASH, *self.args)
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(w.usage()["today"][FLASH]["output_tokens"], 100000)

    async def test_no_real_key_if_unauthorized(self):
        with patch("win32cred.CredRead") as read:
            with self.assertRaises(Refused):
                await Worker(self.home, transport=httpx.MockTransport(lambda r: None)).run(
                    FLASH, "unknown", ["."], "read"
                )
            read.assert_not_called()

    async def test_requests_do_not_follow_redirects_or_retry(self):
        for status in (301, 307, 400, 401, 402, 403, 422, 429, 500):
            self.sent = []
            w = self.worker(
                httpx.Response(
                    status,
                    headers={"Location": "https://invalid.invalid/"},
                    text="confidential-upstream",
                )
            )
            with self.assertRaises(Refused) as e:
                await w.run(FLASH, *self.args)
            self.assertNotIn("confidential-upstream", str(e.exception))
            self.assertEqual(len(self.sent), 1)
        stats = w.usage()["today"][FLASH]
        self.assertEqual(stats["pending"], 3)
        self.assertEqual(stats["rejected"], 6)

    async def test_ambiguity_holds_budget(self):
        for r in (
            httpx.ReadTimeout("mock-key"),
            httpx.Response(200, text="not-json"),
            {},
            {"usage": {"prompt_tokens": -1}},
            httpx.Response(200, content=b"x" * 1_200_010),
        ):
            self.sent = []
            with self.assertRaises(Refused) as err:
                await self.worker(r).run(FLASH, *self.args)
            self.assertNotIn("mock-key", str(err.exception))
        self.assertEqual(self.ledger.stats(self.policy)["today"][FLASH]["pending"], 5)

    async def test_untrusted_model_cannot_expand_scope_or_run_shell(self):
        (self.root / "other.py").write_text("blocked-data", encoding="utf-8")
        w = self.worker(
            self.result(None, [self.call(1, "read_lines", path="other.py", start=1, count=1)]),
            self.result(None, [self.call(2, "shell", command="echo blocked")]),
        )
        with self.assertRaises(Refused):
            await w.run(PRO, *self.args, coding=True)
        self.assertNotIn("blocked-data", str(self.sent))
        self.assertEqual(len(self.sent), 2)

    async def test_output_guard(self):
        with self.assertRaises(Refused):
            await self.worker(self.result("password=abc123")).run(PRO, *self.args, coding=True)

    async def test_truncated_edits_not_delivered(self):
        r = self.result("content")
        r["choices"][0]["finish_reason"] = "length"
        with self.assertRaises(Refused):
            await self.worker(r).run(PRO, *self.args, coding=True)

    async def test_concurrent_tasks(self):
        w = self.worker(self.result())
        out = await asyncio.gather(
            w.run(FLASH, *self.args), w.run(FLASH, *self.args), return_exceptions=True
        )
        self.assertEqual(sum(isinstance(v, Refused) for v in out), 1)
        self.assertEqual(len(self.sent), 1)


class Stdio(Fixture, unittest.IsolatedAsyncioTestCase):
    async def test_real_stdio_against_mock(self):
        params = StdioServerParameters(
            command=sys.executable,
            args=["-I", "-B", "-X", "utf8", str(BASE / "tests" / "fake_stdio.py"), str(self.home)],
            cwd=str(self.home),
        )
        async with stdio_client(params) as (rx, tx), ClientSession(rx, tx) as client:
            init = await client.initialize()
            self.assertIn("ChatGPT", init.instructions)
            self.assertEqual(
                {t.name for t in (await client.list_tools()).tools},
                {"flash_analyze", "pro_task", "usage", "patch_page", "preview"},
            )

            async def invoke(name, **kwargs):
                r = await client.call_tool(name, kwargs)
                self.assertFalse(r.isError, r.content)
                return json.loads(r.content[0].text)

            self.assertEqual((await invoke("usage"))["projects"], ["demo"])
            kwargs = dict(project="demo", paths=["src/main.py"], task="批量分析")
            pre = await invoke("preview", **kwargs)
            self.assertFalse(pre["sent"])
            self.assertEqual(pre["inline_files"], 1)
            a = await invoke("flash_analyze", **kwargs)
            self.assertIn("src/main.py:1", a["summary"])
            self.assertTrue((await invoke("flash_analyze", **kwargs))["cached"])
            b = await invoke("pro_task", **kwargs)
            self.assertIn("+value = 2", b["proposal"]["diff"])
            self.assertNotIn("test-private-note", str(b))
            self.assertIn("error", await invoke("patch_page", patch_id="unknown", page=1))
            self.assertEqual((await invoke("usage"))["today"][PRO]["calls"], 2)
        self.assertEqual(self.main.read_bytes(), b"value = 1\n")


if __name__ == "__main__":
    unittest.main(verbosity=2)
