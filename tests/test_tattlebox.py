import importlib.machinery
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.dont_write_bytecode = True


def load(name, path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, loader))
    loader.exec_module(module)
    return module


box = load("tattlebox", ROOT / "tattlebox")
proxy = load("proxy", ROOT / "box/proxy.py")


class ProxyRules(unittest.TestCase):
    def test_exact_and_wildcard_hosts(self):
        rules = ["api.example.com", "*.pkg.dev"]
        for host in ("api.example.com", "API.example.com.", "a.pkg.dev", "a.b.pkg.dev"):
            self.assertTrue(proxy.host_allowed(host, rules), host)
        for host in ("example.com", "xapi.example.com", "api.example.com.evil.net", "pkg.dev",
                     "evilpkg.dev", ""):
            self.assertFalse(proxy.host_allowed(host, rules), host)

    def test_private_addresses(self):
        for ip in ("127.0.0.1", "10.0.0.1", "192.168.1.1", "172.16.0.1", "169.254.169.254",
                   "100.64.0.1", "0.0.0.0", "::1", "fd00::1", "fe80::1", "::ffff:192.168.1.1",
                   "64:ff9b::c0a8:101", "224.0.0.1"):
            self.assertFalse(proxy.is_public(ip), ip)
        for ip in ("1.1.1.1", "2606:4700:4700::1111"):
            self.assertTrue(proxy.is_public(ip), ip)


class ServerName(unittest.TestCase):
    def hello(self, name):
        import ssl
        outgoing = ssl.MemoryBIO()
        tls = ssl.create_default_context().wrap_bio(ssl.MemoryBIO(), outgoing, server_hostname=name)
        with self.assertRaises(ssl.SSLWantReadError):
            tls.do_handshake()
        return outgoing.read()

    def test_reads_the_name(self):
        self.assertEqual(proxy.server_name(self.hello("api.example.com")[5:]), "api.example.com")

    def test_garbage(self):
        good = self.hello("api.example.com")[5:]
        for data in (b"", b"\x01", b"GET / HTTP/1.1", good[:60]):
            self.assertIsNone(proxy.server_name(data))


class Requests(unittest.TestCase):
    def parse(self, data):
        import asyncio
        opened = proxy.Opened.__new__(proxy.Opened)
        opened.buffer = bytearray()
        opened.hold(data)

        async def more():
            raise EOFError
        opened.more = more
        try:
            return asyncio.run(opened.request())
        finally:
            opened.release()

    HEAD = b"POST /v1/x?q=1 HTTP/1.1\r\nHost: api.anthropic.com\r\n"

    def test_plain_requests(self):
        import gzip
        raw = self.HEAD + b"Content-Length: 5\r\n\r\nhello"
        self.assertEqual(self.parse(raw), (raw, "POST", "/v1/x", b"hello"))
        raw = self.HEAD + b"Transfer-Encoding: chunked\r\n\r\n3\r\nhel\r\n2\r\nlo\r\n0\r\n\r\n"
        self.assertEqual(self.parse(raw), (raw, "POST", "/v1/x", b"hello"))
        packed = gzip.compress(b"hello")
        raw = self.HEAD + b"Content-Encoding: gzip\r\nContent-Length: %d\r\n\r\n" % len(packed) + packed
        self.assertEqual(self.parse(raw)[3], b"hello")
        self.assertEqual(proxy.Opened.held, 0)

    def test_ambiguous_requests_are_refused(self):
        for extra in (b"X: a\nContent-Length: 5\r\n", b"Content-Length : 5\r\n", b" Content-Length: 5\r\n",
                      b"\xa0Content-Length: 5\r\n", b"\x0bContent-Length: 5\r\n", b"Content-Length: +5\r\n",
                      b"Content-Length: 5\r\nContent-Length: 5\r\n", b"Upgrade: websocket\r\n",
                      b"Content-Length: 5\r\nTransfer-Encoding: chunked\r\n", b"Host: evil.com\r\n",
                      b"Content-Encoding: gzip\r\nContent-Encoding: identity\r\n", b"Content-Encoding: br\r\n"):
            with self.subTest(extra), self.assertRaises(ValueError):
                self.parse(self.HEAD + extra + b"\r\nhello")
        for size in (b"0x5", b"+5", b"0_5", b" 5 ", b"5;x"):
            with self.subTest(size), self.assertRaises(ValueError):
                self.parse(self.HEAD + b"Transfer-Encoding: chunked\r\n\r\n" + size + b"\r\nhello\r\n0\r\n\r\n")
        with self.assertRaises(ValueError):
            self.parse(b"POST /v1/x HTTP/1.1\r\nHost: other.com\r\n\r\n")


class Files(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.dir = Path(self.temp.name)

    def put(self, name, text="x"):
        path = self.dir / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def test_secrets(self):
        for name in (".env", "a/.env.local", "tls.key", ".env.example", "id_rsa.pub", "main.c"):
            self.put(name)
        self.assertEqual(box.find_secrets(self.dir), [".env", "a/.env.local", "tls.key"])
        self.assertEqual(box.find_secrets(self.dir, ["a/.env.local"]), [".env", "tls.key"])

    def test_changes(self):
        self.put("same"), self.put("edit"), self.put("gone")
        before = box.snapshot(self.dir)
        self.put("edit", "longer"), self.put("new")
        (self.dir / "gone").unlink()
        self.assertEqual(box.compare(before, box.snapshot(self.dir)),
                         {"added": ["new"], "changed": ["edit"], "deleted": ["gone"]})

    def test_git_symlink_is_refused(self):
        (self.dir / ".git").symlink_to("/")
        with self.assertRaises(SystemExit):
            box.copy_git(self.dir, self.dir)

    def test_git_settings_are_cleaned(self):
        self.put("config", '[core]\n\tbare = false\n\tsshCommand = evil\n[remote "o"]\n'
                 '\turl = https://me:p@ss@host/x.git\n[http]\n\textraheader = AUTH abc\n[include]\n\tpath = x\n')
        box.clean_config(self.dir / "config")
        self.assertEqual((self.dir / "config").read_text(),
                         '[core]\n\tbare = false\n[remote "o"]\n\turl = https://host/x.git\n')

    def test_sensitive_folders_are_refused(self):
        for folder in (Path.home(), Path("/"), Path.home() / ".ssh", Path.home() / ".config/app"):
            with self.assertRaises(SystemExit):
                box.check_folder(folder)

    def test_nested_repos(self):
        self.put(".git/config"), self.put("a/.git/config"), self.put("b/HEAD"), self.put("b/objects/x")
        self.assertEqual(box.nested_repos(self.dir), {"a", "b"})

    def test_tool_detection(self):
        self.put("hw/x.kicad_pro")
        self.assertEqual(box.detect_tools(self.dir), {"kicad"})

    def test_old_sessions(self):
        import os
        for name in ("20260101-old", "20260101-commits/out", "20261231-new"):
            (self.dir / name).mkdir(parents=True)
        self.put("20260101-commits/out/commits")
        for name in ("20260101-old", "20260101-commits"):
            os.utime(self.dir / name, (1, 1))
        self.addCleanup(setattr, box, "STATE", box.STATE)
        box.STATE = self.dir
        box.forget_old_sessions()
        self.assertEqual(sorted(p.name for p in self.dir.iterdir()), ["20260101-commits", "20261231-new"])

    def test_versions(self):
        good = (ROOT / "box/versions.json").read_text()
        self.assertIn("", box.read_versions(good)["base"])
        for old, new in (("ghcr.io/tonysingh7", "ghcr.io/evil"), ('"claude": "', '"claude": "$(x)'), ("sha256:", "")):
            with self.subTest(new), self.assertRaises(ValueError):
                box.read_versions(good.replace(old, new))

    def test_host_names(self):
        self.assertTrue(box.valid_host("files.pythonhosted.org"))
        for bad in ("localhost", "1.2.3.4", "a b.com", "x.com\x1b[2J", "?"):
            self.assertFalse(box.valid_host(bad), bad)

    def test_summary(self):
        entry = {"host": "a.com", "sent": 5, "received": 7}
        self.put("log", "\n".join(map(json.dumps, [entry, entry, {**entry, "host": "b.com",
                                                                  "blocked": "no"}])))
        rows = box.summarize(box.read_log(self.dir / "log")[0])
        self.assertEqual([(r["status"], r["host"], r["connections"], r["sent"]) for r in rows],
                         [("allowed", "a.com", 2, 10), ("blocked", "b.com", 1, 5)])

    def test_every_block_reason_is_kept(self):
        entry = {"host": "a.com", "sent": 0, "received": 0}
        self.put("log", "\n".join(json.dumps({**entry, "blocked": why}) for why in ("one", "two")))
        self.assertEqual({r["reason"] for r in box.summarize(box.read_log(self.dir / "log")[0])}, {"one", "two"})

    def test_secret_values(self):
        self.put(".env", "MODE=development\nID=abcd1234efgh5678ij\ndb_password=p4ss!wd&x\nURL=short\n"
                 "ANTHROPIC_MODEL=claude-sonnet-4-5-20250929\nNODE_OPTIONS=--max-old-space-size=4096\n"
                 'export API_KEY="correcthorsebattery"\n')
        self.assertEqual({v for _, v in box.secret_values(self.dir, [".env"])},
                         {"abcd1234efgh5678ij", "p4ss!wd&x", "correcthorsebattery"})

    def test_cut_short_record(self):
        self.put("log", '{"id": 1, "host": "a", "sent": 0}\n{"id": 1, "host": "a", "sent": 9}\n{"id": 2, "ho')
        self.assertEqual(box.read_log(self.dir / "log"), ([{"id": 1, "host": "a", "sent": 9}], False))
        self.put("log", '{"end": true}\n')
        self.assertEqual(box.read_log(self.dir / "log"), ([], True))

    def test_terminal_escapes_are_removed(self):
        self.assertEqual(box.clean_text("a\x1b[2Jb\n"), "a?[2Jb?")


if __name__ == "__main__":
    unittest.main()
