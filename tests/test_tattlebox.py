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
            box.git_mounts(self.dir, False)

    def test_summary(self):
        entry = {"host": "a.com", "sent": 5, "received": 7}
        self.put("log", "\n".join(map(json.dumps, [entry, entry, {**entry, "host": "b.com",
                                                                  "blocked": "no"}])))
        rows = box.summarize(self.dir / "log")
        self.assertEqual([(r["status"], r["host"], r["connections"], r["sent"]) for r in rows],
                         [("allowed", "a.com", 2, 10), ("blocked", "b.com", 1, 5)])

    def test_terminal_escapes_are_removed(self):
        self.assertEqual(box.clean_text("a\x1b[2Jb\n"), "a?[2Jb?")


if __name__ == "__main__":
    unittest.main()
