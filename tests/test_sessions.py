"""Runs real sessions and checks that nobody's work is lost. Needs Podman."""
import concurrent.futures
import os
import signal
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

TOOL = Path(__file__).resolve().parent.parent / "tattlebox"
ENV = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
       "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com"}


def git(folder, *args):
    return subprocess.run(["git", "-C", folder, *args], env=ENV, check=True, capture_output=True, text=True).stdout.strip()


def session(folder, script):
    result = subprocess.run([TOOL, "shell", "-c", script], cwd=folder, env=ENV, stdin=subprocess.DEVNULL,
                            capture_output=True, text=True, timeout=100)
    return result.stdout + result.stderr


def repo(folder, **files):
    git(folder, "init", "-q", "-b", "main")
    git(folder, "config", "user.name", "t")
    git(folder, "config", "user.email", "t@example.com")
    for name, text in {"a": "one\n", **files}.items():
        Path(folder, name).write_text(text)
    git(folder, "add", "a", *files)
    git(folder, "commit", "-qm", "start")


def commits_arrive(d):
    repo(d)
    session(d, "echo two > a; git commit -qam two")
    assert git(d, "log", "--format=%s") == "two\nstart" and git(d, "status", "-s") == ""


def new_branch_is_followed(d):
    repo(d)
    session(d, "git switch -qc feature; echo two > a; git commit -qam two")
    assert git(d, "branch", "--show-current") == "feature" and git(d, "status", "-s") == ""
    assert git(d, "log", "--format=%s", "main") == "start"


def stash_is_kept(d):
    repo(d)
    Path(d, "a").write_text("unsaved work\n")
    out = session(d, "git stash -q")
    assert Path(d, "a").read_text() == "one\n"
    ref = out.split("git stash apply ")[1].split()[0]
    git(d, "stash", "apply", ref)
    assert Path(d, "a").read_text() == "unsaved work\n"


def dropped_commits_are_kept(d):
    repo(d)
    session(d, "echo two > a; git commit -qam two; git reset -q --hard HEAD~1")
    assert "two" in git(d, "log", "--format=%s", "--glob=refs/tattlebox/*")


def cut_off(d, sig):
    repo(d)
    process = subprocess.Popen([TOOL, "shell", "-c", "echo two > a; git commit -qam two; touch ready; sleep 90"], cwd=d,
                               env=ENV, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(300):
        if Path(d, "ready").exists():
            break
        time.sleep(0.2)
    process.send_signal(sig)
    process.wait(30)
    out = session(d, "true")
    assert git(d, "log", "--format=%s") == "two\nstart", out


def closed_terminal(d):
    cut_off(d, signal.SIGHUP)


def killed(d):
    cut_off(d, signal.SIGKILL)


def secrets_are_not_committed(d):
    repo(d, **{".env": "TOKEN=1\n"})
    Path(d, "b.key").write_text("private\n")
    session(d, "echo two > a; git add -A; git commit -qam two")
    assert git(d, "show", "HEAD:.env") == "TOKEN=1" and git(d, "log", "-1", "--format=%s") == "two"
    assert "b.key" not in git(d, "ls-tree", "--name-only", "HEAD")
    assert Path(d, ".env").read_text() == "TOKEN=1\n" and Path(d, "b.key").read_text() == "private\n"


def staged_work_is_untouched(d):
    repo(d)
    Path(d, "s").write_text("staged\n")
    git(d, "add", "s")
    session(d, "echo x > b; git add b; git commit -qm more")
    assert git(d, "diff", "--cached", "--name-only") == "s" and git(d, "log", "--format=%s") == "start"
    assert "tattlebox/" in git(d, "branch")


def amended_history_is_not_forced(d):
    repo(d)
    session(d, "git commit -q --amend -m rewritten")
    assert git(d, "log", "--format=%s") == "start" and "tattlebox/" in git(d, "branch")


CASES = [commits_arrive, new_branch_is_followed, stash_is_kept, dropped_commits_are_kept, closed_terminal, killed,
         secrets_are_not_committed, staged_work_is_untouched, amended_history_is_not_forced]


class Sessions(unittest.TestCase):
    def test_nothing_is_lost(self):
        def run(case):
            with tempfile.TemporaryDirectory() as folder:
                case(folder)
        with concurrent.futures.ThreadPoolExecutor(3) as pool:
            jobs = {case.__name__: pool.submit(run, case) for case in CASES}
        for name, job in jobs.items():
            with self.subTest(name):
                job.result()


if __name__ == "__main__":
    unittest.main()
