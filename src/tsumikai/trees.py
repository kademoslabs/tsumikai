"""A Tree is a snapshot of a repository: either a git revision or a directory."""
from __future__ import annotations

import hashlib
import os
import subprocess

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", "dist", "build",
             ".mypy_cache", ".pytest_cache", ".terraform", ".eggs"}
MAX_BYTES = 2_000_000


def blob_id(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def git(repo: str, *args: str) -> bytes:
    return subprocess.run(["git", "-C", repo, *args], capture_output=True, check=True).stdout


def is_git(repo: str) -> bool:
    try:
        git(repo, "rev-parse", "--git-dir")
        return True
    except (subprocess.CalledProcessError, FileNotFoundError):
        return False


class DirTree:
    def __init__(self, root: str):
        self.root = os.path.abspath(root)
        self.label = f"dir:{self.root}"
        self._files: dict | None = None

    def _list(self) -> list:
        if is_git(self.root):
            # tracked (and staged) files only: untracked files in a workspace are build output and
            # evidence written by the pipeline (JUnit, plans, reports), not part of the change
            out = git(self.root, "ls-files", "-c", "-z").decode("utf-8", "replace")
            return [p for p in out.split("\0") if p]
        paths = []
        for d, dirs, names in os.walk(self.root):
            dirs[:] = [x for x in dirs if x not in SKIP_DIRS]
            for n in names:
                paths.append(os.path.relpath(os.path.join(d, n), self.root).replace(os.sep, "/"))
        return paths

    def untracked(self) -> list:
        """Files git does not track and does not ignore: present on disk, not evaluated."""
        if not is_git(self.root):
            return []
        out = git(self.root, "ls-files", "-o", "--exclude-standard", "-z").decode("utf-8", "replace")
        return [p for p in out.split("\0") if p]

    def files(self) -> dict:
        if self._files is None:
            self._files = {}
            for p in self._list():
                full = os.path.join(self.root, p)
                if not os.path.isfile(full):
                    continue
                size = os.path.getsize(full)
                if size > MAX_BYTES:
                    self._files[p] = f"big:{size}:{os.path.getmtime(full)}"
                else:
                    with open(full, "rb") as f:
                        self._files[p] = blob_id(f.read())
        return self._files

    def read(self, path: str) -> str:
        with open(os.path.join(self.root, path), "rb") as f:
            return f.read().decode("utf-8", "replace")


class GitTree:
    def __init__(self, repo: str, ref: str):
        self.repo = os.path.abspath(repo)
        self.ref = git(self.repo, "rev-parse", "--verify", ref + "^{commit}").decode().strip()
        self.label = f"git:{self.ref[:12]}"
        self._files: dict | None = None

    def files(self) -> dict:
        if self._files is None:
            self._files = {}
            out = git(self.repo, "ls-tree", "-r", "-z", self.ref).decode("utf-8", "replace")
            for entry in out.split("\0"):
                if not entry:
                    continue
                meta, path = entry.split("\t", 1)
                mode, typ, sha = meta.split()
                if typ == "blob":
                    self._files[path] = sha
        return self._files

    def read(self, path: str) -> str:
        return git(self.repo, "show", f"{self.ref}:{path}").decode("utf-8", "replace")
