"""In-memory POSIX-like virtual filesystem for local and remote shells."""

import posixpath


class VirtualFS:
    """Represents a directory tree using nested dicts (dir -> dict, file -> str)."""

    def __init__(self, tree, home_dir="/root", default_owner="root"):
        self.tree = tree
        self.home_dir = home_dir
        self.cwd = home_dir
        self.default_owner = default_owner

    def resolve(self, path):
        if not path or path == "~":
            return self.home_dir
        if path.startswith("~/"):
            path = posixpath.join(self.home_dir, path[2:])
        if not path.startswith("/"):
            path = posixpath.join(self.cwd, path)
        return posixpath.normpath(path)

    def _get_node(self, abs_path):
        if abs_path == "/":
            return self.tree
        parts = [p for p in abs_path.strip("/").split("/") if p]
        cur = self.tree
        for part in parts:
            if not isinstance(cur, dict) or part not in cur:
                return None
            cur = cur[part]
        return cur

    def _get_parent_and_name(self, abs_path):
        parent_path = posixpath.dirname(abs_path)
        name = posixpath.basename(abs_path)
        parent = self._get_node(parent_path)
        return parent, name

    def exists(self, path):
        return self._get_node(self.resolve(path)) is not None

    def is_dir(self, path):
        return isinstance(self._get_node(self.resolve(path)), dict)

    def is_file(self, path):
        return isinstance(self._get_node(self.resolve(path)), str)

    def chdir(self, path):
        target = self.resolve(path) if path else self.home_dir
        node = self._get_node(target)
        if node is None:
            return f"bash: cd: {path}: No such file or directory"
        if not isinstance(node, dict):
            return f"bash: cd: {path}: Not a directory"
        self.cwd = target
        return None

    def read_file(self, path):
        target = self.resolve(path)
        node = self._get_node(target)
        if node is None:
            return None, f"cat: {path}: No such file or directory"
        if isinstance(node, dict):
            return None, f"cat: {path}: Is a directory"
        return node, None

    def write_file(self, path, content):
        target = self.resolve(path)
        parent, name = self._get_parent_and_name(target)
        if not isinstance(parent, dict) or not name:
            return f"cannot create '{path}': No such file or directory"
        if name in parent and isinstance(parent[name], dict):
            return f"cannot overwrite directory '{path}' with non-directory"
        parent[name] = content
        return None

    def make_dir(self, path):
        target = self.resolve(path)
        parent, name = self._get_parent_and_name(target)
        if not isinstance(parent, dict) or not name:
            return f"mkdir: cannot create directory '{path}': No such file or directory"
        if name in parent:
            return f"mkdir: cannot create directory '{path}': File exists"
        parent[name] = {}
        return None

    def remove(self, path, recursive=False):
        target = self.resolve(path)
        if target == "/":
            return "rm: cannot remove '/': Permission denied"
        parent, name = self._get_parent_and_name(target)
        if not isinstance(parent, dict) or name not in parent:
            return f"rm: cannot remove '{path}': No such file or directory"
        if isinstance(parent[name], dict) and not recursive:
            return f"rm: cannot remove '{path}': Is a directory"
        del parent[name]
        return None

    def list_dir(self, path=None, show_all=False, long_fmt=False, owner=None):
        target = self.resolve(path) if path else self.cwd
        node = self._get_node(target)
        if node is None:
            return None, f"ls: cannot access '{path}': No such file or directory"
        own = owner or self.default_owner

        if isinstance(node, str):
            if long_fmt:
                size = len(node.encode("utf-8"))
                return f"-rw-r--r-- 1 {own} {own} {size:>5} Nov 29 21:00 {posixpath.basename(target)}", None
            return posixpath.basename(target), None

        names = sorted(node.keys())
        if not show_all:
            names = [n for n in names if not n.startswith(".")]

        if not long_fmt:
            return "  ".join(names), None

        lines = []
        if show_all:
            lines.append(f"drwxr-xr-x 2 {own} {own}  4096 Nov 29 21:00 .")
            lines.append(f"drwxr-xr-x 3 {own} {own}  4096 Nov 29 21:00 ..")
        for n in names:
            item = node[n]
            if isinstance(item, dict):
                lines.append(f"drwxr-xr-x 2 {own} {own}  4096 Nov 29 21:00 {n}")
            else:
                size = len(item.encode("utf-8"))
                perm = "-rwxr-xr-x" if n.endswith(".sh") else "-rw-r--r--"
                lines.append(f"{perm} 1 {own} {own} {size:>5} Nov 29 21:00 {n}")
        total = max(4, len(lines) * 4)
        return f"total {total}\n" + "\n".join(lines), None

    def prompt_cwd(self):
        if self.cwd == self.home_dir:
            return "~"
        if self.cwd.startswith(self.home_dir + "/"):
            return "~" + self.cwd[len(self.home_dir):]
        return self.cwd
