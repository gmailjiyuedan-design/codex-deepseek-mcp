"""Bounded read-only snapshots. No subprocess, network path or project code execution."""

from __future__ import annotations

import ctypes
import difflib
import hashlib
import os
import re
import stat
from pathlib import Path

from pathspec import GitIgnoreSpec

from settings import Policy, Refused, clean_field, sensitive

EXT = set(
    """
.c .cc .cpp .cxx .h .hxx .hpp .cs .csproj .sln .asmdef .shader .hlsl .glsl .java .kt .kts
.swift .m .mm .go .rs .rb .php .lua .gd .scala .dart .js .jsx .mjs .cjs .ts .tsx .vue .svelte
.html .css .scss .less .xml .xaml .sh .ps1 .bat .cmd .py .pyi .sql .proto .json .jsonc .yaml
.yml .toml .gradle .md .rst .txt .log .cmake .r .ex .exs .clj .zig .fs .vb .hs .jl
""".split()
)
BLOCK_DIR = set(
    """
node_modules __pycache__ vendor build dist target bin obj library temp packages_cache
logs_secret secrets keys credentials private certificates backups dumps appdata windows
programdata site-packages venv env system32 recycle.bin
""".split()
)
PRIVATE = re.compile(
    r"(?:^|[._ -])(?:env|passwords?|passwd|shadow|cookies?|sessions?|keyrings?|"
    r"secrets?|sensitive|credentials?|auth|tokens?|api[-_]?keys?|id_rsa|id_ed25519|"
    r"keystore|private|production|prod|kubeconfig|customers?|payroll|confidential)(?:[._ -]|$)"
    r"|(?:^|\.)(?:pem|key|pfx|crt|der|p12|kdbx|sqlite3?|db|jks)(?:\.|$)|"
    r"^(?:api\.txt|policy\.toml|usage\.sqlite3.*)$|私密|保密|密码|密钥|身份证|工资|客户名单",
    re.I,
)
DEVICE = re.compile(r"^(con|prn|aux|nul|clock\$|com[0-9¹²³]|lpt[0-9¹²³])(\.|$)", re.I)
DENIED = "文件范围无效、被排除或含敏感内容。请缩小到授权的纯文本源码。"


def valid_part(s: str) -> bool:
    return bool(
        s
        and len(s) <= 180
        and s[0] not in ". "
        and s[-1] not in ". "
        and not re.search(r'[\x00-\x1f<>:"|?*~\\/]', s)
        and not DEVICE.match(s)
        and s.lower() not in BLOCK_DIR
        and not PRIVATE.search(s)
        and clean_field(s)
    )


def relative(name: str) -> str:
    if not isinstance(name, str) or not 1 <= len(name) <= 320:
        raise Refused(DENIED)
    normalized = name.replace("\\", "/")
    if not all(valid_part(s) for s in normalized.split("/")):
        raise Refused(DENIED)
    return normalized


def is_source(p: Path) -> bool:
    return p.suffix.lower() in EXT or p.name.lower() in {"makefile", "dockerfile", "cmakelists.txt"}


def check_node(p: Path, directory: bool):
    st = p.lstat()
    if stat.S_ISLNK(st.st_mode) or getattr(st, "st_file_attributes", 0) & 0x400:
        raise Refused(DENIED)
    if directory:
        if not stat.S_ISDIR(st.st_mode):
            raise Refused(DENIED)
    elif not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        raise Refused(DENIED)
    return st


def check_root(root: Path) -> None:
    if os.name == "nt" and ctypes.windll.kernel32.GetDriveTypeW(str(root.anchor)) != 3:
        raise Refused(DENIED)
    for p in [*reversed(root.parents), root]:
        check_node(p, True)
    if root.resolve(strict=True) != root:
        raise Refused(DENIED)


def read_safe(p: Path, limit: int) -> str:
    before = check_node(p, False)
    if before.st_size > limit:
        raise Refused(DENIED)
    with p.open("rb") as f:
        st = os.fstat(f.fileno())
        if not os.path.samestat(st, before) or st.st_nlink != 1:
            raise Refused(DENIED)
        if os.name == "nt":
            import msvcrt

            import win32file

            final = win32file.GetFinalPathNameByHandle(msvcrt.get_osfhandle(f.fileno()), 0)
            if not final.startswith("\\\\?\\") or Path(final[4:]) != p:
                raise Refused(DENIED)
        data = f.read(limit + 1)
    if len(data) > limit or b"\x00" in data:
        raise Refused(DENIED)
    try:
        text = data.decode("utf-8")
    except UnicodeError:
        raise Refused(DENIED) from None
    if text and not text.isspace() and not clean_field(text):
        raise Refused(DENIED)
    return text


def diff_file(name: str, old: str | None, new: str) -> str:
    # Preserve CRLF data and explicitly mark missing final newlines.
    a = "/dev/null" if old is None else "a/" + name
    b = "b/" + name

    def lines(s):
        return re.findall(r"[^\n]*\n|[^\n]+$", s)

    chunks = difflib.unified_diff(lines(old or ""), lines(new), fromfile=a, tofile=b)
    return "".join(
        x if x.endswith("\n") else x + "\n\\ No newline at end of file\n" for x in chunks
    )


class Scope:
    def __init__(self, policy: Policy, alias: str, paths: list[str], allow_changes: bool):
        if alias not in policy.projects:
            raise Refused("项目未授权。请在安装目录 policy.toml 中配置项目别名。")
        if not isinstance(paths, list) or not 1 <= len(paths) <= 32:
            raise Refused("请提供 1 至 32 个项目内相对路径。")
        project = policy.projects[alias]
        self.root = project.root
        self.policy = policy
        self.allow_changes = allow_changes
        # Windows paths can refer to the same file with different capitalization.
        self.ignore = GitIgnoreSpec.from_lines(p.casefold() for p in project.exclude)
        self.ignores: dict[Path, GitIgnoreSpec] = {}
        self.source: dict[str, str | None] = {}
        self.edited: dict[str, str] = {}
        self.explicit: list[str] = []
        self.blocked = 0
        self.scanned = 0
        self.bytes_scanned = 0
        self.total = 0
        self.names: set[str] = set()
        self.accessed: set[str] = set()
        try:
            check_root(self.root)
            for raw in dict.fromkeys(paths):
                name = "." if raw == "." else relative(raw)
                target = self.root / name
                if name == ".":
                    self.walk(self.root)
                    continue
                parent = self.root
                for piece in name.split("/")[:-1]:
                    parent /= piece
                    self.allowed(parent, True)
                try:
                    node = target.lstat()
                except FileNotFoundError:
                    if not allow_changes:
                        raise Refused(DENIED) from None
                    self.allowed(target, False, new=True)
                    self.add(name, None)
                else:
                    if stat.S_ISDIR(node.st_mode):
                        self.allowed(target, True)
                        self.walk(target)
                        continue
                    self.allowed(target, False)
                    self.add(name, self.read(target))
                self.explicit.append(name)
        except (OSError, UnicodeError, ValueError):
            raise Refused(DENIED) from None
        if not self.source:
            raise Refused("没有可发送的源文件。请检查授权范围、排除规则和内容。")

    def allowed(self, p: Path, directory: bool, new=False):
        rel = p.relative_to(self.root)
        s = relative(rel.as_posix()) + ("/" if directory else "")
        if not directory and not is_source(p):
            raise Refused(DENIED)
        if self.ignore.match_file(s.casefold()):
            raise Refused(DENIED)
        for folder in [p.parent, *p.parent.parents]:
            if folder not in self.ignores:
                rules = folder / ".gitignore"
                try:
                    rules.lstat()
                except FileNotFoundError:
                    lines = []
                else:
                    lines = read_safe(rules, 64 * 1024).lstrip("\ufeff").splitlines()
                self.ignores[folder] = GitIgnoreSpec.from_lines(line.casefold() for line in lines)
            if self.ignores[folder].match_file(
                p.relative_to(folder).as_posix().casefold() + ("/" if directory else "")
            ):
                raise Refused(DENIED)
            if folder == self.root:
                break
        if not new:
            check_node(p, directory)
            if p.resolve(strict=True) != p:
                raise Refused(DENIED)

    def read(self, p):
        # Count rejected files too, so a directory full of blocked logs has a bounded cost.
        self.bytes_scanned += min(p.lstat().st_size, self.policy.file_bytes)
        if self.bytes_scanned > 3 * self.policy.total_bytes:
            raise Refused("累计扫描量过大，请指定较少的文件。")
        return read_safe(p, self.policy.file_bytes)

    def add(self, name, text):
        if name in self.source:
            return
        if name.casefold() in self.names:
            raise Refused(DENIED)
        self.names.add(name.casefold())
        self.total += len((text or "").encode("utf-8"))
        if self.total > self.policy.total_bytes or len(self.source) >= self.policy.files:
            raise Refused("项目快照过大。请只选相关子目录或文件。")
        self.source[name] = text

    def walk(self, folder: Path):
        if len(folder.relative_to(self.root).parts) > 20:
            raise Refused("目录层级过深，请指定更小范围。")
        for p in folder.iterdir():
            self.scanned += 1
            if self.scanned > 3000:
                raise Refused("目录项目过多，请缩小范围。")
            if not valid_part(p.name):
                self.blocked += 1
                continue
            try:
                is_dir = stat.S_ISDIR(p.lstat().st_mode)
                self.allowed(p, is_dir)
                if not is_dir:
                    data = self.read(p)
            except (Refused, OSError, UnicodeError):
                if self.bytes_scanned > 3 * self.policy.total_bytes:
                    raise Refused("累计扫描量过大，请指定较少的文件。") from None
                self.blocked += 1
                continue
            if is_dir:
                self.walk(p)
            else:
                self.add(p.relative_to(self.root).as_posix(), data)

    def current(self, name):
        if not isinstance(name, str) or name not in self.source:
            raise Refused("仅能使用本次清单中的精确路径。")
        return self.edited.get(name, self.source[name])

    def fingerprint(self) -> bytes:
        """Identify a filtered, exact snapshot without persisting filenames or code."""
        digest = hashlib.sha256()
        for name in sorted(self.source):
            value = self.source[name]
            digest.update(name.encode("utf-8") + b"\0")
            digest.update(b"N" if value is None else b"F" + value.encode("utf-8"))
            digest.update(b"\0")
        return digest.digest()

    def context(self):
        # A directory only shares an index initially. Small explicitly named files
        # are sent once to avoid an extra model turn.
        initial, remaining = {}, 80000
        for name in self.explicit:
            s = self.source[name]
            if s is not None and len(s.encode()) <= remaining:
                initial[name] = s
                self.accessed.add(name)
                remaining -= len(s.encode())
        return {
            "files": {
                n: len(s.splitlines()) if s is not None else "new" for n, s in self.source.items()
            },
            "contents": initial,
            "excluded_count": self.blocked,
        }

    def operate(self, op: str, args: dict) -> dict:
        if not isinstance(args, dict):
            raise Refused("参数无效。")
        name = args.get("path")
        if op == "find_text":
            q = args.get("text")
            if not isinstance(q, str) or not 1 <= len(q) <= 100 or sensitive(q):
                raise Refused("请使用简短文本。")
            hits = []
            for n in self.source:
                for i, line in enumerate((self.current(n) or "").splitlines(), 1):
                    if q in line:
                        self.accessed.add(n)
                        left = max(0, line.index(q) - 85)
                        hits.append([n, i, line[left : left + 220]])
                        if len(hits) == 32:
                            return {"hits": hits, "more": True}
            return {"hits": hits}
        text = self.current(name)
        if op == "read_lines":
            start, count = args.get("start", 1), args.get("count", 180)
            if (
                type(start) is not int
                or type(count) is not int
                or start < 1
                or not 1 <= count <= 500
            ):
                raise Refused("行号从 1 开始，每次最多 500 行。")
            self.accessed.add(name)
            lines = (text or "").splitlines()
            selected = "\n".join(lines[start - 1 : start + count - 1])
            return {
                "path": name,
                "start": start,
                "lines": len(lines),
                "text": selected[:24000],
                "clipped": len(selected) > 24000,
            }
        if op != "stage_edit" or not self.allow_changes:
            raise Refused("禁止此操作。")
        before, after = args.get("before"), args.get("after")
        if not isinstance(before, str) or not isinstance(after, str) or len(after) > 36000:
            raise Refused("编辑参数无效或内容过长。")
        if text is None:
            if before:
                raise Refused("新文件的 before 必须为空。")
            new = after
        else:
            if name not in self.accessed and text:
                raise Refused("编辑前先读取文件。")
            if "\r\n" in text:
                before, after = (
                    s.replace("\r\n", "\n").replace("\n", "\r\n") for s in (before, after)
                )
            if (not before and text) or text.count(before) != 1:
                raise Refused("before 必须唯一匹配当前内容。")
            new = text.replace(before, after, 1)
        if len(new.encode()) > self.policy.file_bytes or not clean_field(new):
            raise Refused("已拒绝不安全、超长或空白的编辑。")
        self.edited[name] = new
        self.accessed.add(name)
        return {"staged": name, "lines": len(new.splitlines())}

    def patch(self) -> str:
        pieces = []
        for name, new in self.edited.items():
            old = self.source[name]
            if old == new:
                continue
            if len(new.splitlines()) > 10000 or len((old or "").splitlines()) > 10000:
                raise Refused("单文件超过补丁行数上限，请拆分。")
            pieces.append(diff_file(name, old, new))
        patch = "".join(pieces)
        if len(patch.encode()) > 120000 or sensitive(patch):
            raise Refused("补丁过大或命中敏感规则，未返回。")
        return patch
