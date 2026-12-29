"""Fail-closed local policy, secret checks and lazy credential lookup."""

from __future__ import annotations

import math
import re
import tomllib
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from pathlib import Path

FLASH = "deepseek-flash"
PRO = "deepseek-v4-pro"
TARGET = "Codex-DeepSeek-MCP"
KEY_PATTERN = re.compile(r"sk-[A-Za-z0-9_-]{12,200}")


class Refused(Exception):
    """Only static, client-safe errors may be raised with this class."""


# Reject a whole document, including when a secret appears outside the selected range.
# These checks reduce risk. They cannot decide whether arbitrary business data is private.
SENSITIVE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|ssh-(?:rsa|ed25519)\s+[\w+/]{30,}|"
    r"(?:sk-[a-z0-9_-]{12,}|(?:gh[pousr]_|github_pat_|xox[baprs]-|AIza|glpat-|npm_|sk_live_)[\w-]{12,}|"
    r"(?:AKIA|ASIA)[A-Z0-9]{16}|eyJ[\w-]{8,}\.[\w-]{6,}\.[\w-]{6,})|"
    r"\b(?:Bearer|Basic)\s+[\w.~/+=-]{5,}|://[^/\s:@]+:[^/\s@]+@|"
    r"(?:[?&](?:sig|token|signature|x-amz-signature|key|password)=)|"
    r"(?:[a-z]:[/\\]+Users[/\\]+[^/\\\s]+[/\\]|/(?:Users|home)/[^/\s]+/)|"
    r"(?:\b\w{0,64}?(?:api[_-]?key|access[_-]?key|passwd|password|passphrase|pwd|token|secret|"
    r"private[_-]?key|authorization|cookie|credential|connectionstring|sessionid|database_url|"
    r"accountkey|webhook_url|signing_key|client_secret|refresh_token)"
    r"|密钥|密码|口令|身份证号?)\b[\"'\s]*[=:：]\s*[\"']?[^\s,\"'}]{1,}|"
    r"(?:[\w.+-]{1,64}@[\w.-]{1,253}\.[a-z]{2,})|(?<!\d)1[3-9]\d{9}(?!\d)|"
    r"(?<!\d)\d{17}[0-9x](?!\d)|(?<!\d)(?:\d[ -]?){15,18}\d(?!\d)",
    re.I,
)
OPAQUE = re.compile(r"[A-Za-z0-9+/_=-]{36,}")


def sensitive(s: str) -> bool:
    if SENSITIVE.search(s):
        return True
    for match in OPAQUE.finditer(s):
        part = match.group()
        if any(c.isdigit() for c in part) and len(set(part)) >= 20:
            return True
    return False


def clean_field(s: str) -> bool:
    return (
        bool(s.strip())
        and not sensitive(s)
        and not re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u202a-\u202e\u2066-\u2069]", s)
    )


def credential() -> str:
    # No key in TOML, the environment, the Python command line, or the MCP request.
    try:
        import win32cred

        blob = win32cred.CredRead(TARGET, win32cred.CRED_TYPE_GENERIC, 0)["CredentialBlob"]
        if isinstance(blob, bytes):
            blob = blob.decode("utf-16-le" if b"\x00" in blob else "ascii")
        key = blob.rstrip("\x00").strip()
        if KEY_PATTERN.fullmatch(key):
            return key
    except Exception:
        pass
    raise Refused("请在 Windows 凭据管理器添加或更新普通凭据 Codex-DeepSeek-MCP。")


@dataclass(frozen=True)
class Project:
    root: Path
    exclude: tuple[str, ...]


@dataclass(frozen=True)
class Policy:
    daily: int
    task: int
    file_bytes: int
    total_bytes: int
    files: int
    cache_seconds: int
    prices: dict[str, tuple[Decimal, ...]]
    projects: dict[str, Project]

    @classmethod
    def load(cls, path: Path) -> Policy:
        try:
            with path.open("r", encoding="utf-8-sig") as f:
                t = tomllib.loads(f.read())
            if set(t) != {"limits", "prices", "projects"}:
                raise ValueError()
            lim = t["limits"]
            if set(lim) - {
                "daily_cny",
                "task_cny",
                "max_file_kib",
                "max_snapshot_kib",
                "max_files",
                "cache_seconds",
            }:
                raise ValueError()
            ttl = lim.get("cache_seconds", 300)
            if type(ttl) is not int or not 0 <= ttl <= 1800:
                raise ValueError()

            def money(k):
                n = lim[k]
                if type(n) not in (int, float) or not math.isfinite(n) or not 0 <= n <= 100000:
                    raise ValueError()
                return int(Decimal(str(n)) * 1_000_000)

            def size(k, limit):
                n = lim[k]
                if type(n) is not int or not 1 <= n <= limit:
                    raise ValueError()
                return n

            prices = {}
            if set(t["prices"]) != {FLASH, PRO}:
                raise ValueError()
            for model in (FLASH, PRO):
                if not isinstance(t["prices"][model], list):
                    raise ValueError()
                rates = tuple(Decimal(str(n)) for n in t["prices"][model])
                if len(rates) != 3 or not all(0 < n < 100000 for n in rates) or rates[1] > rates[0]:
                    raise ValueError()
                prices[model] = rates
            projects = {}
            for alias, cfg in t["projects"].items():
                if not re.fullmatch(r"[a-zA-Z0-9_-]{1,48}", alias) or not clean_field(alias):
                    raise ValueError()
                if set(cfg) - {"root", "exclude"}:
                    raise ValueError()
                raw, exclude = cfg["root"], cfg.get("exclude", [])
                root = Path(raw)
                if not root.is_absolute() or root == Path(root.anchor) or ".." in root.parts:
                    raise ValueError()
                if (
                    str(root).startswith(("\\\\", "//"))
                    or root in (Path.home(), path.parent)
                    or root in path.parent.parents
                    or any(part.endswith((" ", ".")) or "~" in part for part in root.parts[1:])
                ):
                    raise ValueError()
                if not isinstance(exclude, list) or any(
                    not isinstance(p, str) or not p.strip() or p.strip().startswith(("!", "#"))
                    for p in exclude
                ):
                    raise ValueError()
                projects[alias] = Project(root, tuple(exclude))
            return cls(
                money("daily_cny"),
                money("task_cny"),
                size("max_file_kib", 2048) * 1024,
                size("max_snapshot_kib", 16384) * 1024,
                size("max_files", 512),
                ttl,
                prices,
                projects,
            )
        except (
            OSError,
            TypeError,
            ValueError,
            KeyError,
            InvalidOperation,
            ArithmeticError,
            AttributeError,
        ):
            raise Refused("policy.toml 缺失或格式无效，已停止。请核对项目、价格和上限。") from None
