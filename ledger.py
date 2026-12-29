"""Atomic budget reservations in millionths of a yuan. No prompts or paths."""

import sqlite3
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
from decimal import ROUND_CEILING
from pathlib import Path

from settings import Policy, Refused

ZONE = timezone(timedelta(hours=8))


def day():
    return datetime.now(ZONE).date().isoformat()


def cny(value):
    return f"{value // 1_000_000}.{value % 1_000_000:06d}"


def cost(policy, model, prompt, cached, output):
    inp, hit, out = policy.prices[model]
    return int(
        ((prompt - cached) * inp + cached * hit + output * out).to_integral_value(
            rounding=ROUND_CEILING
        )
    )


def reservation(policy, model, byte_count, max_tokens):
    """Preflight and dispatch must use the same conservative estimate."""
    return cost(policy, model, byte_count + 4096, 0, max_tokens)


class Ledger:
    def __init__(self, db_path: Path):
        self.path = db_path

    @contextmanager
    def connect(self, *, readonly=False):
        target = self.path.resolve().as_uri() + "?mode=ro" if readonly else self.path
        with closing(sqlite3.connect(target, uri=readonly, timeout=5, isolation_level=None)) as db:
            db.row_factory = sqlite3.Row
            if readonly:
                db.execute("BEGIN")
                yield db
                return
            db.execute("""CREATE TABLE IF NOT EXISTS calls(
                id INTEGER PRIMARY KEY, day TEXT NOT NULL, job TEXT NOT NULL, model TEXT NOT NULL,
                state TEXT NOT NULL, amount INTEGER NOT NULL, prompt INTEGER DEFAULT 0,
                cached INTEGER DEFAULT 0, output INTEGER DEFAULT 0)""")
            db.execute("CREATE INDEX IF NOT EXISTS daily_calls ON calls(day)")
            db.execute("CREATE INDEX IF NOT EXISTS job_calls ON calls(job)")
            db.execute("BEGIN IMMEDIATE")
            try:
                yield db
                db.commit()
            except BaseException:
                db.rollback()
                raise

    def reserve(
        self, policy: Policy, job: str, model: str, byte_count: int, max_tokens: int
    ) -> int:
        # UTF-8 payload bytes plus framing margin, all cache misses, maximum completion.
        hold = reservation(policy, model, byte_count, max_tokens)
        with self.connect() as db:
            today = day()
            daily = db.execute(
                "SELECT coalesce(sum(amount),0) FROM calls WHERE day=?", (today,)
            ).fetchone()[0]
            task = db.execute(
                "SELECT coalesce(sum(amount),0) FROM calls WHERE job=?", (job,)
            ).fetchone()[0]
            if daily + hold > policy.daily or task + hold > policy.task:
                raise Refused("超出单任务或每日预算，本次请求未发送。请缩小范围或查看 usage。")
            row = db.execute(
                "INSERT INTO calls(day,job,model,state,amount) VALUES (?,?,?,'held',?)",
                (today, job, model, hold),
            )
            return row.lastrowid

    def reject(self, rid: int):
        with self.connect() as db:
            db.execute(
                "UPDATE calls SET state='rejected',amount=0 WHERE id=? AND state='held'", (rid,)
            )

    def settle(self, policy, rid, model, usage):
        if not isinstance(usage, dict):
            raise Refused("没有有效用量，已保留预算并停止。")
        p, c, o = (
            usage.get("prompt_tokens"),
            usage.get("prompt_cache_hit_tokens", 0),
            usage.get("completion_tokens"),
        )
        if not all(type(v) is int and 0 <= v <= 2_000_000 for v in (p, c, o)) or c > p or not p:
            raise Refused("用量字段异常，已保留预算并停止。")
        amount = cost(policy, model, p, c, o)
        with self.connect() as db:
            row = db.execute(
                "SELECT amount FROM calls WHERE id=? AND state='held'", (rid,)
            ).fetchone()
            if not row:
                raise Refused("预算记录不一致，已停止。")
            db.execute(
                """UPDATE calls SET state='done',amount=?,prompt=?,cached=?,output=?
                       WHERE id=?""",
                (amount, p, c, o, rid),
            )
        if amount > row["amount"]:
            raise Refused("返回用量高于预估，按返回用量记账，已停止追加请求。")

    def stats(self, policy, job=None):
        if not self.path.exists():
            if job is not None:
                return {}
            return dict(
                day_utc8=day(),
                today={},
                all_time={},
                daily_cny=cny(policy.daily),
                task_cny=cny(policy.task),
                available_today_cny=cny(policy.daily),
            )
        with self.connect(readonly=True) as db:

            def rows(filter_sql, args):
                data = db.execute(
                    """SELECT model,count(*) n, sum(state='done') ok,
                      sum(state='held') held, sum(state='rejected') rejected, sum(prompt) p,
                      sum(cached) c, sum(output) o,
                      sum(CASE WHEN state='held' THEN amount ELSE 0 END) reserved,
                      sum(CASE WHEN state='done' THEN amount ELSE 0 END) spent
                      FROM calls """
                    + filter_sql
                    + " GROUP BY model ORDER BY model",
                    args,
                ).fetchall()
                return {
                    r["model"]: dict(
                        calls=r["n"],
                        billed_estimates=r["ok"],
                        rejected=r["rejected"],
                        pending=r["held"],
                        input_tokens=r["p"],
                        cache_hits=r["c"],
                        output_tokens=r["o"],
                        estimate_cny=cny(r["spent"]),
                        held_cny=cny(r["reserved"]),
                    )
                    for r in data
                }

            if job is not None:
                return rows("WHERE job=?", (job,))
            today = day()
            total = db.execute(
                "SELECT coalesce(sum(amount),0) FROM calls WHERE day=?", (today,)
            ).fetchone()[0]
            return dict(
                day_utc8=today,
                today=rows("WHERE day=?", (today,)),
                all_time=rows("", ()),
                daily_cny=cny(policy.daily),
                task_cny=cny(policy.task),
                available_today_cny=cny(max(0, policy.daily - total)),
            )
