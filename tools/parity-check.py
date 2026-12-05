#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
parity-check.py —— 「影子对照分析器」（Shadow Parity Checker）

用途
    把 Python 影子哨兵的决策日志（shadow-decisions.jsonl）与现役 PowerShell 哨兵的
    真实证据链（runs.jsonl + watch.log [+ watch-state.json]）做对照，输出三张表：
      ① 逐封决策对照（硬性项 —— 不一致即 FAIL）
      ② 计数对照（req/fb/fs 增量）
      ③ 软性差异清单（批分组/批号/批数 —— 标注「时序预期差异」，不计 FAIL）
    外加：机器可读 JSON（--json）、人类可读 Markdown（--md）、控制台摘要。

为什么以「逐封」为主（而不是逐批配对）
    影子是事件驱动（亚秒级发现新信），现役 PS 哨兵是 10 秒轮询 —— 同一批里包含哪几封
    会因扫描时机不同而不同（影子可能每封一批，现役可能合并成批）。这属时序差异，
    不是决策不一致。因此对照以「逐封决策」为主、批分组为辅。

判定口径
    A. 硬性一致项（不一致即 FAIL；结论只看这一组）—— 对窗口内每封信：
       A1 route_reason（no-request / ok / prefix-violation / never-external / not-in-whitelist）
       A2 target_session（影子）⇔ 现役 runs 里该文件行的 target_session
       A3 from_session
       A4 该文件最终被处理（影子 predicted_action=wake ⇔ 现役该文件出现在某个批次的 files 里；
          其余预判按动作类别核对：dup-archive ⇔ 现役 dup-content 证据；dead-letter ⇔ DEAD LETTER 证据；
          defer-budget ⇔ 该时窗内现役无对应批次）
       A5 计数总量：窗口内影子累计 req/fb/fs ⇔ 现役该窗口的 req/fb/fs 增量（反推 + watch-state.json 交叉核对）；
          现役 runs 为 v5.3 前格式（缺 route_reason / target_session / from_session 字段）时，对应字段的
          计数对照降级为「证据缺口」（不计 FAIL）——否则任何从 v5.2.x 升级的机器首轮对照必然红。
       注：影子侧有决策而现役窗口内无处理 → 「待查：现役未处理」计入 FAIL；
           但若影子判定时刻距现役证据末端 ≤ 180s（可能仍在处理中），标「时序待查」不计 FAIL。
    B. 软性一致项（只报告，注明「时序预期差异」，不计 FAIL）：
       B1 批次分组成员（影子每封一批 vs 现役合并成批）
       B2 batch id、派生会话名里的批号
       B3 批数
       B4 批级字段（session_base / chain / requested / 批级 req·fb·fs / would_wake）—— 仅在
          「文件重叠 + 时间窗」对齐的批之间做软性展示

只读保证
    本工具绝不修改 runs.jsonl / watch.log / watch-state.json / D:\\comms 下任何文件；
    所有输入以只读方式打开，唯一的写操作是 --json / --md 指定的输出文件。

退出码
    0 = PASS（有可比逐封决策且无硬性差异）
    1 = FAIL（存在硬性差异，或「待查：现役未处理」）
    2 = 输入错误（文件不存在 / 无法读取 / 参数错误）
    3 = NO-DATA（输入可读但没有可对照的逐封决策）

用法
    python parity-check.py --runs D:\\comms-tools\\runs.jsonl \\
        --shadow D:\\comms-tools\\py-sentinel\\shadow\\shadow-decisions.jsonl \\
        [--log D:\\comms-tools\\watch.log] [--state D:\\comms-tools\\watch-state.json] \\
        [--json out.json] [--md out.md]

依赖
    Python 标准库 only。兼容 CPython 3.11 / 3.13（未使用 3.12+ 特性）。
"""

import argparse
import datetime as _dt
import io
import json
import os
import re
import sys

TOOL = "parity-check"
VERSION = "2.0.1"

# ---------------------------------------------------------------- 严重级别
SEV_MATCH = "match"      # 一致
SEV_DIFF = "diff"        # 硬性差异 —— 计入 PASS/FAIL
SEV_WARN = "warn"        # 软性/运行时差异 —— 不计 FAIL，但列出
SEV_TIMING = "timing"    # 时序待查 —— 不计 FAIL，单独列出
SEV_UNKNOWN = "unknown"  # 证据不足 —— 不计 FAIL，单独列出

FAIL_STATUSES = (SEV_DIFF,)

# ---------------------------------------------------------------- 词汇表
# 现役 action 取值（watch-comms.ps1 v5.5）：archived:ok|dup|renamed / superseded /
#   retry / arch-retry / deferred / dead
REAL_ACTIONS_PROCESSED = ("archived:ok", "archived:dup", "archived:renamed", "superseded")
REAL_ACTIONS_WAIT = ("retry", "arch-retry", "deferred")
REAL_ACTIONS_DEAD = ("dead",)

ROUTE_REASONS = ("ok", "no-request", "prefix-violation", "never-external", "not-in-whitelist")

SHADOW_PRED_ACTIONS = ("wake", "dup-archive", "dead-letter", "defer-budget", "hold", "no-op")
SHADOW_EXPECTED_VERDICTS = ("done", "skip", "fail")

# 时间参数
MATCH_WINDOW_SECONDS = 180     # 批/封配对时间窗
PROCESS_GRACE_SECONDS = 180    # 「可能仍在处理中」宽限：影子判定距现役证据末端

LIMITATIONS = [
    "硬性判据只覆盖「决策层」：路由（route_reason/target_session/from_session）、"
    "是否被处理、动作类别、计数增量；AI 裁决内容（verdict=done/skip 的产出质量）与本工具无关。",
    "逐封配对按「文件名 + sha 前缀」优先、时间最近者配对；同一文件名多次重投递（重试）时，"
    "配对只取最近一次做字段对照，其余出现记入软性清单（可能掩盖非最近那次的字段差异）。",
    "无 sha 时只能按文件名配对，重名不同版本可能被错配（报告中标注配对依据）。",
    "「待查：现役未处理」依赖现役证据（runs.jsonl/watch.log）的覆盖完整性："
    "runs.jsonl 会轮转（>maxRunsBytes 转 .1）、watch.log 会滚动；窗口外的处理无从对照，"
    "可能把「证据缺失」误判为「未处理」（本工具用 180s 宽限期减轻，但不能消除）。",
    "req/fb/fs 的现役增量为反推值：模拟 PS 的「每信一次」去重（state 标记 srq/sfb/sfs）；"
    "若真实 state 被清理/迁移或 runs.jsonl 有轮转，反推值可能与 PS 内部计数不一致；"
    "watch-state.json 的 _routing 是累计值，只作交叉核对（不参与 FAIL 判定）。",
    "批分组（谁跟谁一批）、批号、批数、会话派生名里的批号一律属「时序预期差异」"
    "（影子事件驱动 vs 现役 10s 轮询），只报告不判失败。",
    "批级字段（session_base / chain / requested / 批级计数 / would_wake）只在「文件重叠 + "
    "±180s」对齐的批之间做软性展示：批分组不同时这些值的差异多数是时序产物，需人工核。",
    "运行时时序不可测：租赁（leased）、超时（timeout）、IO 失败（arch-retry）、"
    "处理期间文件被改写（superseded）等环境结果只作软性提示，不计硬性差异。",
    "hold / no-op 预判没有对应的现役日志行，只能按「该文件在窗口内/此前是否被处理」间接推断。",
    "本工具不读信箱目录（D:\\comms 根）里的待处理文件本身，只读证据链文件；"
    "「文件仍在信箱里等处理」这一状态无法从证据链判断。",
    "现役 runs 为 v5.3 前格式（缺 route_reason / target_session / from_session 字段）时，"
    "对应字段的计数增量对照降级为「证据缺口」不计 FAIL（反推值为下界、不可硬性比较）；"
    "现役升级至 v5.3+ 后本项自动恢复硬性对照（v2.0.1）。",
]


# ================================================================ 通用小工具
def _now_str():
    return _dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def out(s):
    """控制台输出（Windows GBK 控制台用 replace 兜底，不崩）。"""
    try:
        sys.stdout.write(s + "\n")
    except UnicodeEncodeError:
        sys.stdout.buffer.write((s + "\n").encode("utf-8", "replace"))


def jshort(v, limit=160):
    """任意值 → 短的、可读的单行字符串。"""
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return str(v)
    if isinstance(v, (list, tuple, dict)):
        s = json.dumps(v, ensure_ascii=False, sort_keys=True, default=str)
    else:
        s = str(v)
    if len(s) > limit:
        s = s[: limit - 3] + "..."
    return s


def open_text(path):
    return io.open(path, "r", encoding="utf-8-sig", errors="replace", newline="")


def load_jsonl(path):
    recs, bad = [], []
    with open_text(path) as fh:
        for ln, line in enumerate(fh, 1):
            s = line.strip()
            if not s:
                continue
            try:
                obj = json.loads(s)
            except Exception as exc:  # noqa: BLE001
                bad.append((ln, str(exc), s[:120]))
                continue
            if isinstance(obj, dict):
                recs.append(obj)
            else:
                bad.append((ln, "not-a-json-object", s[:120]))
    return recs, bad


def load_json(path):
    with open_text(path) as fh:
        return json.load(fh)


def parse_ts(s):
    if not isinstance(s, str):
        return None
    s = s.strip()
    for fmt in ("%Y-%m-%d %H:%M:%S %z", "%Y-%m-%d %H:%M:%S"):
        try:
            return _dt.datetime.strptime(s, fmt)
        except ValueError:
            continue
    return None


def parse_batch_id(bid):
    if not isinstance(bid, str):
        return None
    try:
        return _dt.datetime.strptime(bid.strip(), "%Y%m%d-%H%M%S")
    except ValueError:
        return None


def naive(dt):
    if dt is None:
        return None
    return dt.replace(tzinfo=None) if dt.tzinfo is not None else dt


def dt_gap_seconds(a, b):
    a, b = naive(a), naive(b)
    if a is None or b is None:
        return None
    return (b - a).total_seconds()


def norm_route(v):
    if v is None:
        return None
    s = str(v).strip().lower()
    if s.startswith("invalid:"):
        s = s.split(":", 1)[1]
    return s


def classify_real_action(a):
    if a is None:
        return "unknown"
    s = str(a).strip()
    if s in REAL_ACTIONS_PROCESSED:
        return "processed"
    if s in REAL_ACTIONS_WAIT:
        return "wait"
    if s in REAL_ACTIONS_DEAD:
        return "dead-letter"
    if s.startswith("archived:"):
        return "processed"
    return "unknown"


def parse_hop_base(h):
    if not isinstance(h, str):
        return None
    m = re.match(r"^\d+:(?P<base>[^=]+)=(?P<res>[A-Za-z]+)$", h.strip())
    if m:
        return m.group("base").strip()
    return None


def sha_compatible(a, b):
    if not a or not b:
        return None
    a = str(a).strip().lower()
    b = str(b).strip().lower()
    n = min(len(a), len(b))
    if n < 8:            # 太短的指纹不给结论
        return None
    return a[:n] == b[:n]


def as_bool(v):
    if v is None or isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return bool(v)
    if isinstance(v, str):
        s = v.strip().lower()
        if s in ("true", "yes", "1"):
            return True
        if s in ("false", "no", "0"):
            return False
    return None


def as_int(v):
    if v is None or isinstance(v, bool):
        return None
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _s_or_empty(v, present):
    """字段值 → 规范字符串：未写字段 → None；写了（含 null）→ ""/str。"""
    if not present:
        return None
    if v is None:
        return ""
    return str(v)


RE_SESSION_SHAPE = re.compile(r"^comms-[a-z-]+@\d{8}-\d{6}$")
RE_BATCH_ID_SHAPE = re.compile(r"^\d{8}-\d{6}$")


# ================================================================ watch.log 解析
RE_LINE_TS = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+(?P<rest>.*)$")
RE_WAKE = re.compile(
    r"Waking Hermes for (?P<n>\d+) file\(s\)"
    r"(?:\s*\[batch=(?P<batch>[0-9]{8}-[0-9]{6})\])?"
    r"(?:\s*target=(?P<target>[^\s:]+))?"
    r":\s*(?P<files>.+?)\s*$"
)
RE_ROUTE = re.compile(
    r"ROUTE:\s+(?P<file>\S+)\s+requested\s+'(?P<req>[^']*)'\s+"
    r"(?:(?:→|-+>)\s*(?P<ok>accepted)|invalid\((?P<reason>[^)]+)\)\s*(?:→|-+>)\s*(?P<default>default))"
)
RE_FROM = re.compile(r"FROM:\s+(?P<file>\S+)\s+from-session\s+'(?P<fs>[^']*)'")
RE_DEAD = re.compile(r"DEAD LETTER:\s+(?P<file>\S+)")
RE_DEFER = re.compile(r"deferring\s+(?P<n>\d+)\s+file\(s\)")
RE_DUP = re.compile(r"dup-content:\s+(?P<file>\S+)")
RE_DONE = re.compile(r"Batch done:.*?session=(?P<sess>\S*).*")
RE_SESS_BATCH = re.compile(r"@(?P<batch>[0-9]{8}-[0-9]{6})\s*$")


class LogIndex(object):
    def __init__(self):
        self.wake_by_batch = {}     # batch -> {ts, target, files[], n}
        self.wake_no_batch = []     # 旧格式（无批号）Waking 行
        self.route_by_file = {}     # file -> [(ts, req, accepted, reason)]
        self.from_by_file = {}      # file -> [(ts, fs)]
        self.dead_files = {}        # file -> [ts]
        self.dup_files = {}         # file -> [ts]
        self.deferring = []         # [(ts, n)]
        self.max_ts = None
        self.lines = 0

    def bind(self, dt, body):
        self.lines += 1
        if dt is not None and (self.max_ts is None or dt > self.max_ts):
            self.max_ts = dt
        m = RE_WAKE.search(body)
        if m:
            files = [x.strip() for x in m.group("files").split(",") if x.strip()]
            item = {"ts": dt, "target": (m.group("target") or "").strip(),
                    "files": files, "n": int(m.group("n"))}
            bid = m.group("batch")
            if bid:
                self.wake_by_batch[bid] = item
            else:
                self.wake_no_batch.append(item)
        m = RE_ROUTE.search(body)
        if m:
            self.route_by_file.setdefault(m.group("file"), []).append(
                (dt, m.group("req"), bool(m.group("ok")), (m.group("reason") or "").strip()))
        m = RE_FROM.search(body)
        if m:
            self.from_by_file.setdefault(m.group("file"), []).append((dt, m.group("fs")))
        m = RE_DEAD.search(body)
        if m:
            self.dead_files.setdefault(m.group("file"), []).append(dt)
        m = RE_DEFER.search(body)
        if m:
            self.deferring.append((dt, int(m.group("n"))))
        m = RE_DUP.search(body)
        if m:
            self.dup_files.setdefault(m.group("file"), []).append(dt)
        m = RE_DONE.search(body)
        if m:
            sess = m.group("sess") or ""
            mb = RE_SESS_BATCH.search(sess)
            if mb:
                self.wake_by_batch.setdefault(mb.group("batch"), {"ts": dt, "target": "",
                                                                  "files": [], "n": -1})
                self.wake_by_batch[mb.group("batch")]["done_session"] = sess

    def feed(self, path):
        with open_text(path) as fh:
            for line in fh:
                s = line.rstrip("\r\n")
                if not s.strip():
                    continue
                m = RE_LINE_TS.match(s)
                if m:
                    self.bind(naive(parse_ts(m.group("ts"))), m.group("rest"))
                else:
                    self.bind(None, s)

    # ---- 证据查询（带时间提示）
    def route_near(self, name, ref_dt):
        """从 ROUTE 行反推 route_reason（真实侧记录缺字段时用）。"""
        rows = self.route_by_file.get(name) or []
        if not rows:
            return None, None
        best = None
        for ts, req, accepted, reason in rows:
            gap = None if (ref_dt is None or ts is None) else abs(dt_gap_seconds(ref_dt, ts))
            if best is None or (gap is not None and (best[1] is None or gap < best[1])):
                best = ((reason or ("ok" if accepted else None)), gap)
        return best[0], ("watch.log(ROUTE 行, Δ=%ss)" % int(best[1]) if best[1] is not None
                         else "watch.log(ROUTE 行)")

    def from_near(self, name, ref_dt):
        rows = self.from_by_file.get(name) or []
        if not rows:
            return None, None
        best = None
        for ts, fs in rows:
            gap = None if (ref_dt is None or ts is None) else abs(dt_gap_seconds(ref_dt, ts))
            if best is None or (gap is not None and (best[1] is None or gap < best[1])):
                best = (fs, gap)
        return best[0], "watch.log(FROM 行)"


# ================================================================ 现役 req/fb/fs 反推
class RoutingSim(object):
    """模拟 PS v5.2.1 的 req/fb/fs 计数（每信一次、跨批去重）。"""

    def __init__(self):
        self.seen_req = set()
        self.seen_fb = set()
        self.seen_fs = set()

    def derive(self, files, eff_base):
        notes = []
        req = fb = fs = 0
        partial = False
        for f in files:
            if not isinstance(f, dict):
                continue
            name = str(f.get("file", ""))
            if "route_reason" not in f:
                partial = True
                continue
            key = name + "|" + str(f.get("sha256", ""))
            rr = norm_route(f.get("route_reason"))
            has_req = bool(rr) and rr != "no-request"
            tgt = "" if f.get("target_session") is None else str(f.get("target_session"))
            if has_req:
                if key not in self.seen_req:
                    req += 1
                    self.seen_req.add(key)
                cond = (rr != "ok")
                if eff_base is not None:
                    cond = cond or (eff_base != tgt)
                if cond and key not in self.seen_fb:
                    fb += 1
                    self.seen_fb.add(key)
            if f.get("from_session"):
                if key not in self.seen_fs:
                    fs += 1
                    self.seen_fs.add(key)
        if partial:
            notes.append("部分文件缺 route_reason 字段（旧版记录），计数为下界")
        return req, fb, fs, notes


# ================================================================ 对照主体
class Parity(object):
    def __init__(self, runs_path, shadow_path, log_path=None, state_path=None):
        self.runs_path = runs_path
        self.shadow_path = shadow_path
        self.log_path = log_path
        self.state_path = state_path

        self.real_batches = {}
        self.real_events = []
        self.real_bad = []
        self.shadow_batches = {}
        self.shadow_files = []
        self.shadow_preds = []
        self.shadow_bad = []
        self.log = None
        self.state = None
        self.state_notes = []

        self.real_occs = []       # 现役逐封出现记录
        self.decisions = []       # 影子逐封决策
        self.rows = []            # 逐封对照结果
        self.counts = {}          # 计数对照结果
        self.soft = []            # 软性差异清单
        self.unpaired_live = []   # 现役有处理、影子无决策
        self.batch_align = []     # 批级软性对齐明细
        self.batch_count_note = ""

    # ---------------- 读入
    def load(self):
        recs, bad = load_jsonl(self.runs_path)
        self.real_bad = bad
        for r in recs:
            ev = r.get("event")
            if ev == "batch" and r.get("batch"):
                self.real_batches[str(r["batch"])] = r
            else:
                self.real_events.append(r)
        recs, bad = load_jsonl(self.shadow_path)
        self.shadow_bad = bad
        for r in recs:
            ev = r.get("event")
            if ev == "shadow-batch":
                bid = r.get("batch")
                if bid:
                    self.shadow_batches[str(bid)] = r
                else:
                    self.shadow_bad.append((0, "shadow-batch-without-batch-id", jshort(r)))
            elif ev == "shadow-file":
                self.shadow_files.append(r)
            elif ev == "shadow-verdict-pred":
                self.shadow_preds.append(r)
            else:
                self.shadow_bad.append((0, "unknown-shadow-event:" + str(ev), jshort(r)))
        if self.log_path:
            self.log = LogIndex()
            self.log.feed(self.log_path)
        if self.state_path:
            try:
                self.state = load_json(self.state_path)
            except Exception as exc:  # noqa: BLE001
                self.state_notes.append("watch-state.json 读取失败：%s" % exc)
                self.state = None

    # ---------------- 索引
    @staticmethod
    def _names_of(rec):
        out_ = []
        for f in rec.get("files") or []:
            if isinstance(f, dict) and f.get("file"):
                out_.append(str(f["file"]))
        return out_

    def _dt_of(self, bid, rec):
        return naive(parse_ts(rec.get("ts"))) or parse_batch_id(bid)

    def _real_eff_base(self, real, bid):
        if self.log and bid in self.log.wake_by_batch:
            tgt = self.log.wake_by_batch[bid].get("target")
            if tgt:
                return tgt, "watch.log(Waking target)"
        sb = real.get("session_base")
        if sb:
            return str(sb), "runs.jsonl(session_base)"
        for h in real.get("hop_sessions") or []:
            b = parse_hop_base(h)
            if b:
                return b, "runs.jsonl(hop_sessions[0])"
        sess = str(real.get("session") or "")
        if "@" in sess:
            return sess.split("@", 1)[0], "runs.jsonl(session 派生)"
        return None, None

    def build_index(self):
        # 现役逐封出现记录
        for bid, r in self.real_batches.items():
            dt = self._dt_of(bid, r)
            for f in r.get("files") or []:
                if not (isinstance(f, dict) and f.get("file")):
                    continue
                self.real_occs.append({
                    "file": str(f["file"]), "sha": str(f.get("sha256") or ""),
                    "batch": bid, "ts": dt, "frec": f, "brec": r,
                })
        self.real_occs.sort(key=lambda o: (o["ts"] or _dt.datetime.min, o["batch"], o["file"]))
        # 影子逐封决策：批内 files + 逐文件事件
        for bid, b in self.shadow_batches.items():
            dt = self._dt_of(bid, b)
            for f in b.get("files") or []:
                if not (isinstance(f, dict) and f.get("file")):
                    continue
                self.decisions.append({
                    "file": str(f["file"]), "sha": str(f.get("sha256") or ""),
                    "pred": f.get("predicted_action"), "ts": dt, "source": "shadow-batch",
                    "batch": bid, "route_reason": f.get("route_reason"),
                    "target_session": f.get("target_session"),
                    "from_session": f.get("from_session"),
                    "has_route": "route_reason" in f,
                    "has_target": "target_session" in f,
                    "has_from": "from_session" in f,
                    "batch_base": b.get("session_base"),
                    "would_wake": as_bool(b.get("would_wake")),
                })
        for ev in self.shadow_files:
            self.decisions.append({
                "file": str(ev.get("file") or ""), "sha": str(ev.get("sha256") or ""),
                "pred": ev.get("predicted_action"), "ts": naive(parse_ts(ev.get("ts"))),
                "source": "shadow-file", "batch": None,
                "route_reason": None, "target_session": None, "from_session": None,
                "has_route": "route_reason" in ev, "has_target": "target_session" in ev,
                "has_from": "from_session" in ev, "batch_base": None,
                "reason": ev.get("reason"),
            })
        self.decisions.sort(key=lambda d: (d["ts"] or _dt.datetime.min, d["file"], d["source"]))
        self.evidence_end = None
        for o in self.real_occs:
            if o["ts"] is not None and (self.evidence_end is None or o["ts"] > self.evidence_end):
                self.evidence_end = o["ts"]
        if self.log and self.log.max_ts is not None:
            if self.evidence_end is None or self.log.max_ts > self.evidence_end:
                self.evidence_end = self.log.max_ts

    # ---------------- 证据检索
    def _occs_for(self, dec):
        name, sha = dec["file"], dec["sha"]
        hits = []
        for o in self.real_occs:
            if o["file"] == name:
                hits.append(o)
            elif sha and o["sha"] and o["sha"].lower().startswith(sha.lower()[:12]):
                hits.append(o)
        return hits

    def _dup_evidence(self, name, sha, ref_dt=None):
        if self.log and name in self.log.dup_files:
            return True, "watch.log(dup-content 行)"
        for e in self.real_events:
            if str(e.get("event")) != "dup-content":
                continue
            em = str(e.get("file") or "")
            esha = str(e.get("sha256") or "")
            if em == name or (sha and esha and esha.lower().startswith(sha.lower()[:12])):
                return True, "runs.jsonl(dup-content 事件)"
        return False, None

    def _dead_evidence(self, name, sha=None):
        if self.log and name in self.log.dead_files:
            return True, "watch.log(DEAD LETTER 行)"
        for r in self.real_batches.values():
            for f in r.get("files") or []:
                if isinstance(f, dict) and str(f.get("file")) == name \
                        and classify_real_action(f.get("action")) == "dead-letter":
                    return True, "runs.jsonl(action=dead)"
        return False, None

    def _budget_evidence(self, ref_dt, hours=1):
        if not self.log:
            return False, "未提供 --log，预算告警不可查"
        if not self.log.deferring:
            return False, "watch.log 未见「deferring N file(s)」（预算告警）行"
        if ref_dt is None:
            return True, "watch.log 有预算告警行（时间戳不可比）"
        for dt, n in self.log.deferring:
            if dt is not None and abs(dt_gap_seconds(ref_dt, dt)) <= hours * 3600:
                return True, "watch.log 预算告警（deferring %d file(s)，±%dh 内）" % (n, hours)
        return False, "watch.log 预算告警行不在 ±%dh 内" % hours

    def _real_route(self, occ, dec):
        """现役侧 route_reason（记录优先，缺失时用 ROUTE 行反推）。"""
        frec = occ["frec"]
        if "route_reason" in frec and frec.get("route_reason") is not None:
            return norm_route(frec.get("route_reason")), "runs.jsonl"
        if self.log:
            v, src = self.log.route_near(occ["file"], occ["ts"])
            if v is not None:
                return norm_route(v), src
        return None, None

    def _real_from(self, occ):
        frec = occ["frec"]
        if "from_session" in frec and frec.get("from_session") is not None:
            return ("" if frec.get("from_session") is None else str(frec.get("from_session"))), "runs.jsonl"
        if self.log:
            v, src = self.log.from_near(occ["file"], occ["ts"])
            if v is not None:
                return v, src
        return None, None

    # ---------------- 主对照
    def run_compare(self):
        self.build_index()
        self.compare_decisions()
        self.compare_counts()
        self.soft_batch_report()

    def _mk(self, field, status, real, shadow, note):
        return {"field": field, "status": status, "real": real, "shadow": shadow, "note": note}

    def compare_decisions(self):
        used = set()
        for dec in self.decisions:
            occs = self._occs_for(dec)
            occs = [o for o in occs if id(o) not in used]
            occs.sort(key=lambda o: abs(dt_gap_seconds(dec["ts"], o["ts"])) if (
                dec["ts"] is not None and o["ts"] is not None) else 10 ** 9)
            pair = occs[0] if occs else None
            if pair is not None:
                used.add(id(pair))
            row = self.assess(dec, pair, occs)
            self.rows.append(row)
        for o in self.real_occs:
            if id(o) not in used:
                self.unpaired_live.append({
                    "file": o["file"], "sha": o["sha"][:12], "batch": o["batch"],
                    "ts": o["ts"].strftime("%Y-%m-%d %H:%M:%S") if o["ts"] else None,
                    "action": o["frec"].get("action"),
                    "shadow_has_decision": any(d["file"] == o["file"] for d in self.decisions),
                })

    def assess(self, dec, pair, occs):
        name = dec["file"]
        row = {
            "file": name, "sha": dec["sha"][:12],
            "shadow": {"predicted_action": dec["pred"], "ts": _fmt_dt(dec["ts"]),
                       "source": dec["source"], "batch": dec["batch"],
                       "route_reason": norm_route(dec["route_reason"]),
                       "target_session": _s_or_empty(dec["target_session"], dec["has_target"]),
                       "from_session": _s_or_empty(dec["from_session"], dec["has_from"])},
            "live": None, "checks": [], "hard": [], "soft": [], "timing": [],
            "unknown": [], "match": [],
        }
        if pair is not None:
            row["live"] = {"batch": pair["batch"], "ts": _fmt_dt(pair["ts"]),
                           "sha": pair["sha"][:12], "action": pair["frec"].get("action"),
                           "verdict": pair["frec"].get("verdict")}

        def add(chk):
            row["checks"].append(chk)
            if chk["status"] == SEV_DIFF:
                row["hard"].append(chk)
            elif chk["status"] == SEV_TIMING:
                row["timing"].append(chk)
            elif chk["status"] == SEV_UNKNOWN:
                row["unknown"].append(chk)
            elif chk["status"] == SEV_WARN:
                row["soft"].append(chk)
            else:
                row["match"].append(chk)

        ref_dt = dec["ts"] or (pair["ts"] if pair else None)
        in_win = [o for o in occs if ref_dt is None or o["ts"] is None
                  or abs(dt_gap_seconds(ref_dt, o["ts"])) <= MATCH_WINDOW_SECONDS]
        win_ids = set(id(x) for x in in_win)
        outside = [o for o in occs if id(o) not in win_ids]

        # ---- A4 是否被处理 / 动作类别
        pred = dec["pred"]
        if pred not in SHADOW_PRED_ACTIONS and pred is not None:
            add(self._mk("processed", SEV_UNKNOWN, None, pred,
                         "影子 predicted_action 取值不在约定集内"))
        elif pred is None:
            add(self._mk("processed", SEV_UNKNOWN, None, None, "影子未写 predicted_action"))
        elif pred == "wake":
            if pair is not None:
                add(self._mk("processed", SEV_MATCH, pair["frec"].get("action"), pred,
                             "现役批次 %s 含该件（action=%s；verdict 不参与判等）"
                             % (pair["batch"], pair["frec"].get("action"))))
            else:
                gap_end = dt_gap_seconds(dec["ts"], self.evidence_end) if (
                    dec["ts"] is not None and self.evidence_end is not None) else None
                if gap_end is not None and gap_end <= PROCESS_GRACE_SECONDS:
                    add(self._mk("processed", SEV_TIMING, None, pred,
                                 "影子判唤醒，现役证据内未见该件；距证据末端仅 %ds（≤%ds，"
                                 "可能仍在处理中/证据未及）" % (int(gap_end), PROCESS_GRACE_SECONDS)))
                else:
                    add(self._mk("processed", SEV_DIFF, None, pred,
                                 "待查：现役未处理 —— 影子有决策，但 runs.jsonl/watch.log 内"
                                 "找不到该文件的任何批次（且已超出 %ds 宽限）" % PROCESS_GRACE_SECONDS))
        elif pred == "dup-archive":
            found, src = self._dup_evidence(name, dec["sha"], ref_dt)
            if found:
                add(self._mk("processed", SEV_MATCH, src, pred, "现役有 dup 证据"))
            elif in_win:
                add(self._mk("processed", SEV_DIFF, self._occs_desc(in_win), pred,
                             "影子判内容重复不唤醒，现役同窗却拣入该件并处理"))
            else:
                gap_end = dt_gap_seconds(dec["ts"], self.evidence_end) if (
                    dec["ts"] is not None and self.evidence_end is not None) else None
                if gap_end is not None and gap_end <= PROCESS_GRACE_SECONDS:
                    add(self._mk("processed", SEV_TIMING, None, pred,
                                 "影子判内容重复；现役暂无 dup 证据（距证据末端 %ds，"
                                 "可能仍在处理中）" % int(gap_end)))
                else:
                    add(self._mk("processed", SEV_DIFF, None, pred,
                                 "待查：现役无 dup 分流证据（runs.jsonl 无 dup-content、"
                                 "watch.log 无 dup-content 行）"))
        elif pred == "dead-letter":
            found, src = self._dead_evidence(name, dec["sha"])
            if found:
                add(self._mk("processed", SEV_MATCH, src, pred, "现役有 dead 证据"))
            elif in_win:
                add(self._mk("processed", SEV_DIFF, self._occs_desc(in_win), pred,
                             "影子判 dead-letter，现役同窗却正常拣信处理"))
            else:
                add(self._mk("processed", SEV_TIMING, None, pred,
                             "影子判 dead-letter；现役窗口内无该件处理记录、也无 DEAD LETTER 行"
                             "（可能窗口未覆盖/未达 attempts 上限）"))
        elif pred == "defer-budget":
            found, bnote = self._budget_evidence(ref_dt)
            btxt = "；预算佐证：%s" % bnote
            if in_win:
                add(self._mk("processed", SEV_TIMING, self._occs_desc(in_win), pred,
                             "影子判预算押后，现役同窗却有批次处理该件（时序待查：预算窗滚动/时钟差，"
                             "不判硬失败）%s" % btxt))
            elif pair is not None:
                add(self._mk("processed", SEV_TIMING, self._occs_desc([pair]), pred,
                             "影子判预算押后，现役在时间窗外处理过该件（时序待查）%s" % btxt))
            else:
                add(self._mk("processed", SEV_MATCH, None, pred,
                             "现役该时窗内无该件批次 —— 与预算押后一致%s" % btxt))
        elif pred in ("hold", "no-op"):
            if in_win:
                add(self._mk("processed", SEV_DIFF, self._occs_desc(in_win), pred,
                             "影子判 %s 不动件，现役同窗却已拣入并处理" % pred))
            elif pair is not None:
                add(self._mk("processed", SEV_TIMING, self._occs_desc([pair]), pred,
                             "影子判 %s；现役在时间窗外处理过该件（时序待查：hold 到期/重投递）" % pred))
            else:
                add(self._mk("processed", SEV_MATCH, None, pred,
                             "现役无该件处理记录 —— 与 %s 一致" % pred))

        # ---- A1/A2/A3 字段对照（只在该封被现役处理过时才有现役值）
        if pair is not None:
            r_route, r_route_src = self._real_route(pair, dec)
            s_route = norm_route(dec["route_reason"])
            if r_route is None:
                add(self._mk("route_reason", SEV_UNKNOWN, None, s_route,
                             "现役无 route_reason（记录缺字段且日志无 ROUTE 行）"))
            elif not dec["has_route"]:
                add(self._mk("route_reason", SEV_UNKNOWN, r_route, None, "影子未写 route_reason"))
            elif s_route is None:
                add(self._mk("route_reason", SEV_UNKNOWN, r_route, "null",
                             "影子 route_reason 为 null（未判定）"))
            else:
                add(self._mk("route_reason", SEV_MATCH if r_route == s_route else SEV_DIFF,
                             r_route, s_route, "现役来源：%s" % (r_route_src or "?")))

            if "target_session" not in pair["frec"]:
                add(self._mk("target_session", SEV_UNKNOWN, None, dec["target_session"],
                             "现役记录无 target_session 字段（v5.3 前旧格式）"))
            elif not dec["has_target"]:
                add(self._mk("target_session", SEV_UNKNOWN, None, None,
                             "影子未写 target_session 字段"))
            else:
                r_tgt = "" if pair["frec"].get("target_session") is None else str(pair["frec"].get("target_session"))
                s_tgt = _s_or_empty(dec["target_session"], True)
                add(self._mk("target_session", SEV_MATCH if r_tgt == s_tgt else SEV_DIFF,
                             r_tgt, s_tgt, "解析后的目标会话（无效请求为 \"\"）"))

            r_fs, r_fs_src = self._real_from(pair)
            if r_fs is None:
                add(self._mk("from_session", SEV_UNKNOWN, None, dec["from_session"],
                             "现役无 from_session（记录缺字段且日志无 FROM 行）"))
            elif not dec["has_from"]:
                add(self._mk("from_session", SEV_UNKNOWN, r_fs, None, "影子未写 from_session"))
            else:
                s_fs = _s_or_empty(dec["from_session"], True)
                add(self._mk("from_session", SEV_MATCH if r_fs == s_fs else SEV_DIFF,
                             r_fs, s_fs, "现役来源：%s" % (r_fs_src or "?")))

            # ---- A5 逐封计数口径（req/fb/fs 每位对照；租赁/回退等运行时因素不算硬差异）
            ck = self._per_file_counts(dec, pair)
            if ck is not None:
                add(ck)

            # ---- 软项：内容指纹 / 配对时间差
            ok = sha_compatible(pair["sha"], dec["sha"])
            if ok is False:
                add(self._mk("sha256", SEV_WARN, pair["sha"][:12], dec["sha"][:12],
                             "两侧内容指纹不同（软项：可能配对到不同版本，建议人工核）"))
            if dec["ts"] is not None and pair["ts"] is not None:
                gap = abs(dt_gap_seconds(dec["ts"], pair["ts"]))
                if gap > MATCH_WINDOW_SECONDS:
                    add(self._mk("pair-time", SEV_WARN, _fmt_dt(pair["ts"]), _fmt_dt(dec["ts"]),
                                 "配对时间差 %ds > %ds（时序：影子事件驱动 vs 现役轮询）"
                                 % (int(gap), MATCH_WINDOW_SECONDS)))

        # ---- 可选：裁决预测（信息项）
        for p in self.shadow_preds:
            if str(p.get("file")) != name:
                continue
            if dec["batch"] is not None and str(p.get("batch")) not in (None, "", dec["batch"]):
                continue
            exp = p.get("expected_verdict")
            if exp is None or pair is None:
                continue
            real_v = str(pair["frec"].get("verdict") or "")
            if real_v == str(exp):
                add(self._mk("verdict", SEV_MATCH, real_v, exp, "裁决预测一致（信息项）"))
            else:
                add(self._mk("verdict", SEV_WARN, real_v, exp,
                             "裁决预测差异不计入 FAIL（影子看不见 AI 裁决）"))

        # ---- 其余现役出现（重试/重投递）
        for o in outside:
            add(self._mk("extra-occurrence", SEV_WARN, "%s@%s" % (o["batch"], _fmt_dt(o["ts"])),
                         None, "同一文件在现役侧另有处理记录（重试/重投递，时序）"))
        return row

    @staticmethod
    def _occs_desc(occs):
        return ", ".join("%s(action=%s)" % (o["batch"], o["frec"].get("action")) for o in occs[:3])

    @staticmethod
    def _contrib(route, target, from_val, base):
        """PS v5.2.1 口径的逐封 req/fb/fs 贡献（0/1 每位）。"""
        rr = norm_route(route)
        has_req = bool(rr) and rr != "no-request"
        req = 1 if has_req else 0
        fb = 0
        if has_req:
            tgt = "" if target is None else str(target)
            if rr != "ok" or (base is not None and base != tgt):
                fb = 1
        fs = 1 if from_val else 0
        return {"req": req, "fb": fb, "fs": fs}

    def _per_file_counts(self, dec, pair):
        """逐封计数口径对照（硬性 A5 的逐封实现）。
        影子按「影子字段 + 批内 session_base」算，现役按「runs 字段 + 生效 base（日志 target）」
        算；两者不一致 → 决策差异；若现役发生租赁/回退（运行时不可预判）→ 时序项。"""
        if dec["source"] != "shadow-batch" or pair is None:
            return None
        if not (dec["has_route"] and dec["has_target"] and dec["has_from"]):
            return None
        frec = pair["frec"]
        if "route_reason" not in frec or "target_session" not in frec or "from_session" not in frec:
            return None
        r_eff, _src = self._real_eff_base(pair["brec"], pair["batch"])
        s_eff = dec["batch_base"]
        s_eff = str(s_eff) if s_eff not in (None, "") else None
        s = self._contrib(dec["route_reason"], dec["target_session"],
                          bool(_s_or_empty(dec["from_session"], True)), s_eff)
        r = self._contrib(frec.get("route_reason"), frec.get("target_session"),
                          bool(frec.get("from_session")), r_eff)
        txt = "req=%d fb=%d fs=%d" % (s["req"], s["fb"], s["fs"])
        rt_txt = "req=%d fb=%d fs=%d" % (r["req"], r["fb"], r["fs"])
        if s == r:
            return self._mk("counts", SEV_MATCH, rt_txt, txt, "逐封计数口径一致（req/fb/fs）")
        runtime = (classify_real_action(frec.get("action")) == "wait"
                   or bool(pair["brec"].get("fallback")))
        if runtime:
            return self._mk("counts", SEV_TIMING, rt_txt, txt,
                            "逐封计数口径不同（现役发生租赁/回退，运行时不可预判，不判硬失败）")
        return self._mk("counts", SEV_DIFF, rt_txt, txt,
                        "逐封计数口径不一致（req/fb/fs 每位对照；现役生效 base=%s）" % jshort(r_eff))

    # ---------------- 计数对照（A5）
    def compare_counts(self):
        win_lo, win_hi = None, None
        sh_ts = [self._dt_of(k, b) for k, b in self.shadow_batches.items()]
        sh_ts = [t for t in sh_ts if t is not None]
        if sh_ts:
            win_lo = min(sh_ts) - _dt.timedelta(seconds=MATCH_WINDOW_SECONDS)
            win_hi = max(sh_ts) + _dt.timedelta(seconds=MATCH_WINDOW_SECONDS)
        s_req = s_fb = s_fs = 0
        s_batches_in = []
        for bid, b in self.shadow_batches.items():
            dt = self._dt_of(bid, b)
            inside = (win_lo is None or dt is None or win_lo <= dt <= win_hi)
            if b.get("req") is not None:
                s_req += as_int(b.get("req")) or 0
            if b.get("fb") is not None:
                s_fb += as_int(b.get("fb")) or 0
            if b.get("fs") is not None:
                s_fs += as_int(b.get("fs")) or 0
            if inside:
                s_batches_in.append(bid)

        sim = RoutingSim()
        r_req = r_fb = r_fs = 0
        r_batches_in = []
        all_req = all_fb = all_fs = 0
        # v5.3 前格式检测：runs 缺 route_reason/target_session/from_session 字段时，
        # 反推计数为下界、不可硬性比较 → 对应字段对照降级为「证据缺口」（回归：T76）
        miss_win = {"route": False, "target": False, "from": False}
        miss_all = {"route": False, "target": False, "from": False}
        for bid in sorted(self.real_batches.keys()):
            r = self.real_batches[bid]
            eff, _src = self._real_eff_base(r, bid)
            files = [f for f in (r.get("files") or []) if isinstance(f, dict)]
            if not files:
                continue
            miss = {"route": any("route_reason" not in f for f in files),
                    "target": any("target_session" not in f for f in files),
                    "from": any("from_session" not in f for f in files)}
            for k in miss_all:
                miss_all[k] = miss_all[k] or miss[k]
            req, fb, fs, _notes = sim.derive(files, eff)
            all_req += req
            all_fb += fb
            all_fs += fs
            dt = self._dt_of(bid, r)
            if win_lo is None or dt is None or (win_lo <= dt <= win_hi):
                r_req += req
                r_fb += fb
                r_fs += fs
                r_batches_in.append(bid)
                for k in miss_win:
                    miss_win[k] = miss_win[k] or miss[k]

        checks = []
        # 覆盖集合：窗口内两侧各自涉及的「信」
        s_files = set()
        for bid in s_batches_in:
            s_files.update(self._names_of(self.shadow_batches[bid]))
        r_files = set()
        for bid in r_batches_in:
            r_files.update(self._names_of(self.real_batches[bid]))
        same_cover = (s_files == r_files)
        field_miss = {"req": miss_win["route"],
                      "fb": miss_win["route"] or miss_win["target"],
                      "fs": miss_win["from"]}
        for field, sv, rv in (("req", s_req, r_req), ("fb", s_fb, r_fb), ("fs", s_fs, r_fs)):
            if sv == rv:
                st, note = SEV_MATCH, "窗口内增量：影子累计 vs 现役反推（已模拟每信去重）"
            elif field_miss[field]:
                st, note = (SEV_UNKNOWN, "现役 runs 为 v5.3 前格式（缺 route_reason/target_session/"
                                         "from_session 之一），该字段反推为下界、不可硬性比较 —— 证据缺口，"
                                         "不计 FAIL；现役升级至 v5.3+ 后本项自动恢复硬性对照")
            elif same_cover:
                st, note = SEV_DIFF, ("窗口内增量不一致（两侧覆盖的信集合相同，属硬性差异）："
                                      "影子累计 vs 现役反推（已模拟每信去重）")
            else:
                st, note = (SEV_WARN, "窗口内增量不同，但两侧覆盖的信集合不同"
                                       "（影子 %d 封 / 现役 %d 封）—— 覆盖差异，不计 FAIL；"
                                       "逐封计数口径见各封明细"
                                       % (len(s_files), len(r_files)))
            checks.append(self._mk("counts." + field, st, rv, sv, note))
        st_routing = {}
        if self.state:
            rt = self.state.get("_routing") if isinstance(self.state, dict) else None
            if isinstance(rt, dict):
                st_routing = {"req": as_int(rt.get("req")), "fb": as_int(rt.get("fb")),
                              "fs": as_int(rt.get("fs"))}
        self.counts = {
            "window": {"from": _fmt_dt(win_lo), "to": _fmt_dt(win_hi),
                       "note": "阴影覆盖窗 ±%ds；窗口内求和" % MATCH_WINDOW_SECONDS},
            "shadow": {"req": s_req, "fb": s_fb, "fs": s_fs, "batches": len(s_batches_in)},
            "live_window": {"req": r_req, "fb": r_fb, "fs": r_fs, "batches": len(r_batches_in)},
            "coverage": {"same": same_cover, "shadow_files": sorted(s_files),
                         "live_files": sorted(r_files),
                         "shadow_only": sorted(s_files - r_files),
                         "live_only": sorted(r_files - s_files)},
            "live_derived_all": {"req": all_req, "fb": all_fb, "fs": all_fs,
                                 "batches": len(self.real_batches),
                                 "note": "runs.jsonl 全量反推（含窗口外；用于与 state 交叉核对）"},
            "live_state_routing": st_routing,
            "live_format_partial": {"window": dict(miss_win), "all": dict(miss_all),
                                    "note": "现役 runs 缺 v5.3+ 字段检测（缺字段 → 对应计数对照降级为证据缺口，不计 FAIL）"},
            "checks": checks,
        }

    # ---------------- 软性：批分组 / 批号 / 批数 / 批级字段
    def soft_batch_report(self):
        soft = self.soft
        nb_real = len(self.real_batches)
        nb_shadow = len(self.shadow_batches)
        self.batch_count_note = "批数：现役 %d 批 / 影子 %d 批%s" % (
            nb_real, nb_shadow, "" if nb_real == nb_shadow else "（差异属时序预期）")
        if nb_real != nb_shadow:
            soft.append({"kind": "batch-count", "status": SEV_WARN,
                         "note": "批数差异（时序预期）：现役 %d 批 vs 影子 %d 批 —— "
                                 "影子事件驱动（逐封成批）vs 现役 10s 轮询（可合并）"
                                 % (nb_real, nb_shadow)})

        # 分组：以文件为轴，看它在两侧分别与谁同批
        def group_of(recs):
            g = {}
            for bid, r in recs.items():
                for n in self._names_of(r):
                    g[n] = bid
            return g

        rgroup = group_of(self.real_batches)
        sgroup = group_of(self.shadow_batches)
        rows = []
        # 影子批内多封、现役拆开（或反之）
        for bid, b in sorted(self.shadow_batches.items()):
            names = self._names_of(b)
            if len(names) < 2:
                continue
            live_batches = sorted(set(rgroup.get(n) for n in names if rgroup.get(n)))
            if len(live_batches) > 1:
                rows.append({"side": "shadow", "batch": bid, "files": names,
                             "peers": live_batches,
                             "note": "影子把 %d 封合成一批，现役拆成 %d 批（时序预期差异）"
                                     % (len(names), len(live_batches))})
        for bid, r in sorted(self.real_batches.items()):
            names = self._names_of(r)
            if len(names) < 2:
                continue
            sh_batches = sorted(set(sgroup.get(n) for n in names if sgroup.get(n)))
            if len(sh_batches) > 1:
                rows.append({"side": "live", "batch": bid, "files": names,
                             "peers": sh_batches,
                             "note": "现役把 %d 封合并成一批（%s），影子拆成 %d 批"
                                     "（时序预期差异：影子逐封成批 / 现役 10s 轮询）"
                                     % (len(names), bid, len(sh_batches))})
        for x in rows:
            x["status"] = SEV_WARN
        soft.extend(rows)

        # 批级软性对齐（文件重叠 + ±180s）
        for rbid, r in sorted(self.real_batches.items(), key=lambda kv: kv[0]):
            r_dt = self._dt_of(rbid, r)
            r_names = set(self._names_of(r))
            r_base, r_src = self._real_eff_base(r, rbid)
            for sbid, s in sorted(self.shadow_batches.items()):
                s_dt = self._dt_of(sbid, s)
                s_names = set(self._names_of(s))
                if not (r_names & s_names):
                    continue
                if r_dt is not None and s_dt is not None and \
                        abs(dt_gap_seconds(r_dt, s_dt)) > MATCH_WINDOW_SECONDS:
                    continue
                item = {"kind": "batch-align", "real_batch": rbid, "shadow_batch": sbid,
                        "ts_delta_s": None if (r_dt is None or s_dt is None)
                        else int(dt_gap_seconds(r_dt, s_dt)),
                        "overlap": sorted(r_names & s_names), "status": SEV_WARN, "notes": []}
                s_base = s.get("session_base")
                s_base = str(s_base) if s_base not in (None, "") else ""
                if r_base and s_base and r_base != s_base:
                    item["notes"].append("session_base 差异：现役 %s（%s） vs 影子 %s（软项，"
                                         "批分组不同时属时序预期，需人工核）"
                                         % (r_base, r_src, s_base))
                plan_bases = []
                for x in (s.get("hop_plan") or []):
                    bx = str(x).split("@", 1)[0]
                    if bx and bx not in plan_bases:
                        plan_bases.append(bx)
                if not plan_bases:
                    for x in (s.get("chain") or []):
                        bx = str(x).split("@", 1)[0]
                        if bx and bx not in plan_bases:
                            plan_bases.append(bx)
                real_bases = [bb for bb in (parse_hop_base(h) for h in (r.get("hop_sessions") or [])) if bb]
                if real_bases and plan_bases and real_bases != plan_bases[: len(real_bases)]:
                    item["notes"].append("chain 差异：现役 hop_sessions=%s vs 影子 hop_plan(去批号)=%s"
                                         "（软项）" % (real_bases, plan_bases))
                r_req = "" if r.get("requested") is None else str(r.get("requested"))
                s_req = "" if s.get("requested") is None else str(s.get("requested"))
                if r_req != s_req:
                    item["notes"].append("requested 差异：现役 %s vs 影子 %s"
                                         "（软项：批分组不同→首个被拣文件不同，时序预期）"
                                         % (jshort(r_req), jshort(s_req)))
                rw = r.get("would_wake")
                sw = as_bool(s.get("would_wake"))
                if sw is not None and sw is not True:
                    item["notes"].append("影子 would_wake=%s（软项）" % jshort(sw))
                item["note"] = "；".join(item["notes"]) if item["notes"] else "批级字段一致（软项）"
                self.batch_align.append(item)
        # 批号 / 派生名批号（逐封附注）
        for row in self.rows:
            sb = row["shadow"].get("batch")
            lb = (row["live"] or {}).get("batch")
            if sb and lb and sb != lb:
                row["soft"].append(self._mk(
                    "batch-id", SEV_WARN, lb, sb,
                    "批号不同属预期（影子在自身扫描时刻生成批号；配对键=文件集合+时间窗）"))

    # ---------------- 汇总
    def summary(self):
        hard = sum(len(r["hard"]) for r in self.rows)
        softn = sum(len(r["soft"]) for r in self.rows) \
            + len(self.batch_align) + len([s for s in self.soft if s.get("status") == SEV_WARN])
        timing = sum(len(r["timing"]) for r in self.rows)
        unknown = sum(len(r["unknown"]) for r in self.rows)
        compared = sum(1 for r in self.rows if r.get("live"))
        cnt_checks = self.counts.get("checks", [])
        cnt_fail = sum(1 for c in cnt_checks if c["status"] == SEV_DIFF)
        cnt_warn = sum(1 for c in cnt_checks if c["status"] == SEV_WARN)
        cnt_unk = sum(1 for c in cnt_checks if c["status"] == SEV_UNKNOWN)
        d = {
            "real_batches": len(self.real_batches),
            "real_other_events": len(self.real_events),
            "real_bad_lines": len(self.real_bad),
            "shadow_batches": len(self.shadow_batches),
            "shadow_file_events": len(self.shadow_files),
            "shadow_verdict_preds": len(self.shadow_preds),
            "shadow_bad_lines": len(self.shadow_bad),
            "decisions_total": len(self.decisions),
            "decisions_matched": compared,
            "decisions_unmatched": len(self.decisions) - compared,
            "unpaired_live": len(self.unpaired_live),
            "hard_failures": hard,
            "counts_failures": cnt_fail,
            "counts_notes": cnt_warn,
            "counts_unknown": cnt_unk,
            "soft_diffs": softn,
            "timing_pending": timing,
            "unknowns": unknown,
            "counts_ok": all(c["status"] == SEV_MATCH for c in cnt_checks),
            "verdict": None,
        }
        if hard > 0 or cnt_fail > 0:
            d["verdict"] = "FAIL"
        elif len(self.decisions) == 0:
            d["verdict"] = "NO-DATA"
        else:
            d["verdict"] = "PASS"
        return d

    # ---------------- 输出
    def to_json(self):
        rows = []
        for r in self.rows:
            row = dict(r)
            for key in ("checks", "hard", "soft", "timing", "unknown", "match"):
                row[key] = [dict(c, file=r["file"]) for c in r.get(key, [])]
            rows.append(row)
        return {
            "tool": TOOL, "version": VERSION, "generated_at": _now_str(),
            "inputs": {"runs": self.runs_path, "shadow": self.shadow_path,
                       "log": self.log_path, "state": self.state_path},
            "summary": self.summary(),
            "per_file": rows,
            "counts": self.counts,
            "soft": {"batch_grouping": [s for s in self.soft if s.get("kind") != "batch-align"],
                     "batch_align": self.batch_align},
            "unpaired_live": self.unpaired_live,
            "state_notes": self.state_notes,
            "malformed": {
                "runs_bad_lines": [{"line": a, "error": b, "excerpt": c} for a, b, c in self.real_bad],
                "shadow_bad_lines": [{"line": a, "error": b, "excerpt": c} for a, b, c in self.shadow_bad],
            },
            "limitations": LIMITATIONS,
        }

    def to_md(self):
        s = self.summary()
        L = []
        L.append("# 影子对照报告（%s v%s）" % (TOOL, VERSION))
        L.append("")
        L.append("- 生成时间：%s" % _now_str())
        L.append("- 现役证据链：`%s`（批 %d / 其他事件 %d / 坏行 %d）"
                 % (self.runs_path, s["real_batches"], s["real_other_events"], s["real_bad_lines"]))
        L.append("- 影子决策日志：`%s`（批 %d / 逐文件事件 %d / 裁决预测 %d / 坏行 %d）"
                 % (self.shadow_path, s["shadow_batches"], s["shadow_file_events"],
                    s["shadow_verdict_preds"], s["shadow_bad_lines"]))
        L.append("- 人读日志：`%s`；现役 state：`%s`"
                 % (self.log_path or "（未提供）", self.state_path or "（未提供/未找到）"))
        L.append("")
        L.append("## 结论：**%s**（只依据硬性一致项）" % s["verdict"])
        L.append("")
        L.append("| 口径 | 值 |")
        L.append("| --- | --- |")
        L.append("| 逐封决策（影子） | %d 条；其中现役有对应处理 %d 条、无对应处理 %d 条 |"
                 % (s["decisions_total"], s["decisions_matched"], s["decisions_unmatched"]))
        L.append("| **硬性差异（FAIL 依据）** | **%d**（其中计数口径 %d） |"
                 % (s["hard_failures"] + s["counts_failures"], s["counts_failures"]))
        L.append("| 计数对照（req/fb/fs 增量） | %s |" % _counts_label(s))
        L.append("| 软性差异（时序预期，不计 FAIL） | %d |" % s["soft_diffs"])
        L.append("| 时序待查（不计 FAIL） | %d |" % s["timing_pending"])
        L.append("| 证据缺口（无法判定） | %d |" % s["unknowns"])
        L.append("| 现役有处理、影子无决策 | %d 封 |" % s["unpaired_live"])
        L.append("")
        if s["verdict"] == "PASS":
            L.append("> PASS：逐封硬性项（route_reason / target_session / from_session / 是否被处理 / "
                     "计数增量）无差异。")
        elif s["verdict"] == "FAIL":
            L.append("> FAIL：存在硬性差异或「待查：现役未处理」，见「硬性差异清单」。")
        else:
            L.append("> NO-DATA：没有可对照的逐封决策。")
        L.append("")
        L.append("## 表① 逐封决策对照（硬性项）")
        L.append("")
        L.append("| 文件 | 影子预判 | route_reason | target_session | from_session | 现役处理 | 判定 |")
        L.append("| --- | --- | --- | --- | --- | --- | --- |")
        for r in self.rows:
            L.append("| `%s` | %s | %s | %s | %s | %s | %s |" % (
                r["file"], _cell_pred(r),
                _cell_cmp(r, "route_reason"), _cell_cmp(r, "target_session"),
                _cell_cmp(r, "from_session"), _cell_proc(r), _cell_verdict(r)))
        if not self.rows:
            L.append("| — | — | — | — | — | — | （无逐封决策） |")
        L.append("")
        L.append("> 单元格：`一致值` 或 `影 X ≠ 真 Y`；`—` = 无值/未对照；`⚠` = 证据缺口或时序。")
        L.append("")
        L.append("## 表② 计数对照（req/fb/fs 增量）")
        L.append("")
        L.append("窗口：%s → %s（%s）" % (self.counts.get("window", {}).get("from"),
                                        self.counts.get("window", {}).get("to"),
                                        self.counts.get("window", {}).get("note", "")))
        L.append("")
        L.append("| 计数 | 影子累计（窗口内） | 现役增量（窗口内，反推） | 判定 |")
        L.append("| --- | --- | --- | --- |")
        for c in self.counts.get("checks", []):
            if c["status"] == SEV_MATCH:
                verdict = "一致"
            elif c["status"] == SEV_DIFF:
                verdict = "**不一致（硬性）**"
            elif c["status"] == SEV_UNKNOWN:
                verdict = "证据缺口（不计 FAIL）"
            else:
                verdict = "覆盖差异（不计 FAIL）"
            L.append("| %s | %s | %s | %s |" % (c["field"], jshort(c["shadow"]), jshort(c["real"]),
                                                verdict))
        L.append("")
        cov = self.counts.get("coverage", {})
        L.append("- 覆盖：影子 %d 封 / 现役 %d 封（信集合%s）；影子独有 %s；现役独有 %s"
                 % (len(cov.get("shadow_files") or []), len(cov.get("live_files") or []),
                    "相同" if cov.get("same") else "不同",
                    jshort(cov.get("shadow_only"), 200), jshort(cov.get("live_only"), 200)))
        lw = self.counts.get("live_window", {})
        L.append("- 窗口内批数：影子 %s / 现役 %s（%s）"
                 % (self.counts.get("shadow", {}).get("batches"), lw.get("batches"),
                    self.batch_count_note))
        st = self.counts.get("live_state_routing") or {}
        da = self.counts.get("live_derived_all", {})
        if st:
            L.append("- 现役 watch-state.json `_routing`（累计）：req=%s fb=%s fs=%s；"
                     "本工具全量反推：req=%s fb=%s fs=%s（累计值仅作交叉核对，不参与 FAIL）"
                     % (st.get("req"), st.get("fb"), st.get("fs"),
                        da.get("req"), da.get("fb"), da.get("fs")))
        L.append("")
        L.append("## 表③ 软性差异清单（时序预期，不计 FAIL）")
        L.append("")
        L.append("| 类别 | 对象 | 说明 |")
        L.append("| --- | --- | --- |")
        for x in self.soft:
            if x.get("kind") == "batch-count":
                L.append("| 批数 | 全体 | %s |" % x.get("note"))
            elif x.get("kind") == "batch-align":
                continue
            else:
                L.append("| 批分组 | `%s` | %s |" % (x.get("batch"), x.get("note")))
        for x in self.batch_align:
            L.append("| 批级对齐 | 现役 `%s` ⇄ 影子 `%s` | %s |"
                     % (x.get("real_batch"), x.get("shadow_batch"), x.get("note")))
        for r in self.rows:
            for c in r["soft"]:
                if c["field"] in ("batch-id", "pair-time", "sha256"):
                    L.append("| 逐封附注 | `%s` | %s：%s |" % (r["file"], c["field"], c["note"]))
        if not self.soft and not self.batch_align:
            L.append("| — | — | （无） |")
        L.append("")
        L.append("> 表③ 的差异属于「影子事件驱动（亚秒级）vs 现役 10 秒轮询」的时序产物："
                 "批分组、批号、批数不同**不构成决策不一致**。")
        L.append("")
        L.append("## 硬性差异清单（FAIL 依据）")
        L.append("")
        n = 0
        for r in self.rows:
            for c in r["hard"]:
                n += 1
                L.append("%d. **`%s`** ｜ %s：影子 `%s` vs 现役 `%s` —— %s"
                         % (n, r["file"], c["field"], jshort(c["shadow"]), jshort(c["real"]),
                            c["note"]))
        if n == 0:
            L.append("（无）")
        L.append("")
        L.append("## 时序待查（不计 FAIL）")
        L.append("")
        t = 0
        for r in self.rows:
            for c in r["timing"]:
                t += 1
                L.append("- **`%s`** ｜ %s：%s" % (r["file"], c["field"], c["note"]))
        if t == 0:
            L.append("（无）")
        L.append("")
        L.append("## 证据缺口（无法判定，不计 FAIL）")
        L.append("")
        u = 0
        for r in self.rows:
            for c in r["unknown"]:
                u += 1
                L.append("- **`%s`** ｜ %s：%s" % (r["file"], c["field"], c["note"]))
        if u == 0:
            L.append("（无）")
        L.append("")
        L.append("## 现役有处理、影子无决策")
        L.append("")
        if self.unpaired_live:
            L.append("| 文件 | 现役批 | 时间 | action | 影子是否有该文件决策 |")
            L.append("| --- | --- | --- | --- | --- |")
            for o in self.unpaired_live:
                L.append("| `%s` | `%s` | %s | %s | %s |"
                         % (o["file"], o["batch"], o["ts"], o["action"],
                            "有（配对给了其它出现记录）" if o["shadow_has_decision"] else "**无**"))
        else:
            L.append("（无）")
        L.append("")
        L.append("## 附录：逐封明细")
        L.append("")
        for r in self.rows:
            L.append("### `%s`（影子预判 %s；%s）" % (r["file"], jshort(r["shadow"].get("predicted_action")),
                                                     r["shadow"].get("source")))
            L.append("")
            L.append("| 字段 | 状态 | 现役 | 影子 | 说明 |")
            L.append("| --- | --- | --- | --- | --- |")
            for c in r["checks"]:
                L.append("| %s | %s | `%s` | `%s` | %s |"
                         % (c["field"], c["status"], jshort(c["real"]), jshort(c["shadow"]), c["note"]))
            L.append("")
        L.append("## 局限性（本工具测不到的差异）")
        L.append("")
        for i, x in enumerate(LIMITATIONS, 1):
            L.append("%d. %s" % (i, x))
        L.append("")
        return "\n".join(L)


def _fmt_dt(dt):
    if dt is None:
        return None
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def _counts_label(s):
    """计数对照的一句话状态（含硬性/覆盖差异区分；v5.3 前格式为证据缺口）。"""
    if s["counts_ok"]:
        return "一致"
    if s["counts_failures"]:
        return "**硬性不一致 %d 项**" % s["counts_failures"]
    if s.get("counts_unknown"):
        return "证据缺口 %d 项（现役 v5.3 前格式；不计 FAIL）" % s["counts_unknown"]
    return "覆盖/分组差异 %d 项（不计 FAIL）" % s["counts_notes"]


def _cell_pred(r):
    pred = r["shadow"].get("predicted_action")
    if not r.get("live"):
        return "`%s`（现役无对应）" % pred
    return "`%s`" % pred


def _cell_cmp(r, field):
    got = None
    for c in r["checks"]:
        if c["field"] == field:
            got = c
    if got is None:
        return "—"
    if got["status"] == SEV_UNKNOWN:
        return "⚠ 证据缺口"
    rv, sv = got["real"], got["shadow"]
    if rv == sv:
        return "`%s`" % ("" if rv is None or rv == "" else rv)
    return "影 `%s` ≠ 真 `%s`" % (jshort(sv, 40), jshort(rv, 40))


def _cell_proc(r):
    got = None
    for c in r["checks"]:
        if c["field"] == "processed":
            got = c
    if got is None:
        return "—"
    pred = r["shadow"].get("predicted_action")
    if got["status"] == SEV_MATCH:
        if r.get("live"):
            return "已处理（%s）" % got["real"]
        return {"dup-archive": "dup 分流（现役有 dup 证据）",
                "dead-letter": "dead-letter（现役有 dead 证据）",
                "defer-budget": "预算押后（同窗无批）",
                "hold": "未动件（现役无处理记录）",
                "no-op": "no-op（现役无处理记录）"}.get(pred, "与预判一致")
    if got["status"] == SEV_DIFF:
        return "**未处理 / 类别不符**"
    if got["status"] == SEV_TIMING:
        return "时序待查"
    return "⚠"


def _cell_verdict(r):
    if r["hard"]:
        return "**差异**"
    if r["timing"]:
        return "时序待查"
    if r["unknown"] and not r.get("live") and r["shadow"].get("predicted_action") == "wake":
        return "⚠ 证据缺口"
    return "一致"


# ================================================================ 控制台
def print_console(p, max_list):
    s = p.summary()
    out("=" * 78)
    out("影子对照分析器 %s v%s   （只读：不改任何输入）" % (TOOL, VERSION))
    out("=" * 78)
    out("现役侧 runs : 批 %d / 其他事件 %d / 坏行 %d" % (s["real_batches"], s["real_other_events"],
                                                        s["real_bad_lines"]))
    out("影子侧 shadow: 批 %d / 逐文件事件 %d / 裁决预测 %d / 坏行 %d"
        % (s["shadow_batches"], s["shadow_file_events"], s["shadow_verdict_preds"],
           s["shadow_bad_lines"]))
    out("逐封决策：%d 条（现役有对应处理 %d / 无对应处理 %d）"
        % (s["decisions_total"], s["decisions_matched"], s["decisions_unmatched"]))
    out("-" * 78)
    if p.rows:
        out("%-34s %-14s %-6s %-6s %s" % ("文件", "影子预判", "硬差异", "时序", "现役处理"))
        for r in p.rows:
            out("%-34s %-14s %-6d %-6d %s"
                % (r["file"][:34], jshort(r["shadow"].get("predicted_action"), 14),
                   len(r["hard"]), len(r["timing"]),
                   (r.get("live") or {}).get("batch") or "—"))
    else:
        out("（无逐封决策）")
    out("-" * 78)
    n = 0
    for r in p.rows:
        for c in r["hard"]:
            n += 1
            if n <= max_list:
                out("HARD [%s] %s: 影子=%s | 现役=%s | %s"
                    % (r["file"], c["field"], jshort(c["shadow"], 60), jshort(c["real"], 60), c["note"]))
    if n == 0:
        if s["counts_failures"]:
            out("逐封硬性差异：无（但计数口径有 %d 条硬性不一致）" % s["counts_failures"])
        else:
            out("硬性差异：无")
    elif n > max_list:
        out("（另有 %d 条硬性差异未展开，见 --md/--json）" % (n - max_list))
    cnt = p.counts.get("checks", [])
    out("计数对照（窗口内增量）：影子 req/fb/fs=%s/%s/%s | 现役=%s/%s/%s | %s"
        % (p.counts.get("shadow", {}).get("req"), p.counts.get("shadow", {}).get("fb"),
           p.counts.get("shadow", {}).get("fs"),
           p.counts.get("live_window", {}).get("req"), p.counts.get("live_window", {}).get("fb"),
           p.counts.get("live_window", {}).get("fs"),
           _counts_label(s) if cnt else "（无）"))
    out("硬性差异合计 %d 条（逐封 %d + 计数口径 %d）"
        % (s["hard_failures"] + s["counts_failures"], s["hard_failures"], s["counts_failures"]))
    out("软性差异 %d 条（时序预期）/ 时序待查 %d 处 / 证据缺口 %d 处 / 现役有处理影子无决策 %d 封"
        % (s["soft_diffs"], s["timing_pending"], s["unknowns"], s["unpaired_live"]))
    out("=" * 78)
    out("结论: %s（只依据硬性一致项）" % s["verdict"])
    out("=" * 78)


# ================================================================ main
def die(msg, code=2):
    out(msg)
    return code


def discover_state(runs_path, log_path):
    cands = []
    base = os.path.dirname(os.path.abspath(runs_path))
    cands.append(os.path.join(base, "watch-state.json"))
    if log_path:
        cands.append(os.path.join(os.path.dirname(os.path.abspath(log_path)), "watch-state.json"))
    for c in cands:
        if os.path.isfile(c):
            return c
    return None


def write_text(path, text):
    d = os.path.dirname(os.path.abspath(path))
    if d and not os.path.isdir(d):
        os.makedirs(d)
    with io.open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="parity-check.py",
        description="影子哨兵决策日志 × 现役 PS 哨兵证据链 逐封对照（只读）")
    ap.add_argument("--runs", required=True, help="现役 runs.jsonl 路径")
    ap.add_argument("--shadow", required=True, help="影子 shadow-decisions.jsonl 路径")
    ap.add_argument("--log", default=None, help="现役 watch.log（可选，用于唤醒/路由/dup/dead 佐证）")
    ap.add_argument("--state", default=None,
                    help="现役 watch-state.json（可选；默认在 runs.jsonl 同目录自动探测，用于 _routing 交叉核对）")
    ap.add_argument("--json", dest="json_out", default=None, help="机器可读输出路径（可选）")
    ap.add_argument("--md", dest="md_out", default=None, help="人类可读 Markdown 输出路径（可选）")
    ap.add_argument("--max-list", type=int, default=20, help="控制台最多展开的硬性差异条数（默认 20）")
    ap.add_argument("--version", action="version", version="%s %s" % (TOOL, VERSION))
    args = ap.parse_args(argv)

    if not os.path.isfile(args.runs):
        return die("[输入错误] 现役证据链不存在：%s\n"
                   "  → 确认哨兵是否跑过（runs.jsonl 由 watch-comms.ps1 写入）。\n"
                   "  → 合成样例自测：python tests\\selftest.py" % args.runs)
    if not os.path.isfile(args.shadow):
        return die("[输入待产] 影子决策日志尚不存在：%s\n"
                   "  → Python 影子哨兵还没跑过，或 shadow 输出路径不对（约定见 SHADOW-FORMAT.md）。\n"
                   "  → 工具本身可用合成样例验证：python tests\\selftest.py" % args.shadow)
    if args.log and not os.path.isfile(args.log):
        out("[提示] --log 指向的文件不存在，忽略日志佐证：%s" % args.log)
        args.log = None
    if args.state and not os.path.isfile(args.state):
        out("[提示] --state 指向的文件不存在，跳过 _routing 交叉核对：%s" % args.state)
        args.state = None
    if not args.state:
        args.state = discover_state(args.runs, args.log)

    p = Parity(args.runs, args.shadow, args.log, args.state)
    try:
        p.load()
        p.run_compare()
    except Exception as exc:  # noqa: BLE001
        import traceback
        return die("[内部错误] 对照过程异常：%s\n%s" % (exc, traceback.format_exc(limit=3)))

    if not p.decisions and not p.real_batches:
        return die("[输入待产] 两侧都没有可用记录：\n  现役 %s\n  影子 %s" % (args.runs, args.shadow))

    print_console(p, args.max_list)
    if args.md_out:
        write_text(args.md_out, p.to_md())
        out("[已写入] %s" % os.path.abspath(args.md_out))
    if args.json_out:
        write_text(args.json_out, json.dumps(p.to_json(), ensure_ascii=False, indent=2) + "\n")
        out("[已写入] %s" % os.path.abspath(args.json_out))

    s = p.summary()
    if s["verdict"] == "PASS":
        return 0
    if s["verdict"] == "FAIL":
        return 1
    return 3


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        pass
    sys.exit(main())
