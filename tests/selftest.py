#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
selftest.py —— parity-check 自测（3 个阶段，全部断言真实执行结果）

阶段 1  合成样例 ok/     —— 期望 PASS、0 硬性差异（含批分组软性差异演示）
阶段 2  合成样例 diff3/  —— 期望 FAIL、恰好 3 处硬性差异（且必须是注入的那 3 处）
阶段 3  真实数据形状演练 —— 用 D:\\comms-tools\\runs.jsonl 的真实批记录镜像出一份影子日志
        （仅用于验证工具对真实记录形状/旧格式字段的吃入能力；这不是 parity 证明）

用法：
    python tests/selftest.py            # 在 py-sentinel 目录或 tests 目录下均可
退出码：0 = 全部通过；1 = 有断言失败。
"""

import io
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CHECK = os.path.join(ROOT, "parity-check.py")
SAMPLES = os.path.join(HERE, "parity-samples")
OUT = os.path.join(HERE, "_out")
REAL_RUNS = os.path.join("D:\\comms-tools", "runs.jsonl")
REAL_LOG = os.path.join("D:\\comms-tools", "watch.log")
REAL_STATE = os.path.join("D:\\comms-tools", "watch-state.json")

FAILED = []


def log(msg):
    sys.stdout.write(msg + "\n")


def check(cond, msg):
    mark = "PASS" if cond else "FAIL"
    log("  [%s] %s" % (mark, msg))
    if not cond:
        FAILED.append(msg)


def run_checker(runs, shadow, log_path=None, state=None, tag="run", extra=None):
    js = os.path.join(OUT, tag + ".json")
    md = os.path.join(OUT, tag + ".md")
    cmd = [sys.executable, CHECK, "--runs", runs, "--shadow", shadow,
           "--json", js, "--md", md]
    if log_path:
        cmd += ["--log", log_path]
    if state:
        cmd += ["--state", state]
    if extra:
        cmd += list(extra)
    log("$ " + " ".join(_q(x) for x in cmd))
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    out = p.stdout.decode("utf-8", "replace")
    log(out.rstrip())
    data = None
    if os.path.isfile(js):
        with io.open(js, encoding="utf-8") as fh:
            data = json.load(fh)
    return p.returncode, out, data, js, md


def _q(s):
    return '"%s"' % s if " " in s else s


def hard_set(data):
    return sorted((row["file"], h["field"]) for row in data["per_file"] for h in row["hard"])


def stage1():
    log("")
    log("=" * 78)
    log("阶段 1：合成样例 ok/ —— 期望 PASS / 0 硬性差异")
    log("=" * 78)
    rc, out_, data, js, md = run_checker(
        os.path.join(SAMPLES, "ok", "runs.jsonl"),
        os.path.join(SAMPLES, "ok", "shadow-decisions.jsonl"),
        os.path.join(SAMPLES, "ok", "watch.log"), tag="ok")
    check(data is not None, "生成了机器可读 JSON：%s" % js)
    check(os.path.isfile(md), "生成了 Markdown 报告：%s" % md)
    if not data:
        return
    s = data["summary"]
    check(rc == 0, "退出码 = 0（实得 %s）" % rc)
    check(s["verdict"] == "PASS", "结论 = PASS（实得 %s）" % s["verdict"])
    check(s["hard_failures"] == 0, "硬性差异 = 0（实得 %d）" % s["hard_failures"])
    check(s["counts_failures"] == 0, "计数口径硬性差异 = 0")
    check(s["counts_ok"], "计数对照 req/fb/fs 一致（覆盖集合相同）")
    check(s["decisions_total"] == 8, "逐封决策 = 8（实得 %d）" % s["decisions_total"])
    check(any(o["file"] == "z-early.md" for o in data["unpaired_live"]),
          "「现役有处理、影子无决策」含 z-early.md")
    grp = [x for x in data["soft"]["batch_grouping"]
           if x.get("kind") not in ("batch-count",) and x.get("side") == "live"]
    check(len(grp) >= 1, "报出「现役合并成批 / 影子拆批」的时序预期软项（实得 %d 条）" % len(grp))
    aligns = data["soft"]["batch_align"]
    check(len(aligns) >= 3, "批级软性对齐条目 ≥3（实得 %d）" % len(aligns))
    c = {x["field"]: x for x in data["counts"]["checks"]}
    check(c["counts.req"]["shadow"] == 3 and c["counts.req"]["real"] == 3, "req：影子 3 = 现役 3")
    check(c["counts.fb"]["shadow"] == 2 and c["counts.fb"]["real"] == 2, "fb：影子 2 = 现役 2")
    check(c["counts.fs"]["shadow"] == 1 and c["counts.fs"]["real"] == 1, "fs：影子 1 = 现役 1")


def stage2():
    log("")
    log("=" * 78)
    log("阶段 2：合成样例 diff3/ —— 期望 FAIL / 恰好 3 处硬性差异")
    log("=" * 78)
    rc, out_, data, js, md = run_checker(
        os.path.join(SAMPLES, "diff3", "runs.jsonl"),
        os.path.join(SAMPLES, "diff3", "shadow-decisions.jsonl"),
        os.path.join(SAMPLES, "diff3", "watch.log"), tag="diff3")
    if not data:
        check(False, "生成了机器可读 JSON：%s" % js)
        return
    s = data["summary"]
    got = hard_set(data)
    expected = sorted([
        ("a-to-b-one.md", "processed"),
        ("e-to-b-bad-target.md", "route_reason"),
        ("q-to-b-never.md", "processed"),
    ])
    check(rc == 1, "退出码 = 1（实得 %s）" % rc)
    check(s["verdict"] == "FAIL", "结论 = FAIL（实得 %s）" % s["verdict"])
    check(s["hard_failures"] == 3, "硬性差异恰好 3 处（实得 %d）" % s["hard_failures"])
    check(got == expected, "差异定位精确匹配注入的 3 处\n    期望 %s\n    实得 %s" % (expected, got))
    check(s["counts_failures"] == 0,
          "计数口径无硬性不一致（覆盖差异另计；实得 %d）" % s["counts_failures"])
    notes = [h["note"] for row in data["per_file"] for h in row["hard"]]
    check(any("待查：现役未处理" in n for n in notes), "含「待查：现役未处理」判定")


def stage3():
    log("")
    log("=" * 78)
    log("阶段 3：真实数据形状演练（快照镜像影子日志；非 parity 证明）")
    log("=" * 78)
    if not os.path.isfile(REAL_RUNS):
        log("  [SKIP] 真实 runs.jsonl 不存在：%s" % REAL_RUNS)
        return
    # 冻结快照：避免与正在运行的哨兵/影子赛跑（对照期间输入不再变化）
    snap_dir = os.path.join(OUT, "snapshot")
    if not os.path.isdir(snap_dir):
        os.makedirs(snap_dir)
    snap_runs = os.path.join(snap_dir, "runs.jsonl")
    snap_log = os.path.join(snap_dir, "watch.log")
    _copy(REAL_RUNS, snap_runs)
    if os.path.isfile(REAL_LOG):
        _copy(REAL_LOG, snap_log)
    mirror = os.path.join(OUT, "shadow-from-real.jsonl")
    n = build_mirror(snap_runs, snap_log, mirror)
    log("  已由真实 runs.jsonl 快照镜像出影子日志：%s（%d 行）" % (mirror, n))
    rc, out_, data, js, md = run_checker(
        snap_runs, mirror, snap_log if os.path.isfile(snap_log) else None,
        REAL_STATE if os.path.isfile(REAL_STATE) else None, tag="realshape")
    if not data:
        check(False, "真实数据形状演练生成了 JSON")
        return
    s = data["summary"]
    check(rc == 0, "退出码 = 0（真实记录形状全部吃入、无硬性差异；实得 %s）" % rc)
    check(s["hard_failures"] + s["counts_failures"] == 0,
          "硬性差异 = 0（逐封 %d + 计数 %d）" % (s["hard_failures"], s["counts_failures"]))
    log("  说明：legacy 批（v5.1/v5.2 记录缺 route_reason/target_session 字段）应落「证据缺口」；")
    log("        实测 证据缺口 = %d 处，时序待查 = %d 处，软性差异 = %d 条"
        % (s["unknowns"], s["timing_pending"], s["soft_diffs"]))


def _copy(src, dst):
    with io.open(src, "rb") as fh:
        data = fh.read()
    with io.open(dst, "wb") as fh:
        fh.write(data)


def build_mirror(runs_path, log_path, out_path):
    """由真实 runs.jsonl（+watch.log 的 ROUTE/FROM/dup 行）镜像出一份影子日志。
    仅用于形状演练：验证工具能吃下真实/legacy 记录形状（不是 parity 证明）。"""
    sys.path.insert(0, ROOT)
    import importlib.util
    spec = importlib.util.spec_from_file_location("parity_check", CHECK)
    pc = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pc)
    recs, _bad = pc.load_jsonl(runs_path)
    log = pc.LogIndex()
    if os.path.isfile(log_path):
        log.feed(log_path)
    sim = pc.RoutingSim()
    lines = []
    for r in recs:
        ev = r.get("event")
        if ev == "dup-content":
            lines.append({"event": "shadow-file", "ts": r.get("ts"), "file": r.get("file"),
                          "sha256": r.get("sha256"), "predicted_action": "dup-archive",
                          "reason": "镜像：现役 dup-content 事件"})
            continue
        if ev != "batch" or not r.get("batch"):
            continue
        bid = str(r["batch"])
        eff = r.get("session_base")
        if not eff:
            for h in r.get("hop_sessions") or []:
                b = pc.parse_hop_base(h)
                if b:
                    eff = b
                    break
        if not eff:
            sess = str(r.get("session") or "")
            eff = sess.split("@", 1)[0] if "@" in sess else ""
        eff = eff or None
        files = [f for f in (r.get("files") or []) if isinstance(f, dict)]
        req, fb, fs, _n = sim.derive(files, eff)
        sfiles = []
        for f in files:
            name = str(f.get("file"))
            route = f.get("route_reason")
            if route is None and log:
                route, _src = log.route_near(name, pc.parse_ts(r.get("ts")))
            frm = f.get("from_session")
            if frm is None and log:
                frm, _src = log.from_near(name, pc.parse_ts(r.get("ts")))
            sfiles.append({"file": name, "sha256": f.get("sha256"),
                           "route_reason": route,
                           "target_session": f.get("target_session"),
                           "from_session": frm, "predicted_action": "wake"})
            v = str(f.get("verdict") or "")
            if v in ("done", "skip", "fail"):
                lines.append({"event": "shadow-verdict-pred", "batch": bid,
                              "file": name, "expected_verdict": v})
        lines.append({"event": "shadow-batch", "ts": r.get("ts"), "batch": bid,
                      "session_base": eff,
                      "session": ("%s@%s" % (eff, bid)) if eff else "",
                      "requested": r.get("requested") if r.get("requested") is not None else "",
                      "chain": [eff] if eff else [],
                      "hop_plan": [("%s@%s" % (eff, bid))] if eff else [],
                      "req": req, "fb": fb, "fs": fs,
                      "budget_before": 0, "budget_after": 0, "deferred": 0,
                      "would_wake": True, "files": sfiles})
    if not os.path.isdir(OUT):
        os.makedirs(OUT)
    with io.open(out_path, "w", encoding="utf-8", newline="") as fh:
        for x in lines:
            fh.write(json.dumps(x, ensure_ascii=False, separators=(",", ":")) + "\n")
    return len(lines)


def main():
    if not os.path.isfile(CHECK):
        log("工具不存在：%s" % CHECK)
        return 1
    # 先重生成样例（保证样例与生成器一致）
    mk = os.path.join(HERE, "make-samples.py")
    if os.path.isfile(mk):
        p = subprocess.run([sys.executable, mk], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        log(p.stdout.decode("utf-8", "replace").rstrip())
    stage1()
    stage2()
    stage3()
    log("")
    log("=" * 78)
    if FAILED:
        log("自测结论：FAIL（%d 条断言未通过）" % len(FAILED))
        for m in FAILED:
            log("  - %s" % m)
        return 1
    log("自测结论：全部通过（阶段 1/2/3 断言全绿）")
    return 0


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        pass
    sys.exit(main())
