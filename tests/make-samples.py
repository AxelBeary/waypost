#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
make-samples.py —— 生成 parity-check 的合成对照样例（tests/parity-samples/）

产出两份样例（「现役 runs.jsonl + watch.log」×「影子 shadow-decisions.jsonl」）：

  ok/     期望 PASS、0 硬性差异。覆盖：
          · 影子事件驱动（逐封成批，批号与现役不同）vs 现役合并成批（e+f 一批）——批分组差异属「时序预期」软项
          · 逐封硬性项全等：route_reason / target_session / from_session / 是否被处理
          · 计数增量全等：影子 req3 fb2 fs1 ⇔ 现役窗口内反推 req3 fb2 fs1
          · 动作类别：dup-archive（现役 dup-content 佐证）、hold（现役无记录）、
            dead-letter（现役 DEAD LETTER 佐证）、defer-budget（现役同窗无批 + 预算告警佐证）
          · 现役有处理、影子无决策（z-early.md，早于影子覆盖时段）
  diff3/  期望 FAIL、恰好 3 处硬性差异：
          1) [route_reason] e-to-b-bad-target.md：影子 not-in-whitelist vs 现役 never-external
          2) [processed]    a-to-b-one.md：影子 predicted_action=hold，现役同窗已拣入并处理
          3) [processed]    q-to-b-never.md：影子有唤醒决策，现役全窗口无该文件（待查：现役未处理）

只写 tests/parity-samples/ 下的文件，不碰任何真实数据。
用法：python make-samples.py
"""

import copy
import io
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
OUT_ROOT = os.path.join(HERE, "parity-samples")

SHA = {
    "z": "022c7299c73c4417c384f00e77f76924978f4dc80200fad331cbc6cf351dd1cb",
    "a": "9049a8a67eec4fb43226fb344108c8903c18b7831e3bce7357e16368bac673b3",
    "e": "1a05f30e025583c3c1ed8dfe87d6685cc0b01ab133b5193851604e8685929075",
    "f": "1121ae1ae2942423222638020cf31ba765e05eb6426623cfe186586a56e32ebf",
    "i": "ce3fe56cd162b67f132d02107a51f95f8f4903d6070b55f0f26a846fad3405d8",
    "h": "5595efc78583f6cba0b97ef34fe64f71f439c1f00fb7dd1d03732fa10ff4bf96",
    "k": "af02141770bae1c2f5eb1817068dfe458cc5981a43b12bcb49dfb963d30ae66a",
    "d": "64f8252fce8bdd2c72a482e5f971c89ced8f6962068293e34f967d0ec45f0646",
    "q": "255131df8a19f7932e54e6f9d4e777568724ef6331009cef2571cf4ac4a0ee6e",
}


def real_batch(bid, ts, files, session_base, session, requested, seconds):
    return {
        "exit": None, "fallback": False, "seconds": seconds, "batch": bid,
        "verdictVia": "verdict", "ts": ts, "event": "batch", "files": files,
        "timedOut": False, "session_base": session_base, "session": session,
        "requested": requested, "hops": 1, "hop_sessions": ["1:comms-inbox=ran"],
        "ai_ran": True,
    }


def real_file(name, sha, verdict, action, route, target, frm, note=""):
    return {"file": name, "sha256": sha, "attempt": 1, "verdict": verdict,
            "via": "verdict", "note": note, "action": action,
            "route_reason": route, "target_session": target, "from_session": frm}


def build_runs(sha):
    return [
        # 现役 R0：早于影子覆盖时段（影子无该封决策 → 「现役有处理、影子无决策」段）
        real_batch("20260914-090000", "2026-09-14 09:01:10 +08:00",
                   [real_file("z-early.md", sha["z"], "done", "archived:ok", "ok",
                              "comms-inbox", "comms-inbox", "早期批（影子未覆盖时段）")],
                   "comms-inbox", "comms-inbox@20260914-090000", "comms-inbox", 40),
        # 现役 R1：a.md 常规批
        real_batch("20260914-100000", "2026-09-14 10:01:48 +08:00",
                   [real_file("a-to-b-one.md", sha["a"], "done", "archived:ok", "ok",
                              "comms-inbox", "comms-inbox", "常规成功批")],
                   "comms-inbox", "comms-inbox@20260914-100000", "comms-inbox", 108),
        # a.md 的 dup-content 事件（同内容重投递 → 分流不唤醒）
        {"ts": "2026-09-14 10:02:10 +08:00", "sha256": sha["a"], "file": "a-to-b-one.md",
         "event": "dup-content", "action": "dup"},
        # 现役 R2：e+f 合并成一批（10s 轮询抓到一起）；影子则各写一批 → 分组软性差异
        real_batch("20260914-100500", "2026-09-14 10:06:30 +08:00",
                   [real_file("e-to-b-bad-target.md", sha["e"], "done", "archived:ok",
                              "never-external", "", "", "指定会话在永不外发名单"),
                    real_file("f-to-b-prefix.md", sha["f"], "skip", "archived:ok",
                              "prefix-violation", "", "", "指定会话不满足前缀")],
                   "comms-inbox", "comms-inbox@20260914-100500", "comms-user-1", 61),
        # 现役 R3：无请求批
        real_batch("20260914-101200", "2026-09-14 10:13:00 +08:00",
                   [real_file("i-to-b-norc.md", sha["i"], "skip", "archived:ok",
                              "no-request", "", "", "无 Session 头")],
                   "comms-inbox", "comms-inbox@20260914-101200", "", 57),
    ]


def shadow_batch(bid, ts, base, requested, req, fb, fs, ww, files, bb=3, ba=4, deferred=0):
    return {
        "event": "shadow-batch", "ts": ts, "batch": bid, "session_base": base,
        "session": "%s@%s" % (base, bid), "requested": requested,
        "chain": ["comms-inbox", "comms-inbox-hd"],
        "hop_plan": ["%s@%s" % (base, bid), "comms-inbox-hd@%s" % bid],
        "req": req, "fb": fb, "fs": fs, "budget_before": bb, "budget_after": ba,
        "deferred": deferred, "would_wake": ww, "files": files,
    }


def shadow_file_entry(name, sha, route, target, frm, pred, reason=""):
    return {"file": name, "sha256": sha, "route_reason": route,
            "target_session": target, "from_session": frm,
            "predicted_action": pred, "reason": reason}


def build_shadow(sha):
    return [
        # 影子逐封成批（事件驱动）：批号与现役不同、时间接近
        shadow_batch("20260914-100002", "2026-09-14 10:00:02 +08:00", "comms-inbox",
                     "comms-inbox", 1, 0, 1, True,
                     [shadow_file_entry("a-to-b-one.md", sha["a"], "ok", "comms-inbox",
                                        "comms-inbox", "wake")]),
        shadow_batch("20260914-100457", "2026-09-14 10:04:57 +08:00", "comms-inbox",
                     "comms-user-1", 1, 1, 0, True,
                     [shadow_file_entry("e-to-b-bad-target.md", sha["e"], "never-external", "",
                                        "", "wake")]),
        shadow_batch("20260914-100458", "2026-09-14 10:04:58 +08:00", "comms-inbox",
                     "plain-fake", 1, 1, 0, True,
                     [shadow_file_entry("f-to-b-prefix.md", sha["f"], "prefix-violation", "",
                                        "", "wake")]),
        shadow_batch("20260914-101203", "2026-09-14 10:12:03 +08:00", "comms-inbox",
                     "", 0, 0, 0, True,
                     [shadow_file_entry("i-to-b-norc.md", sha["i"], "no-request", "", "",
                                        "wake")]),
        # 逐文件事件：不唤醒/不动件类预判
        {"event": "shadow-file", "ts": "2026-09-14 10:02:12 +08:00",
         "file": "a-to-b-one.md", "sha256": sha["a"],
         "predicted_action": "dup-archive", "reason": "内容指纹命中历史已处理"},
        {"event": "shadow-file", "ts": "2026-09-14 10:04:00 +08:00",
         "file": "h-to-b-pending.md", "sha256": sha["h"],
         "predicted_action": "hold", "reason": "同信在重试窗口内，不动件"},
        {"event": "shadow-file", "ts": "2026-09-14 10:06:50 +08:00",
         "file": "k-to-b-dead.md", "sha256": sha["k"],
         "predicted_action": "dead-letter", "reason": "attempts>=3，移入 dead-letter"},
        {"event": "shadow-file", "ts": "2026-09-14 10:08:00 +08:00",
         "file": "d-to-b-many.md", "sha256": sha["d"],
         "predicted_action": "defer-budget", "reason": "小时窗预算已满，押后"},
        # 可选：裁决预测（信息项）
        {"event": "shadow-verdict-pred", "batch": "20260914-100002",
         "file": "a-to-b-one.md", "expected_verdict": "done"},
        {"event": "shadow-verdict-pred", "batch": "20260914-100458",
         "file": "f-to-b-prefix.md", "expected_verdict": "skip"},
    ]


def build_log():
    return [
        "2026-09-14 09:00:00 Waking Hermes for 1 file(s) [batch=20260914-090000] target=comms-inbox: z-early.md",
        "2026-09-14 09:00:00 ROUTE: z-early.md requested 'comms-inbox' → accepted",
        "2026-09-14 09:01:10 Batch done: exit= seconds=40 timedOut=False session=comms-inbox@20260914-090000 requested=comms-inbox hops=1 hopSessions=1:comms-inbox=ran aiRan=True fallback=False verdictVia=verdict | z-early.md=done",
        "2026-09-14 10:00:00 Waking Hermes for 1 file(s) [batch=20260914-100000] target=comms-inbox: a-to-b-one.md",
        "2026-09-14 10:00:00 ROUTE: a-to-b-one.md requested 'comms-inbox' → accepted",
        "2026-09-14 10:00:00 FROM: a-to-b-one.md from-session 'comms-inbox'",
        "2026-09-14 10:01:48 Batch done: exit= seconds=108 timedOut=False session=comms-inbox@20260914-100000 requested=comms-inbox hops=1 hopSessions=1:comms-inbox=ran aiRan=True fallback=False verdictVia=verdict | a-to-b-one.md=done",
        "2026-09-14 10:02:10 dup-content: a-to-b-one.md (sha8=9049a8a6) → archive (dup); no wake",
        "2026-09-14 10:05:00 Waking Hermes for 2 file(s) [batch=20260914-100500] target=comms-inbox: e-to-b-bad-target.md, f-to-b-prefix.md",
        "2026-09-14 10:05:00 ROUTE: e-to-b-bad-target.md requested 'comms-user-1' invalid(never-external) → default",
        "2026-09-14 10:05:00 ROUTE: f-to-b-prefix.md requested 'plain-fake' invalid(prefix-violation) → default",
        "2026-09-14 10:05:00 FROM: e-to-b-bad-target.md from-session 'comms-inbox'",
        "2026-09-14 10:06:30 Batch done: exit= seconds=61 timedOut=False session=comms-inbox@20260914-100500 requested=comms-user-1 hops=1 hopSessions=1:comms-inbox=ran aiRan=True fallback=False verdictVia=verdict | e-to-b-bad-target.md=done f-to-b-prefix.md=skip",
        "2026-09-14 10:06:50 DEAD LETTER: k-to-b-dead.md (attempts=3)",
        "2026-09-14 10:07:30 WARN: hourly wake budget reached; deferring 1 file(s) (v5.2: state-change log; repeats suppressed)",
        "2026-09-14 10:12:00 Waking Hermes for 1 file(s) [batch=20260914-101200] target=comms-inbox: i-to-b-norc.md",
        "2026-09-14 10:12:55 Batch done: exit= seconds=57 timedOut=False session=comms-inbox@20260914-101200 requested= hops=1 hopSessions=1:comms-inbox=ran aiRan=True fallback=False verdictVia=verdict | i-to-b-norc.md=skip",
    ]


def inject_diff3(runs, shadow):
    """在 ok 基础上精确注入 3 处硬性差异。"""
    notes = []
    for b in shadow:
        if not isinstance(b.get("files"), list):
            continue
        if b.get("batch") == "20260914-100002":
            for f in b["files"]:
                if f["file"] == "a-to-b-one.md":
                    f["predicted_action"] = "hold"      # 差异 2
                    f["reason"] = "差分样例：影子误判为 hold"
                    notes.append("D2 processed: a-to-b-one.md 影子 predicted_action=hold（现役已处理）")
        if b.get("batch") == "20260914-100457":
            for f in b["files"]:
                if f["file"] == "e-to-b-bad-target.md":
                    f["route_reason"] = "not-in-whitelist"   # 差异 1
                    notes.append("D1 route_reason: e-to-b-bad-target.md 影子 not-in-whitelist vs 现役 never-external")
    # 差异 3：影子有唤醒决策、现役全窗口无该文件（无 Session 头 → 不影响计数）
    shadow.append(shadow_batch(
        "20260914-100800", "2026-09-14 10:08:00 +08:00", "comms-inbox", "",
        0, 0, 0, True,
        [shadow_file_entry("q-to-b-never.md", SHA["q"], "no-request", "", "", "wake")]))
    notes.append("D3 processed: q-to-b-never.md 影子有唤醒决策，现役无该文件（待查：现役未处理）")
    return notes


def write_sample(name, runs, shadow, log):
    d = os.path.join(OUT_ROOT, name)
    if not os.path.isdir(d):
        os.makedirs(d)
    with io.open(os.path.join(d, "runs.jsonl"), "w", encoding="utf-8", newline="") as fh:
        for r in runs:
            fh.write(json.dumps(r, ensure_ascii=False, separators=(",", ":")) + "\n")
    with io.open(os.path.join(d, "shadow-decisions.jsonl"), "w", encoding="utf-8", newline="") as fh:
        for r in shadow:
            fh.write(json.dumps(r, ensure_ascii=False, separators=(",", ":")) + "\n")
    with io.open(os.path.join(d, "watch.log"), "w", encoding="utf-8", newline="") as fh:
        fh.write("\r\n".join(log) + "\r\n")
    return d


def main():
    ok = (build_runs(SHA), build_shadow(SHA), build_log())
    d_ok = write_sample("ok", *ok)

    runs, shadow, log = copy.deepcopy(ok[0]), copy.deepcopy(ok[1]), list(ok[2])
    notes = inject_diff3(runs, shadow)
    d_d3 = write_sample("diff3", runs, shadow, log)

    print("已生成：")
    print("  %s  （期望 PASS / 0 硬性差异）" % d_ok)
    print("  %s （注入 %d 处硬性差异 → 期望 FAIL / 恰好 %d 处）" % (d_d3, len(notes), len(notes)))
    for n in notes:
        print("    - %s" % n)


if __name__ == "__main__":
    main()
