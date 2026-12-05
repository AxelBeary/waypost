#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""ro-check.py —— 只读与鲁棒性自证：
1) 冻结输入副本 → 跑 parity-check → 复核副本哈希未变（证明只读）；
2) 坏行影子日志（非法 JSON）→ 工具应记录坏行、不崩溃；
3) 影子日志缺失 → 优雅提示、退出码 2。
"""
import hashlib
import io
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CHECK = os.path.join(ROOT, "parity-check.py")
D = os.path.join(HERE, "_out", "ro-check")


def sha(p):
    h = hashlib.sha256()
    with io.open(p, "rb") as fh:
        h.update(fh.read())
    return h.hexdigest()


def main():
    files = [os.path.join(D, "runs.jsonl"), os.path.join(D, "watch.log"),
             os.path.join(D, "watch-state.json")]
    before = {p: sha(p) for p in files if os.path.isfile(p)}

    # 1) 坏行影子日志
    bad = os.path.join(D, "broken-shadow.jsonl")
    with io.open(bad, "w", encoding="utf-8", newline="") as fh:
        fh.write('{"event":"shadow-x","broken\n')
        fh.write('{"event":"shadow-batch","batch":"20260914-031900","ts":"2026-09-14 03:19:00 +08:00",'
                 '"session_base":"comms-inbox","session":"comms-inbox@20260914-031900","requested":"",'
                 '"chain":["comms-inbox"],"hop_plan":["comms-inbox@20260914-031900"],"req":0,"fb":0,"fs":1,'
                 '"would_wake":true,"files":[{"file":"a.md","sha256":"abc123456789","route_reason":"ok",'
                 '"target_session":"comms-inbox","from_session":"comms-inbox","predicted_action":"wake"}]}\n')
    cmd = [sys.executable, CHECK, "--runs", files[0], "--shadow", bad, "--log", files[1],
           "--json", os.path.join(D, "bad.json")]
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    out = p.stdout.decode("utf-8", "replace")
    print(out)
    print("坏行影子：退出码 = %s（期望 0/1/3 之一，非崩溃）" % p.returncode)

    # 2) 影子缺失
    cmd = [sys.executable, CHECK, "--runs", files[0], "--shadow",
           os.path.join(D, "no-such-shadow.jsonl")]
    p2 = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    print(p2.stdout.decode("utf-8", "replace").strip())
    print("影子缺失：退出码 = %s（期望 2）" % p2.returncode)

    # 3) 只读复核
    after = {p: sha(p) for p in before}
    ok = before == after
    for p in sorted(before):
        mark = "未变" if before[p] == after[p] else "**变了**"
        print("  %s  %s" % (mark, os.path.basename(p)))
    print("只读复核：%s" % ("通过（输入文件哈希未变）" if ok else "失败"))
    return 0 if ok and p2.returncode == 2 else 1


if __name__ == "__main__":
    sys.exit(main())
