#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
stub-hermes.py —— 沙箱用「假 hermes CLI」：模拟处理会话的行为，供测试注入各种结局。

被哨兵以与真实 hermes 完全相同的参数调用：
  <exe> -p <profile> chat --query-file <prompt> -c <会话名> --create-if-missing
        -t file --max-turns 60 --run-budget 600 --in <信箱根>

行为由环境变量 STUB_MODE 决定（默认 ok）：
  ok       正常：写裁决文件（每封 DONE 一行）+ 输出 STATUS 行 + exit 0
  skip     同上但裁决 SKIP
  mixed    第一封 DONE、其余 SKIP
  fail     不写裁决文件、无 STATUS 行、exit 0（哨兵判 fail → 重试）
  partial  裁决文件只写第一封（其余缺行 → 哨兵记 missing streak）
  badsha   裁决文件里 sha256 故意写错（哨兵不采信）
  lease    模拟被租约拒绝：stdout/stderr 含 SESSION_NOT_OWNED、exit 1、不写任何文件
  sleep    睡 STUB_SLEEP 秒（测超时与 taskkill；哨兵会被 --run-timeout 打断）

它还会把「本次收到的调用参数」追加到 <信箱根>/.tools/stub-args.jsonl，供测试断言
（例如：-c 传进来的会话名是否已是 <worker>@<batchId> 形态）。
"""
import json
import os
import re
import sys
import time


def main(argv):
    root = os.environ.get('HERMES_WRITE_SAFE_ROOT', '.')
    tools = os.path.join(root, '.tools')
    os.makedirs(tools, exist_ok=True)

    prompt_path = None
    session = None
    for i, a in enumerate(argv):
        if a == '--query-file' and i + 1 < len(argv):
            prompt_path = argv[i + 1]
        if a == '-c' and i + 1 < len(argv):
            session = argv[i + 1]

    prompt = ''
    if prompt_path and os.path.exists(prompt_path):
        with open(prompt_path, encoding='utf-8') as f:
            prompt = f.read()

    files = []
    for m in re.finditer(r'^- (\S+) （sha256: ([0-9a-f]{64})）', prompt, re.M):
        files.append({'file': m.group(1), 'sha256': m.group(2)})
    vm = re.search(r'(node-a-verdict-[0-9]{8}-[0-9]{6}-[0-9a-f]{16}\.jsonl)', prompt)
    verdict_name = vm.group(1) if vm else 'node-a-verdict-unknown.jsonl'

    with open(os.path.join(tools, 'stub-args.jsonl'), 'a', encoding='utf-8') as f:
        f.write(json.dumps({'session': session, 'files': [x['file'] for x in files],
                            'verdict': verdict_name, 'argv': list(argv)}) + '\n')

    mode = os.environ.get('STUB_MODE', 'ok')
    if mode == 'lease' or (mode == 'lease-main' and (session or '').startswith('comms-inbox@')):
        sys.stdout.write('SESSION_NOT_OWNED: session %s already has a live owner\n' % session)
        sys.stderr.write('SESSION_NOT_OWNED\n')
        return 1
    if mode == 'sleep':
        time.sleep(int(os.environ.get('STUB_SLEEP', '30')))
        return 0
    if mode == 'fail':
        sys.stdout.write('（本回合未能完成任何处置）\n')
        return 0

    rows = []
    for i, it in enumerate(files):
        if mode == 'partial' and i > 0:
            continue
        vd = {'mixed': 'DONE' if i == 0 else 'SKIP',
              'skip': 'SKIP'}.get(mode, 'DONE')
        sha = it['sha256']
        if mode == 'badsha' and i == 0:
            sha = 'f' * 64
        row = {'file': it['file'], 'verdict': vd}
        if not os.environ.get('STUB_NOSHA'):
            row['sha256'] = sha
        row['note'] = os.environ.get('STUB_NOTE', 'stub(%s)' % mode)
        rows.append(row)
    with open(os.path.join(root, verdict_name), 'w', encoding='utf-8', newline='') as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + '\n')
    for r in rows:
        sys.stdout.write('STATUS: %s %s\n' % (r['verdict'], r['file']))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
