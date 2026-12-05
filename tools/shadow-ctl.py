#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
shadow-ctl.py —— 影子哨兵的启动/停止/状态（独立进程，脱离调用者会话树）

用法：
  python shadow-ctl.py start     # 分离启动影子（pythonw，无窗口），并验证日志出现启动行
  python shadow-ctl.py stop      # 按 shadow.pid 停止
  python shadow-ctl.py status    # 影子存活/最近记录条数/最近一条

影子只观察不动作：不唤醒、不移动信件、不写现役状态；输出全在 py-sentinel\\shadow\\ 下。
"""
import ctypes
import ctypes.wintypes as wt
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SENTINEL = os.path.join(HERE, 'comms-sentinel.py')
SHADOW_DIR = os.path.join(HERE, 'shadow')
LOG = os.path.join(SHADOW_DIR, 'shadow.log')
DECISIONS = os.path.join(SHADOW_DIR, 'shadow-decisions.jsonl')
PIDFILE = os.path.join(SHADOW_DIR, 'shadow.pid')


def _cfg():
    """读部署配置（与哨兵/看门狗同一套候选顺序）；只取本脚本需要的两项。"""
    env = os.environ.get('COMMS_CONFIG')
    cands = [env] if env else []
    cands += [os.path.join(HERE, 'config.json'),
              os.path.join(os.path.dirname(HERE), 'config.json'),
              os.path.join(os.path.dirname(HERE), 'py-sentinel', 'config.json')]
    for c in cands:
        try:
            with open(c, encoding='utf-8-sig') as f:
                d = json.load(f)
            if isinstance(d, dict):
                return d
        except Exception:
            continue
    return {}


_CFG = _cfg()
PYW = _CFG.get('pythonw') or 'pythonw.exe'          # 空则用 PATH 上的 pythonw
_mu = _CFG.get('mutex_name')
if not _mu:                       # 身份类键必填：不猜他机锁名
    raise SystemExit('config.json 缺少必填项 mutex_name（影子锁名由其派生）')
MUTEX_SHADOW = _mu + '-shadow'

CREATE_NO_WINDOW = 0x08000000
CREATE_NEW_PROCESS_GROUP = 0x00000200


def alive():
    k32 = ctypes.WinDLL('kernel32', use_last_error=True)
    k32.OpenMutexW.restype = wt.HANDLE
    k32.OpenMutexW.argtypes = [wt.DWORD, wt.BOOL, wt.LPCWSTR]
    h = k32.OpenMutexW(0x00100000, False, MUTEX_SHADOW)
    ok = bool(h)
    if h:
        k32.CloseHandle(h)
    return ok


def start():
    os.makedirs(SHADOW_DIR, exist_ok=True)
    if alive():
        print('shadow already running (mutex held)')
        return 0
    exe = PYW if os.path.exists(PYW) else sys.executable
    args = [exe, SENTINEL, 'shadow']
    p = subprocess.Popen(args, cwd=HERE, creationflags=CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP,
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    with open(PIDFILE, 'w', encoding='utf-8') as f:
        f.write(str(p.pid))
    time.sleep(6)
    ok = alive()
    tail = ''
    if os.path.exists(LOG):
        tail = open(LOG, encoding='utf-8', errors='replace').read().splitlines()[-1:]
    print('shadow alive: %s | pid(file)=%s | log tail: %s' % (ok, p.pid, tail))
    return 0 if ok else 1


def stop():
    pid = None
    if os.path.exists(PIDFILE):
        try:
            pid = int(open(PIDFILE, encoding='utf-8').read().strip())
        except ValueError:
            pid = None
    if pid:
        subprocess.run(['taskkill.exe', '/PID', str(pid), '/F'], capture_output=True,
                       creationflags=CREATE_NO_WINDOW)
        time.sleep(2)
    print('shadow alive after stop: %s' % alive())
    return 0


def status():
    n = 0
    last = ''
    if os.path.exists(DECISIONS):
        with open(DECISIONS, encoding='utf-8', errors='replace') as f:
            for line in f:
                if line.strip():
                    n += 1
                    last = line.strip()
    print('shadow alive      : %s' % ('YES' if alive() else 'NO'))
    print('decisions recorded: %d' % n)
    print('last decision     : %s' % last[:300])
    print('log               : %s' % LOG)
    return 0 if alive() else 1


if __name__ == '__main__':
    cmd = sys.argv[1] if len(sys.argv) > 1 else 'status'
    sys.exit({'start': start, 'stop': stop, 'status': status}.get(cmd, status)())
