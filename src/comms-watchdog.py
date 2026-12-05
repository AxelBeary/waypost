#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
comms-watchdog.py —— 双机信箱哨兵的「启动器 + 看门狗」（替代 VBS/cscript 链）

设计目标（用户定：性能要好、开销要小）：
  · 零常驻：本脚本只在两个时刻短暂运行——(a) 登录时启动哨兵（起完即退）；(b) 计划任务每 5 分钟做一次判活巡检。
  · 判活用「命名互斥锁」而不是枚举进程：哨兵全生命周期持有 config.json 里的 mutex_name，OpenMutexW 命中即活，
    实测 ~1ms，无 WMI 查询、无进程扫描、无常驻内存。（该值是**逐机必填项**，无缺省——缺省会静默沿用他机锁名。）
  · 永不误杀：互斥锁在＝有实例在跑 → 什么都不做（启动器天然幂等，重复调用零副作用）。

用法：
  python comms-watchdog.py check     # 判活；死了就重启（计划任务每 5 分钟调它）
  python comms-watchdog.py start     # 启动哨兵（登录时用；起完即退）
  python comms-watchdog.py stop      # 停哨兵并置 PAUSE（维护窗口用；防止看门狗立刻拉起）
  python comms-watchdog.py status    # 只报告，不动作
  python comms-watchdog.py probe     # 非破坏性探针：验证「分离启动」是否真能让哨兵执行（有实例在跑时零副作用）
  python comms-watchdog.py start --impl ps   # 回滚：拉起 PS5.1 版哨兵（默认拉起 Python 版）

判活与巡检对两个实现通用：两版哨兵占用**同名互斥锁** HermesCommsWatchV2。
返回码：0=正常（或已拉起）/ 1=拉活失败 / 2=被 PAUSE 抑制
"""
import ctypes
import ctypes.wintypes as wt
import datetime
import json
import os
import subprocess
import sys
import time

# ---------------------------------------------------------------------------
# 配置：与哨兵共用同一份 config.json（机器相关值一律外置，本文件不含本机路径/身份）
#   查找顺序：环境变量 COMMS_CONFIG ＞ 脚本同目录 config.json
# ---------------------------------------------------------------------------
_SELF_DIR = os.path.dirname(os.path.abspath(__file__))


def config_candidates():
    """与主件同一套顺序：env COMMS_CONFIG ＞ 脚本同目录 ＞ 工具根 ＞ tools/py-sentinel/。"""
    env = os.environ.get('COMMS_CONFIG')
    if env:
        return [env]      # 显式指定即权威：找不到就报错，不静默回落到别的配置
    cands = [os.path.join(_SELF_DIR, 'config.json'),
              os.path.join(os.path.dirname(_SELF_DIR), 'config.json'),
              os.path.join(_SELF_DIR, 'py-sentinel', 'config.json')]
    seen, out = set(), []
    for c in cands:
        if c and c not in seen:
            seen.add(c)
            out.append(c)
    return out


def load_config(path=None):
    for cand in ([path] if path else config_candidates()):
        try:
            with open(cand, encoding='utf-8-sig') as f:
                data = json.load(f)
            if isinstance(data, dict):
                data['_loaded'] = True
                data['_path'] = cand
                return data
        except Exception:
            continue
    return {'_loaded': False, '_path': None}


CFG = load_config()


def cfg_get(key, default=None):
    v = CFG.get(key)
    return default if v in (None, '') else v


MACHINE_ID = cfg_get('machine_id') or ''   # 必填（无缺省：缺省名会让日志/告警写错身份）
INBOX = cfg_get('inbox_dir', '')          # 必须由 config.json 提供
TOOLS = cfg_get('tools_dir', '')          # 同上
WATCHER = os.path.join(TOOLS, 'watch-comms.ps1')                      # PS5.1 版（回滚用）
WATCHER_PY = os.path.join(TOOLS, 'py-sentinel', 'comms-sentinel.py')  # Python 版（默认）
PYW = cfg_get('pythonw') or 'pythonw.exe'     # 空则用 PATH 上的 pythonw（也可在 config.json 里指定绝对路径）
DEFAULT_IMPL = cfg_get('default_impl', 'python')   # 'python' | 'ps'；--impl ps 可临时回滚
PS1 = cfg_get('powershell') or r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
STATUS = os.path.join(INBOX, 'STATUS-%s.md' % MACHINE_ID)
PAUSE = os.path.join(TOOLS, 'PAUSE')
LOG = os.path.join(TOOLS, 'watchdog.log')
ALERTS = os.path.join(INBOX, 'shared', 'alerts-watchdog-%s.md' % MACHINE_ID)
# 互斥锁名（**必填、无缺省**）：须等于**本机**正在跑的哨兵用的名字（PS 版看 watch-comms.ps1 的 $mutex，
# Python 版读同一份 config.json）。缺省＝静默沿用他机锁名 → OpenMutexW 探不到本机实例 → 恒判「没在跑」→ 反复拉起。
MUTEX_NAME = cfg_get('mutex_name') or ''

# ============================================================================
# 配置预检 —— 身份类键**必填**（与哨兵同一口径）。缺项或占位值 → 拒绝启动。
# 对端 2026-09-14 三次指认都落在这里：文档说「必填」，实现里却是「有缺省值」。
# ============================================================================
REQUIRED_KEYS = ('machine_id', 'self_addresses', 'peer_ids', 'inbox_dir', 'tools_dir',
                 'mutex_name', 'digest_name')
PLACEHOLDER_HINTS = ('CHANGE_ME', 'CHANGE-ME', 'change_me', 'selfmachine', 'PLACEHOLDER')


def config_problems():
    """返回问题清单（空 = 通过）。"""
    problems = []
    if not CFG.get('_loaded'):
        problems.append('未找到可解析的 config.json（查找顺序：COMMS_CONFIG ＞ 脚本同目录 ＞ 工具根 ＞ tools/py-sentinel/）')
        return problems
    missing = [k for k in REQUIRED_KEYS if not CFG.get(k)]
    if missing:
        problems.append('缺少必填项：%s' % '、'.join(missing))
    for k in REQUIRED_KEYS:
        v = CFG.get(k)
        if isinstance(v, str) and any(h in v for h in PLACEHOLDER_HINTS):
            problems.append('%s 仍是占位值（%r）' % (k, v))
    return problems


def require_config():
    problems = config_problems()
    if not problems:
        return True
    msg = '配置不可用，已拒绝启动：%s（身份类键无缺省值；见 config.example.json 与 WATCHDOG-HOWTO §2）' % '；'.join(problems)
    print(msg, file=sys.stderr)
    try:
        os.makedirs(os.path.dirname(LOG), exist_ok=True)
        with open(LOG, 'a', encoding='utf-8') as f:
            f.write('%s REFUSE: %s\n' % (time.strftime('%Y-%m-%d %H:%M:%S'), msg))
    except Exception:
        pass
    return False


if not require_config():
    sys.exit(2)


STALE_WARN_MIN = 90          # 互斥锁在、但状态板超过此分钟数未更新 → 记 WARN（只告警、不动作）
START_ATTEMPTS = 5
START_WAIT_S = 12
LOG_MAX_BYTES = 1 * 1024 * 1024

# CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW
# ⚠️ 勿加 DETACHED_PROCESS（0x8）：无控制台时 PowerShell 会「进程在、脚本不执行」——实测踩过（5 次拉起全静默失败）。
#    VBS 链之所以可用，是因为 WshShell.Run(..., 0, ...) 给的是「隐藏控制台」而非「无控制台」。
CREATE_FLAGS = 0x00000200 | 0x08000000

_k32 = ctypes.WinDLL('kernel32', use_last_error=True)
_k32.OpenMutexW.restype = wt.HANDLE
_k32.OpenMutexW.argtypes = [wt.DWORD, wt.BOOL, wt.LPCWSTR]
_k32.CloseHandle.argtypes = [wt.HANDLE]


def now():
    return datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')


def log(msg):
    """写本机私有日志（不随同步外流）；超限轮转一次。"""
    try:
        if os.path.exists(LOG) and os.path.getsize(LOG) > LOG_MAX_BYTES:
            os.replace(LOG, LOG + '.1')
        with open(LOG, 'a', encoding='utf-8', newline='') as f:
            f.write('%s %s\n' % (now(), msg))
    except OSError:
        pass


def alert(kind, msg):
    """专属告警出口（同步区内，对端/用户可见）；单一写者＝本脚本。"""
    try:
        with open(ALERTS, 'a', encoding='utf-8', newline='') as f:
            f.write('- %s [%s] %s\n' % (now(), kind, msg))
    except OSError as e:
        log('alert write failed: %s' % e)


def watcher_alive():
    """哨兵是否活着：能打开它持有的命名互斥锁即活（~1ms，无进程枚举）。"""
    h = _k32.OpenMutexW(0x00100000, False, MUTEX_NAME)   # SYNCHRONIZE
    if h:
        _k32.CloseHandle(h)
        return True
    return False


def status_age_min():
    """状态板年龄（分钟）；文件不存在返回 None。"""
    try:
        return (time.time() - os.path.getmtime(STATUS)) / 60.0
    except OSError:
        return None


def spawn(impl=None):
    """分离式拉起哨兵：隐藏控制台（勿用无控制台——PS 会不执行脚本），不挂在本脚本进程树下。

    impl='python'（默认）拉起 Python 版哨兵（pythonw，无控制台）；impl='ps' 回滚到 PS5.1 版。
    两者**互斥锁同名**（HermesCommsWatchV2）——所以判活/巡检逻辑对两个实现完全通用。
    """
    impl = (impl or DEFAULT_IMPL).lower()
    if impl == 'python' and os.path.exists(PYW) and os.path.exists(WATCHER_PY):
        args = [PYW, WATCHER_PY, 'run']
        log('spawn: python sentinel (%s)' % WATCHER_PY)
    else:
        args = [PS1, '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', WATCHER]
        log('spawn: powershell sentinel (%s)' % WATCHER)
    si = subprocess.STARTUPINFO()
    si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    si.wShowWindow = 0          # SW_HIDE
    subprocess.Popen(
        args, cwd=TOOLS, close_fds=True, creationflags=CREATE_FLAGS, startupinfo=si,
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )


def _log_tail_lines(path, n=40):
    try:
        with open(path, encoding='utf-8', errors='replace') as f:
            return f.read().splitlines()[-n:]
    except OSError:
        return []


def cmd_probe():
    """非破坏性探针：只做一次分离启动，然后看 watch.log 判断「脚本是否真的执行了」。

    判读依据（哨兵自带日志）：
      · 出现 'Another watcher is running; exiting.' → 脚本**已执行**（互斥锁挡住重复实例，零副作用）——启动方式正确
      · 出现 'Watcher v… started'                    → 脚本执行并接管（当时无实例）
      · 两者都没有                                    → 启动方式坏了（PS 起来了但没跑脚本 / 起不来）
    """
    before = _log_tail_lines(os.path.join(TOOLS, 'watch.log'), 5)
    spawn()
    time.sleep(START_WAIT_S)
    after = _log_tail_lines(os.path.join(TOOLS, 'watch.log'), 40)
    new_lines = after[-10:]
    hit_guard = any('Another watcher is running' in l for l in new_lines)
    hit_start = any('Watcher v' in l for l in new_lines)
    if hit_guard:
        print('PROBE: script EXECUTED (mutex guarded a duplicate start) → launch method OK')
        log('probe: script executed; duplicate start correctly guarded by mutex')
        return 0
    if hit_start:
        print('PROBE: script EXECUTED and took over (no other instance was running)')
        log('probe: script executed and started (took over)')
        return 0
    print('PROBE: script did NOT execute (bad launch flags / PS could not run)')
    log('probe: FAILED — no marker line in watch.log (script did not execute)')
    return 1


def ensure_running(attempts=START_ATTEMPTS, impl=None):
    """幂等拉活：已在跑 → 立即返回 True；否则按「启动 → 12s 判活 → 重试」循环（吸收启动期瞬态崩溃）。"""
    if watcher_alive():
        return True
    for i in range(1, attempts + 1):
        spawn(impl)
        time.sleep(START_WAIT_S)
        if watcher_alive():
            log('STARTED (attempt %d/%d)' % (i, attempts))
            return True
        log('start attempt %d/%d failed (AMSI transient?)' % (i, attempts))
    return False


IMPL = None      # 由 main 依据 --impl 注入


def cmd_check():
    """判活巡检（计划任务每 5 分钟调用）：活着基本零动作，死了才拉起 + 告警。"""
    if os.path.exists(PAUSE):
        log('check: PAUSE present → suppressed')
        return 2
    age = status_age_min()
    if watcher_alive():
        if age is not None and age > STALE_WARN_MIN:
            # 进程在但状态板陈旧＝疑似挂死：只告警不动作（避免误杀正在处理批次的实例）
            if _edge('stale-%d' % int(age // 30)):
                log('WARN: alive but STATUS stale %.0f min (possible hang)' % age)
                alert('watchdog-stale', '哨兵进程在但状态板已 %.0f 分钟未更新（疑似挂死，未动作，请人工确认）' % age)
        return 0
    log('check: watcher DEAD (mutex absent) → restarting')
    ok = ensure_running(impl=IMPL)
    if ok:
        alert('watchdog-restart', '哨兵失联 → 已自动重启成功（看门狗每 5 分钟巡检）')
        return 0
    alert('watchdog-restart-failed', '哨兵失联 → 自动重启 %d 次均失败，需人工介入（见 watchdog.log）' % START_ATTEMPTS)
    return 1


_edges = {}


def _edge(key):
    """同一告警只记一次（进程内存去重；本脚本是一次性进程，故每次运行至多一条）。"""
    if key in _edges:
        return False
    _edges[key] = True
    return True


def cmd_start():
    """登录时启动：起完即退（零常驻）。"""
    if os.path.exists(PAUSE):
        log('start: PAUSE present → removed (explicit start implies resume)')
        try:
            os.remove(PAUSE)
        except OSError:
            pass
    if watcher_alive():
        log('start: already running (mutex held) → no-op')
        return 0
    ok = ensure_running(impl=IMPL)
    if not ok:
        alert('watchdog-start-failed', '登录启动哨兵失败（%d 次重试均未拿到互斥锁）' % START_ATTEMPTS)
        return 1
    return 0


def cmd_stop():
    """停哨兵：按命令行匹配哨兵脚本（**两个实现通用**：watch-comms.ps1 / comms-sentinel.py）后杀进程树，
    再置 PAUSE 防看门狗立刻拉起。

    不能用「STATUS 里的 pid + tasklist 镜像名」判据：换成 Python 实现后镜像是 pythonw.exe，
    旧判据会拒绝杀（实测踩过：stop 报 'not powershell.exe (stale?)' 而实例仍在跑）。
    """
    killed = 0
    stop_file = os.path.join(TOOLS, 'STOP')
    # F4 定稿：**先走 STOP 文件优雅停机**（哨兵主循环自查自退、互斥锁随之释放）。
    # 独立复现指出两条反例：按"全量进程表 + 命令行匹配 comms-sentinel.py"会误杀**并行沙箱实例**
    # （同脚本名、不同 root）；按 PID 杀又受 PID 复用影响。优雅停机对两者都免疫。
    try:
        with open(stop_file, 'w', encoding='utf-8') as f:
            f.write('stop requested at %s\n' % datetime.datetime.now())
        log('stop: STOP file written; waiting for graceful shutdown')
        for _ in range(15):
            time.sleep(1)
            if not watcher_alive():
                break
    except OSError as e:
        log('stop: STOP file write failed: %s' % e)

    if not watcher_alive():
        log('stop: graceful shutdown ok (mutex released)')
    else:
        # 窄兜底：只杀"STATUS 里的 pid 且命令行同时含**本机生产工具目录**与哨兵脚本名"者
        log('stop: graceful shutdown timed out → narrow fallback kill')
        pid = None
        try:
            with open(STATUS, encoding='utf-8-sig') as f:
                for line in f:
                    if line.lower().startswith('pid:'):
                        pid = line.split(':', 1)[1].strip()
                        break
        except OSError:
            pass
        if pid and pid.isdigit():
            try:
                ps = ('Get-CimInstance Win32_Process -Filter "ProcessId=%s" | '
                      'Select-Object ProcessId,Name,CommandLine | ConvertTo-Json -Compress' % pid)
                raw = subprocess.run([PS1, '-NoProfile', '-Command', ps], capture_output=True,
                                     timeout=30, creationflags=CREATE_FLAGS).stdout
                procs = json.loads(raw.decode('gbk', errors='replace').strip() or '[]')
                if isinstance(procs, dict):
                    procs = [procs]
                hit = False
                for p in procs:
                    cmd = str(p.get('CommandLine') or '')
                    if (TOOLS.lower() in cmd.lower()) and ('comms-sentinel.py' in cmd or 'watch-comms.ps1' in cmd):
                        subprocess.run(['taskkill.exe', '/PID', str(pid), '/T', '/F'],
                                       capture_output=True, timeout=20, creationflags=CREATE_FLAGS)
                        killed = 1
                        hit = True
                        log('stop: narrow fallback killed pid %s (production root + script matched)' % pid)
                        break
                if not hit:
                    log('stop: pid %s 不匹配生产哨兵（可能是沙箱/其它实例）→ 拒绝杀' % pid)
            except Exception as e:
                log('stop: narrow fallback failed: %s' % e)
    try:
        open(PAUSE, 'w').write('paused by comms-watchdog stop at %s\n' % now())
    except OSError:
        pass
    time.sleep(2)
    alive = watcher_alive()
    if not killed and alive:
        log('stop: WARN still alive after stop attempt')
    return 0


def cmd_status():
    alive = watcher_alive()
    age = status_age_min()
    print('watcher_alive : %s' % ('YES' if alive else 'NO'))
    print('mutex         : %s' % MUTEX_NAME)
    print('STATUS age    : %s' % ('%.1f min' % age if age is not None else 'n/a'))
    print('PAUSE         : %s' % ('present' if os.path.exists(PAUSE) else 'absent'))
    print('log           : %s' % LOG)
    return 0 if alive else 1


def main(argv):
    global IMPL
    # F1：支持三种写法 —— `--impl ps`（空格；docstring 与 PORTING 推荐写法）、`--impl=ps`、`--ps`。
    # 旧实现只处理带等号形式，空格形式会**静默回落默认实现**（恰让"回滚"在最需要时失效）。
    args = []
    i = 1
    while i < len(argv):
        a = argv[i]
        if a == '--impl':
            IMPL = argv[i + 1] if i + 1 < len(argv) else None
            i += 2
            continue
        if a.startswith('--impl='):
            IMPL = a.split('=', 1)[1] or None
            i += 1
            continue
        if a == '--ps':
            IMPL = 'ps'
            i += 1
            continue
        args.append(a)
        i += 1
    cmd = args[0] if args else 'check'
    table = {'check': cmd_check, 'start': cmd_start, 'stop': cmd_stop, 'status': cmd_status, 'probe': cmd_probe}
    fn = table.get(cmd)
    if fn is None:
        print(__doc__)
        return 64
    return fn()


if __name__ == '__main__':
    sys.exit(main(sys.argv))
