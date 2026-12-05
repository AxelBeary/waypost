#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ed25519-tool.py —— 信件身份工具族（Ed25519 密钥 / 签名 / 验签 / 名册）

定位
  双机通信体系（Syncthing 信箱）的信件身份工具：为信件头部写入
  `Envelope:` / `Sig:` 两行、按规范 v2 验签、维护本机私有信任名册。

设计依据（逐字实现）
  - ED25519-SPEC-v2.md   §1 密钥路径 / §5 待签内容 / §6 名册 schema
  - ed25519-receipt-draft.md（我方回执）意见 A：openssl CLI 子进程、config 外置 openssl_exe；
    意见 E：登记默认级别（--mine→1，其他→2）
  - 产物格式与 key-session-node-a.py 完全一致：PKCS8 PEM 私钥；公钥 DER=44 字节、
    前缀 302a300506032b6570032100、取末 32 字节；keyid=sha256(pub_raw).hexdigest()[:16]；
    pub.json={machine_id,alg,keyid,pub_hex,created_at}；trust.json 含 version/trusted/level_policy/revoked。

待签消息（规范 v2 §5，逐字）
  "hermes-comms-ed25519-v1\\n" + 文件名 + "\\n" + Envelope值(无则 "-") + "\\n" + sha256_hex(正文)
  正文 = 信件按 UTF-8 解码、\\r\\n→\\n、删掉信头（前 12 行）内行首为 'Sig:' 的整行后的文本。

硬约束（实现遵从）
  - 仅标准库 + openssl 子进程；无网络；无第三方依赖；Python 3.11–3.14。
  - 机器相关值（machine_id / 路径 / openssl 位置）一律来自配置或命令行，不写死；
    仅保留生态已知位置作为「候选兜底」（--config / HCOM_* 可覆盖）。
  - 私钥内容永不打印、永不复制进信件；本工具只把私钥路径交给 openssl 子进程。
  - 临时文件（待签消息 / 签名）只落在 <keys_dir>\\.tmp 下，用完即删。
  - 写入面：keys_dir（私钥/名册）、<inbox>\\shared\\keys（公钥发布）、被签信件原地更新。

退出码
  0 成功；1 一般错误（配置/IO/工具链）；64 命令行用法错误。
  verify 另有分类退出码：0=ok、2=unsigned、3=untrusted、4=fail。
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path

try:  # Windows 控制台/重定向下统一 UTF-8
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

TOOL_VERSION = "1.0.1"
CANON_PREFIX = "hermes-comms-ed25519-v1"
SPEC_REF = "ED25519-SPEC-v2"
HEADER_LINES = 12                      # 信头窗口（前 12 行）
SIG_PREFIX = "Sig:"
ENV_PREFIX = "Envelope:"
PUB_DER_PREFIX = bytes.fromhex("302a300506032b6570032100")  # Ed25519 SPKI DER 头
PUB_DER_LEN = 44
PUB_JSON_FIELDS = ("machine_id", "alg", "keyid", "pub_hex", "created_at")

# 解析链（机器相关值一律走 配置/环境变量/PATH；本文件不含任何本机路径）
CONFIG_CANDIDATES_ENV = "HCOM_CONFIG"
OPENSSL_PATH_CANDIDATES = ()    # 去机器化：openssl = --openssl / HCOM_OPENSSL_EXE / config.openssl_exe → PATH 上的 openssl
DEFAULT_CONFIG_CANDIDATES = ()  # 去机器化：config = --config / HCOM_CONFIG → <脚本>/config.json → <tools>/config.json（脚本位置派生）

DEFAULT_LEVEL_POLICY = {
    "1": {"actions": ["A", "B", "C"], "write_root": "inbox"},
    "2": {"actions": ["A", "B"], "write_root": "inbox/replies"},
    "3": {"actions": ["A"], "write_root": None},
    "4": {"actions": [], "write_root": None},
}

EXIT_OK = 0
EXIT_ERR = 1
EXIT_UNSIGNED = 2
EXIT_UNTRUSTED = 3
EXIT_FAIL = 4
EXIT_USAGE = 64

STATUS_EXIT = {"ok": EXIT_OK, "unsigned": EXIT_UNSIGNED,
               "untrusted": EXIT_UNTRUSTED, "fail": EXIT_FAIL}

MACHINE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
ENVELOPE_RE = re.compile(r"^[A-Za-z0-9_.]+-[0-9]{8}-[0-9]{1,6}$")
HEX16_RE = re.compile(r"^[0-9a-f]{16}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")


class ToolError(Exception):
    """一般错误（退出码 1，可覆写）。"""

    def __init__(self, msg: str, code: int = EXIT_ERR):
        super().__init__(msg)
        self.code = code


class UsageError(Exception):
    """命令行用法错误（退出码 64）。"""


def eprint(*a):
    print(*a, file=sys.stderr, flush=True)


def out(*a):
    print(*a, flush=True)


def now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def ts_tag() -> str:
    return datetime.now().strftime("%Y%m%d-%H%M%S")


def _script_dir() -> Path:
    return Path(__file__).resolve().parent


# --------------------------------------------------------------------------
# 配置解析：--config / HCOM_* / 默认候选
# --------------------------------------------------------------------------

class Ctx:
    def __init__(self):
        self.config_path: Path | None = None
        self.config: dict = {}
        self.machine_id: str | None = None
        self.tools_dir: Path | None = None
        self.keys_dir: Path | None = None
        self.inbox_dir: Path | None = None
        self.trust_path: Path | None = None
        self.openssl_hint: str | None = None
        self.tmp_dir: Path | None = None


def resolve_config_path(cli_config: str | None):
    """返回 (path|None, explicit)。explicit=True 时路径不存在必须报错。"""
    if cli_config:
        return Path(cli_config), True
    env = os.environ.get(CONFIG_CANDIDATES_ENV)
    if env:
        return Path(env), True
    candidates = [_script_dir() / "config.json", _script_dir().parent / "config.json"]
    candidates += [Path(p) for p in DEFAULT_CONFIG_CANDIDATES]
    for c in candidates:
        if c.is_file():
            return c, False
    return None, False


def load_ctx(args) -> Ctx:
    ctx = Ctx()
    path, explicit = resolve_config_path(getattr(args, "config", None))
    if path is not None:
        ctx.config_path = path
        if path.is_file():
            try:
                ctx.config = json.loads(path.read_text(encoding="utf-8"))
            except Exception as exc:
                raise ToolError(f"配置文件无法解析: {path}（{exc}）")
            if not isinstance(ctx.config, dict):
                raise ToolError(f"配置文件内容不是 JSON 对象: {path}")
        elif explicit:
            raise ToolError(f"指定的配置文件不存在: {path}")

    def pick(cli_val, env_key, cfg_key):
        if cli_val:
            return cli_val
        env_val = os.environ.get(env_key)
        if env_val:
            return env_val
        cfg_val = (ctx.config or {}).get(cfg_key)
        if cfg_val:
            return cfg_val
        return None

    ctx.machine_id = pick(getattr(args, "machine_id", None), "HCOM_MACHINE_ID", "machine_id")
    tools = pick(getattr(args, "tools_dir", None), "HCOM_TOOLS_DIR", "tools_dir")
    inbox = pick(getattr(args, "inbox_dir", None), "HCOM_INBOX_DIR", "inbox_dir")
    keys = pick(getattr(args, "keys_dir", None), "HCOM_KEYS_DIR", None)
    trust = pick(getattr(args, "trust", None), "HCOM_TRUST_JSON", None)
    ctx.openssl_hint = pick(getattr(args, "openssl", None), "HCOM_OPENSSL_EXE", "openssl_exe")
    tmp = pick(getattr(args, "tmp_dir", None), "HCOM_TMP_DIR", None)

    ctx.tools_dir = Path(tools) if tools else None
    ctx.inbox_dir = Path(inbox) if inbox else None
    ctx.keys_dir = Path(keys) if keys else ((ctx.tools_dir / "keys") if ctx.tools_dir else None)
    ctx.trust_path = Path(trust) if trust else ((ctx.keys_dir / "trust.json") if ctx.keys_dir else None)
    ctx.tmp_dir = Path(tmp) if tmp else ((ctx.keys_dir / ".tmp") if ctx.keys_dir else None)

    if ctx.machine_id is not None and not MACHINE_RE.match(str(ctx.machine_id)):
        raise ToolError(f"machine_id 含非法字符: {ctx.machine_id!r}")
    return ctx


def need(ctx: Ctx, attr: str, what: str):
    val = getattr(ctx, attr)
    if val is None:
        raise ToolError(f"缺少必要配置：{what}（在 config.json 或 --{attr.replace('_', '-')} / HCOM_* 中提供）")
    return val


# --------------------------------------------------------------------------
# openssl 子进程层
# --------------------------------------------------------------------------

def _run(cmd) -> tuple[int, str, str]:
    r = subprocess.run([str(c) for c in cmd], capture_output=True)
    o = (r.stdout or b"").decode("utf-8", "replace").strip()
    e = (r.stderr or b"").decode("utf-8", "replace").strip()
    return r.returncode, o, e


def parse_openssl_version(text: str):
    """返回 (ok, core)；无法解析时 ok=None。"""
    try:
        core = text.split("OpenSSL")[1].strip().split()[0]
        parts = tuple(int(x) for x in re.split(r"[.\-+]", core)[:3])
        while len(parts) < 3:
            parts = parts + (0,)
        return parts >= (1, 1, 1), core
    except Exception:
        return None, "?"


def openssl_candidates(ctx: Ctx):
    seq = []
    if ctx.openssl_hint:
        seq.append(str(ctx.openssl_hint))
    seq.append("openssl")                       # config/--openssl → PATH → 候选兜底
    seq.extend(OPENSSL_PATH_CANDIDATES)
    seen, out_seq = set(), []
    for c in seq:
        key = c.lower()
        if key not in seen:
            seen.add(key)
            out_seq.append(c)
    return out_seq


def resolve_openssl(ctx: Ctx, verbose: bool = True) -> tuple[str, str, str]:
    """返回 (exe, version_text, core)。顺序：config/--openssl → PATH → 候选。"""
    tried = []
    for c in openssl_candidates(ctx):
        if c == "openssl":
            resolved = shutil.which("openssl")
            if not resolved:
                tried.append("openssl(PATH 中未找到)")
                continue
            c = resolved
        elif not Path(c).is_file():
            tried.append(f"{c}(不存在)")
            continue
        try:
            rc, o, e = _run([c, "version"])
        except OSError as exc:
            tried.append(f"{c}({exc})")
            continue
        if rc != 0:
            tried.append(f"{c}(version 返回 {rc})")
            continue
        text = (o or e)
        ok, core = parse_openssl_version(text)
        if ok is False:
            tried.append(f"{c}(版本过低: {core})")
            continue
        if ok is None and verbose:
            eprint(f"[warn] openssl 版本无法解析，功能可用性由后续操作兜底: {text[:80]!r}")
        return c, text, core
    raise ToolError("找不到可用的 openssl（Ed25519 需 >=1.1.1）。已尝试: " + "；".join(tried))


def tmp_area(ctx: Ctx) -> Path:
    base = ctx.tmp_dir
    if base is None:
        raise ToolError("缺少 tmp 目录配置（keys_dir 未定，可用 --tmp-dir / HCOM_TMP_DIR 指定）")
    base.mkdir(parents=True, exist_ok=True)
    return Path(base)


class TempWork:
    """一次性临时目录（位于给定父目录内），退出时清理。"""

    def __init__(self, parent: Path):
        self.parent = Path(parent)
        self.dir: Path | None = None

    def __enter__(self) -> Path:
        self.parent.mkdir(parents=True, exist_ok=True)
        self.dir = Path(tempfile.mkdtemp(prefix="ed25519-op-", dir=str(self.parent)))
        return self.dir

    def __exit__(self, *exc):
        if self.dir is not None:
            shutil.rmtree(self.dir, ignore_errors=True)
        return False


# --------------------------------------------------------------------------
# 密钥层（一律经 openssl 子进程）
# --------------------------------------------------------------------------

def openssl_genkey(exe: str, out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    rc, o, e = _run([exe, "genpkey", "-algorithm", "ed25519", "-out", str(out_path)])
    if rc != 0 or not out_path.is_file() or out_path.stat().st_size == 0:
        raise ToolError(f"openssl 生成密钥失败: {e or o}")
    if b"-----BEGIN PRIVATE " + b"KEY-----" not in out_path.read_bytes()[:64]:
        raise ToolError("私钥文件格式异常（应为 PKCS8 PEM）")


def pub_raw_of_key(exe: str, key_path: Path, workdir: Path) -> bytes:
    """从私钥推导 32 字节 Ed25519 公钥；校验 DER 结构（44B + SPKI 前缀）。"""
    if not Path(key_path).is_file():
        raise ToolError(f"私钥不存在: {key_path}")
    der_p = Path(workdir) / "pub.der"
    rc, o, e = _run([exe, "pkey", "-in", str(key_path), "-pubout", "-outform", "DER", "-out", str(der_p)])
    if rc != 0 or not der_p.is_file():
        raise ToolError(f"openssl 推导公钥失败: {e or o}")
    der = der_p.read_bytes()
    if len(der) != PUB_DER_LEN or not der.startswith(PUB_DER_PREFIX):
        raise ToolError(f"公钥 DER 结构异常（len={len(der)}，期望 44 + SPKI 前缀）——停止")
    return der[-32:]


def keyid_of(pub_raw: bytes) -> str:
    return hashlib.sha256(pub_raw).hexdigest()[:16]


def openssl_sign(exe: str, key_path: Path, message: bytes, workdir: Path) -> bytes:
    msg_p = Path(workdir) / "msg.bin"
    sig_p = Path(workdir) / "sig.bin"
    msg_p.write_bytes(message)
    rc, o, e = _run([exe, "pkeyutl", "-sign", "-rawin", "-inkey", str(key_path),
                     "-in", str(msg_p), "-out", str(sig_p)])
    if rc != 0 or not sig_p.is_file():
        raise ToolError(f"openssl 签名失败: {e or o}")
    sig = sig_p.read_bytes()
    if len(sig) != 64:
        raise ToolError(f"签名长度异常（{len(sig)} 字节，应为 64）")
    return sig


def openssl_verify(exe: str, pub_raw: bytes, message: bytes, sig: bytes, workdir: Path) -> tuple[bool, str]:
    """验签：True/False + 说明。全部在临时目录内进行。"""
    b64der = base64.b64encode(PUB_DER_PREFIX + pub_raw).decode("ascii")
    pem = ("-----BEGIN PUBLIC KEY-----\n"
           + "\n".join(b64der[i:i + 64] for i in range(0, len(b64der), 64))
           + "\n-----END PUBLIC KEY-----\n")
    pub_p = Path(workdir) / "pub.pem"
    msg_p = Path(workdir) / "msg.bin"
    sig_p = Path(workdir) / "sig.bin"
    pub_p.write_text(pem, encoding="ascii")
    msg_p.write_bytes(message)
    sig_p.write_bytes(sig)
    rc, o, e = _run([exe, "pkeyutl", "-verify", "-pubin", "-inkey", str(pub_p),
                     "-rawin", "-in", str(msg_p), "-sigfile", str(sig_p)])
    if rc == 0:
        return True, (o or "Signature Verified Successfully")
    detail = (e or o or "").splitlines()
    return False, (detail[0][:160] if detail else f"openssl 返回 {rc}")


# --------------------------------------------------------------------------
# 信件层（canonical / 行模型）
# --------------------------------------------------------------------------

def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def decode_letter(raw: bytes) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ToolError(f"信件不是合法 UTF-8: {exc}")


def parts_from_text(text: str) -> list:
    """行模型：[(内容, 行尾)]，行尾 ∈ {'\\r\\n','\\n',''}；逐字节保真。"""
    chunks = text.split("\n")
    parts = []
    for i, ch in enumerate(chunks):
        if i < len(chunks) - 1:
            parts.append((ch[:-1], "\r\n") if ch.endswith("\r") else (ch, "\n"))
        else:
            parts.append((ch, ""))
    return parts


def join_parts(parts) -> str:
    return "".join(c + e for c, e in parts)


def parts_from_bytes(raw: bytes) -> list:
    return parts_from_text(decode_letter(raw))


def find_sig_idx(parts):
    for i, (c, _) in enumerate(parts[:HEADER_LINES]):
        if c.startswith(SIG_PREFIX):
            return i
    return None


def find_env_idx(parts):
    for i, (c, _) in enumerate(parts[:HEADER_LINES]):
        if c.startswith(ENV_PREFIX):
            return i
    return None


def canonical_from_parts(parts) -> tuple[str, str | None]:
    """返回 (正文, Envelope值)。正文 = 归一化 LF、删除前 12 行内所有 Sig: 行。"""
    text = "\n".join(c for c, _ in parts)
    lines = text.split("\n")
    kept = [ln for i, ln in enumerate(lines) if not (i < HEADER_LINES and ln.startswith(SIG_PREFIX))]
    body = "\n".join(kept)
    env = None
    for i, ln in enumerate(body.split("\n")):
        if i >= HEADER_LINES:
            break
        if ln.startswith(ENV_PREFIX):
            env = ln.split(":", 1)[1].strip()
            break
    return body, env


def digest_of(body: str) -> str:
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def canonical_message(filename: str, body: str, env: str | None) -> tuple[bytes, str]:
    dg = digest_of(body)
    msg = f"{CANON_PREFIX}\n{filename}\n{env if env else '-'}\n{dg}"
    return msg.encode("utf-8"), dg


def parse_sig_line(line: str):
    """解析 'Sig: ed25519:<keyid>:<base64url>' → (info, error|None)。"""
    info = {"alg": None, "keyid": None, "b64": None, "sig": None, "raw": line}
    rest = line[len(SIG_PREFIX):].strip()
    if not rest:
        return info, "Sig 行为空"
    segs = rest.split(":")
    if len(segs) != 3:
        return info, "Sig 行格式不符（应为 'Sig: ed25519:<keyid>:<base64url>'）"
    alg, keyid, b64 = (s.strip() for s in segs)
    info.update(alg=alg, keyid=keyid.lower(), b64=b64)
    if alg != "ed25519":
        return info, f"不支持的算法: {alg!r}"
    if not HEX16_RE.match(keyid.lower()):
        return info, f"keyid 格式不符（应为 16 位 hex）: {keyid!r}"
    if not B64URL_RE.match(b64):
        return info, "签名段不是合法 base64url"
    try:
        sig = b64url_decode(b64)
    except Exception:
        return info, "base64url 解码失败"
    if len(sig) != 64:
        return info, f"签名长度异常（{len(sig)} 字节，应为 64）"
    info["sig"] = sig
    return info, None


def insert_line(parts, pos: int, content: str, eol_style: str, trailing_nl: bool):
    """在 pos 处插入一行；必要时补齐前一行的行尾（仅此一处的既有行变动）。"""
    new = list(parts)
    if pos > 0 and new[pos - 1][1] == "":
        new[pos - 1] = (new[pos - 1][0], eol_style)
    eol = eol_style if pos < len(new) else (eol_style if trailing_nl else "")
    new.insert(pos, (content, eol))
    return new


def with_envelope_only(parts, env_value: str | None, eol_style: str, trailing_nl: bool):
    """Envelope 行更新后的 parts（不动 Sig 行；Sig 行留待 canonical 删除）。"""
    new = list(parts)
    if env_value is None:
        return new
    idx = find_env_idx(new)
    if idx is not None:
        new[idx] = (f"{ENV_PREFIX} {env_value}", new[idx][1])
        return new
    return insert_line(new, min(1, len(new)), f"{ENV_PREFIX} {env_value}", eol_style, trailing_nl)


def build_final_parts(parts, env_value: str | None, sig_line: str, eol_style: str, trailing_nl: bool):
    """最终写盘用：Envelope（如提供）+ Sig 行更新；其余行逐字节不动。"""
    new = with_envelope_only(parts, env_value, eol_style, trailing_nl)
    idx = find_sig_idx(new)
    if idx is not None:
        new[idx] = (sig_line, new[idx][1])
        return new
    env_i = find_env_idx(new)
    pos = (env_i + 1) if env_i is not None else min(1, len(new))
    return insert_line(new, pos, sig_line, eol_style, trailing_nl)


def atomic_write(path: Path, data: bytes) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".tmp-{os.getpid()}-{int(time.time() * 1000) % 100000}")
    try:
        tmp.write_bytes(data)
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


# --------------------------------------------------------------------------
# 名册层（trust.json）
# --------------------------------------------------------------------------

def default_trust_doc() -> dict:
    return {"version": 1, "trusted": {}, "level_policy": dict(DEFAULT_LEVEL_POLICY), "revoked": {}}


def load_trust(path: Path) -> tuple[dict, bool]:
    p = Path(path)
    if not p.is_file():
        return default_trust_doc(), False
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except Exception as exc:
        raise ToolError(f"名册无法解析: {p}（{exc}）")
    if not isinstance(doc, dict) or not isinstance(doc.get("trusted", {}), dict):
        raise ToolError(f"名册结构异常（应为 JSON 对象且含 trusted）: {p}")
    doc.setdefault("version", 1)
    doc.setdefault("trusted", {})
    doc.setdefault("revoked", {})
    doc.setdefault("level_policy", dict(DEFAULT_LEVEL_POLICY))
    return doc, True


def find_entry_by_keyid(doc: dict, keyid: str):
    kid = str(keyid).lower()
    for machine, entry in (doc.get("trusted") or {}).items():
        if isinstance(entry, dict) and str(entry.get("keyid", "")).lower() == kid:
            return machine, entry
    return None, None


def is_revoked(doc: dict, keyid: str) -> bool:
    return str(keyid).lower() in {str(k).lower() for k in (doc.get("revoked") or {})}


def validate_pub_material(pub_hex: str, keyid: str) -> bytes:
    """校验 pub_hex/keyid 对：32 字节、keyid=sha256(pub_raw)[:16]。返回 raw。"""
    ph = str(pub_hex).strip().lower()
    kd = str(keyid).strip().lower()
    if not HEX64_RE.match(ph):
        raise ToolError(f"pub_hex 不是 64 位 hex（32 字节）: {pub_hex!r}")
    raw = bytes.fromhex(ph)
    derived = keyid_of(raw)
    if kd != derived:
        raise ToolError(f"keyid 与公钥不符：给定 {kd}，实算 sha256(pub_raw)[:16]={derived}（契约不一致，拒绝）")
    return raw


def load_pub_json(path: Path) -> dict:
    p = Path(path)
    if not p.is_file():
        raise ToolError(f"公钥文件不存在: {p}")
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except Exception as exc:
        raise ToolError(f"公钥文件无法解析: {p}（{exc}）")
    if not isinstance(doc, dict):
        raise ToolError(f"公钥文件不是 JSON 对象: {p}")
    missing = [k for k in PUB_JSON_FIELDS if k not in doc]
    if missing:
        raise ToolError(f"公钥文件缺字段 {missing}（规范字段集 {list(PUB_JSON_FIELDS)}）: {p}")
    return doc


def save_trust(path: Path, doc: dict) -> None:
    atomic_write(Path(path), (json.dumps(doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))


# --------------------------------------------------------------------------
# 核心动作（供子命令与 selftest 复用；不读配置、不打日志）
# --------------------------------------------------------------------------

def do_sign(letter: Path, key_path: Path, exe: str, workdir: Path, envelope: str | None) -> dict:
    """计算签名（不写文件），返回写入所需的一切。"""
    letter = Path(letter)
    raw = letter.read_bytes()
    parts = parts_from_bytes(raw)
    eol_style = "\r\n" if b"\r\n" in raw else "\n"
    trailing_nl = raw.endswith(b"\n")
    env_value = envelope.strip() if envelope is not None else None
    if env_value is not None:
        if not env_value:
            raise ToolError("--envelope 值为空")
        if any(ch in env_value for ch in "\r\n\t "):
            raise ToolError(f"--envelope 值含空白字符: {env_value!r}")
        if not ENVELOPE_RE.match(env_value):
            eprint(f"[warn] Envelope 值不符合 <from>-<YYYYMMDD>-<seq> 形态: {env_value!r}")
    pre = with_envelope_only(parts, env_value, eol_style, trailing_nl)
    body, env_from_body = canonical_from_parts(pre)
    env_for_msg = env_value if env_value is not None else env_from_body
    pub_raw = pub_raw_of_key(exe, Path(key_path), Path(workdir))
    kid = keyid_of(pub_raw)
    msg, dg = canonical_message(letter.name, body, env_for_msg)
    sig = openssl_sign(exe, Path(key_path), msg, Path(workdir))
    sig_line = f"{SIG_PREFIX} ed25519:{kid}:{b64url_encode(sig)}"
    final_parts = build_final_parts(parts, env_value, sig_line, eol_style, trailing_nl)
    new_bytes = join_parts(final_parts).encode("utf-8")
    return {
        "sig_line": sig_line,
        "env_line": (f"{ENV_PREFIX} {env_value}" if env_value is not None else None),
        "env_value": env_for_msg,
        "digest": dg,
        "keyid": kid,
        "changed": new_bytes != raw,
        "new_bytes": new_bytes,
        "raw": raw,
        "eol_style": eol_style,
    }


def do_verify(letter: Path, trust_doc: dict, exe_provider, workdir_factory) -> dict:
    """验签核心（exe_provider/workdir_factory 惰性调用；unsigned/untrusted 不需要密码学）。"""
    p = Path(letter)
    res = {"file": str(p), "filename": p.name, "status": None, "keyid": None, "signer": None,
           "level": None, "envelope": None, "alg": None, "reason": None, "digest": None}
    if not p.is_file():
        raise ToolError(f"信件不存在: {p}")
    try:
        parts = parts_from_bytes(p.read_bytes())
    except ToolError as exc:
        res.update(status="fail", reason=f"decode-error: {exc}")
        return res
    sig_idx = find_sig_idx(parts)
    if sig_idx is None:
        body, env = canonical_from_parts(parts)
        res.update(status="unsigned", level=4, envelope=env, reason="前 12 行内无 Sig: 行")
        return res
    info, err = parse_sig_line(parts[sig_idx][0])
    res["keyid"] = info.get("keyid")
    res["alg"] = info.get("alg")
    body, env = canonical_from_parts(parts)
    res["envelope"] = env
    if err:
        res.update(status="fail", reason=err)
        return res
    machine, entry = find_entry_by_keyid(trust_doc, info["keyid"])
    if is_revoked(trust_doc, info["keyid"]):
        res.update(status="untrusted", level=4,
                   reason=f"keyid 已在吊销表（machine={machine or '未知'}）")
        return res
    if entry is None:
        res.update(status="untrusted", level=4, reason="keyid 不在本机名册（§4 规则 3）")
        return res
    res["signer"] = machine
    try:
        level = int(entry.get("level", 4))
    except Exception:
        level = 4
    res["level"] = level
    try:
        pub_raw = validate_pub_material(entry.get("pub_hex", ""), entry.get("keyid", ""))
    except ToolError as exc:
        raise ToolError(f"名册条目损坏（machine={machine}）: {exc}")
    exe = exe_provider()
    msg, dg = canonical_message(p.name, body, env)
    res["digest"] = dg
    with workdir_factory() as wd:
        ok, detail = openssl_verify(exe, pub_raw, msg, info["sig"], wd)
    if ok:
        res.update(status="ok", reason=None)
    else:
        res.update(status="fail", reason=f"签名不匹配: {detail}")
    return res


# --------------------------------------------------------------------------
# 子命令
# --------------------------------------------------------------------------

def cmd_keygen(ctx: Ctx, args) -> int:
    mid = need(ctx, "machine_id", "machine_id")
    keys_dir = need(ctx, "keys_dir", "keys_dir（或 tools_dir）")
    priv = keys_dir / f"{mid}.key.pem"
    if priv.exists() and not args.force:
        raise ToolError(f"私钥已存在，拒绝覆盖（--force 才允许）: {priv}\n"
                        "  轮换流程: keygen --force → publish --force → 通知对端重登记（旧 keyid 默认不再受信）")
    exe, ver, core = resolve_openssl(ctx)
    backup = None
    if priv.exists():
        backup = keys_dir / f"{mid}.key.pem.bak-{ts_tag()}"
        n = 1
        while backup.exists():
            n += 1
            backup = keys_dir / f"{mid}.key.pem.bak-{ts_tag()}-{n}"
        shutil.copy2(priv, backup)
    keys_dir.mkdir(parents=True, exist_ok=True)
    openssl_genkey(exe, priv)
    with TempWork(tmp_area(ctx)) as wd:
        pub_raw = pub_raw_of_key(exe, priv, wd)
    kid = keyid_of(pub_raw)
    out(f"[OK] 已生成私钥: {priv}（PKCS8 PEM，内容不打印）")
    if backup:
        out(f"[i] 旧私钥已备份: {backup}")
        out("[!] keyid 已变化：对端旧登记默认不再受信，需对端重新登记，并在回函中告知新 keyid")
    out(f"[i] openssl: {exe} [{core}]")
    out(f"[i] keyid = {kid}")
    out(f"[i] pub_hex = {pub_raw.hex()}")
    out("[i] 下一步: publish（发布公钥）→ 把 keyid 回报对端登记")
    return EXIT_OK


def cmd_publish(ctx: Ctx, args) -> int:
    mid = need(ctx, "machine_id", "machine_id")
    keys_dir = need(ctx, "keys_dir", "keys_dir（或 tools_dir）")
    inbox = need(ctx, "inbox_dir", "inbox_dir")
    if not Path(inbox).is_dir():
        raise ToolError(f"inbox_dir 不存在（拒绝凭空创建信箱树）: {inbox}")
    key_path = Path(args.key) if args.key else (keys_dir / f"{mid}.key.pem")
    if not key_path.is_file():
        raise ToolError(f"私钥不存在: {key_path}（先 keygen，或用 --key 指定）")
    target = Path(inbox) / "shared" / "keys" / f"{mid}.pub.json"
    if target.exists() and not args.force:
        old_kid = None
        try:
            old_kid = str(json.loads(target.read_text(encoding="utf-8")).get("keyid", "")).lower()
        except Exception:
            pass
        extra = "\n  若内容已一致，无需重发；确需重写用 --force" if old_kid else ""
        hint = f"（现有文件 keyid={old_kid}）" if old_kid else ""
        raise ToolError(f"公钥发布件已存在，拒绝覆盖（--force 才允许）: {target} {hint}{extra}")
    exe, ver, core = resolve_openssl(ctx)
    with TempWork(tmp_area(ctx)) as wd:
        pub_raw = pub_raw_of_key(exe, key_path, wd)
    kid = keyid_of(pub_raw)
    doc = {"machine_id": mid, "alg": "ed25519", "keyid": kid,
           "pub_hex": pub_raw.hex(), "created_at": now_iso()}
    payload = (json.dumps(doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    atomic_write(target, payload)
    out(f"[OK] 已发布公钥: {target}")
    out(f"[i] machine_id={mid}  keyid={kid}  pub_hex={pub_raw.hex()}")
    out(f"[i] 文件 sha256 = {hashlib.sha256(payload).hexdigest()}")
    out("[i] 下一步: 把 keyid 回报对端，请其在本地名册登记（对端执行 trust-add）")
    return EXIT_OK


def cmd_trust_add(ctx: Ctx, args) -> int:
    trust_path = need(ctx, "trust_path", "trust.json 路径（keys_dir）")
    machine = args.machine
    if not MACHINE_RE.match(machine):
        raise ToolError(f"机器名含非法字符: {machine!r}")

    # 级别（意见 E）：--level 显式覆盖 > --mine=1 / --guest=2 > 默认 2
    if args.level is not None:
        level, level_src = args.level, "--level 显式覆盖"
    elif args.mine:
        level, level_src = 1, "--mine（我的机器）"
    else:
        level, level_src = 2, "默认（意见 E：非 --mine 默认级别 2）"
    if level not in (1, 2, 3, 4):
        raise ToolError(f"level 只能是 1–4（0 为自身语义，不入名册）: {level}")

    # 公钥材料：--keyid/--pub-hex 直给，或 pub.json（默认 <inbox>\\shared\\keys\\<machine>.pub.json）
    if args.keyid or args.pub_hex:
        if not (args.keyid and args.pub_hex):
            raise ToolError("--keyid 与 --pub-hex 必须成对提供")
        if args.pub:
            raise ToolError("--pub 与 --keyid/--pub-hex 互斥（选一种数据来源）")
        keyid, pub_hex, src = args.keyid, args.pub_hex, "命令行直给"
        validate_pub_material(pub_hex, keyid)
    else:
        if args.pub:
            pub_json_path = Path(args.pub)
        else:
            inbox = need(ctx, "inbox_dir", "inbox_dir（用于默认公钥路径）")
            pub_json_path = Path(inbox) / "shared" / "keys" / f"{machine}.pub.json"
        pdoc = load_pub_json(pub_json_path)
        if str(pdoc.get("machine_id")) != machine:
            raise ToolError(f"公钥文件 machine_id={pdoc.get('machine_id')!r} 与登记名 {machine!r} 不一致（拒绝）；"
                            "确有需要请用 --keyid/--pub-hex 直给")
        if str(pdoc.get("alg")) != "ed25519":
            raise ToolError(f"公钥文件 alg={pdoc.get('alg')!r}，仅支持 ed25519")
        keyid, pub_hex = str(pdoc["keyid"]).lower(), str(pdoc["pub_hex"]).lower()
        validate_pub_material(pub_hex, keyid)
        src = f"pub.json: {pub_json_path}"

    doc, existed = load_trust(trust_path)
    revoked = doc.setdefault("revoked", {})
    kid = keyid.lower()

    # 吊销过的 keyid：复活必须显式 --force
    if is_revoked(doc, kid):
        if not args.force:
            raise ToolError(f"keyid {kid} 已在吊销表——复活需 --force 显式确认（并请说明原因）")
        for k in list(revoked):
            if str(k).lower() == kid:
                del revoked[k]
        out(f"[warn] keyid {kid} 原在吊销表，已按 --force 复活")

    cur = (doc.get("trusted") or {}).get(machine)
    level_explicit = args.level is not None or args.mine or args.guest
    if cur and str(cur.get("keyid", "")).lower() == kid:
        if level_explicit and int(cur.get("level", -1)) != level:
            cur["level"] = level
            action = "updated"
        else:
            action = "skipped"
    elif cur:
        if not args.force:
            raise ToolError(f"名册中 {machine} 已登记为不同 keyid（{cur.get('keyid')} ≠ {kid}）。\n"
                            "  换钥属人工决定：确认无误后用 --force 替换（旧 keyid 记入 revoked）")
        old_kid = str(cur.get("keyid", "")).lower()
        if old_kid and old_kid != kid:
            revoked[old_kid] = {"machine": machine, "revoked_at": now_iso(),
                                "reason": f"replaced-by-{kid}"}
        doc["trusted"][machine] = {"keyid": kid, "pub_hex": pub_hex.lower(), "level": level,
                                   "added_at": now_iso(), "added_by": args.added_by}
        action = "replaced"
    else:
        doc.setdefault("trusted", {})[machine] = {"keyid": kid, "pub_hex": pub_hex.lower(),
                                                  "level": level, "added_at": now_iso(),
                                                  "added_by": args.added_by}
        action = "added"

    if action != "skipped":
        save_trust(trust_path, doc)
    if args.json:
        out(json.dumps({"ok": True, "machine": machine, "keyid": kid, "level": level,
                        "action": action, "level_source": level_src, "source": src,
                        "trust_path": str(trust_path), "previously_existed": bool(existed)},
                       ensure_ascii=False))
    else:
        verb = {"added": "已登记", "updated": "已更新级别",
                "skipped": "已存在（无变化）", "replaced": "已替换（旧 keyid 记入 revoked）"}[action]
        out(f"[OK] {verb}: {machine}  级别 {level}  keyid {kid}")
        out(f"[i] 来源: {src}")
        out(f"[i] 级别依据: {level_src}")
        out(f"[i] 名册: {trust_path}")
        if action == "skipped":
            out("[i] 如需改级别: trust-add <machine> --level N")
        if machine == ctx.machine_id:
            out("[warn] 登记的是本机 machine_id（自身语义为级别 0，通常无需登记）")
    return EXIT_OK


def cmd_trust_list(ctx: Ctx, args) -> int:
    trust_path = need(ctx, "trust_path", "trust.json 路径（keys_dir）")
    doc, existed = load_trust(trust_path)
    if args.json:
        out(json.dumps({"path": str(trust_path), "exists": existed,
                        "version": doc.get("version"), "trusted": doc.get("trusted", {}),
                        "level_policy": doc.get("level_policy", {}),
                        "revoked": doc.get("revoked", {})}, ensure_ascii=False, indent=2))
        return EXIT_OK
    out(f"名册: {trust_path}")
    if not existed:
        out("  （名册文件不存在：尚未登记任何密钥）")
        return EXIT_OK
    trusted = doc.get("trusted", {}) or {}
    if not trusted:
        out("  （名册为空）")
    else:
        w = max([len("machine")] + [len(str(k)) for k in trusted])
        out(f"  {'machine'.ljust(w)}  {'keyid':16}  lvl  added_at              added_by")
        for machine in sorted(trusted):
            e = trusted[machine] or {}
            out(f"  {str(machine).ljust(w)}  {str(e.get('keyid','')):16}  "
                f"{str(e.get('level','')):>3}  {str(e.get('added_at','')):19}  {e.get('added_by','')}")
    revoked = doc.get("revoked", {}) or {}
    if revoked:
        out("  已吊销:")
        for k, meta in revoked.items():
            meta = meta if isinstance(meta, dict) else {}
            out(f"    {k}  machine={meta.get('machine','?')}  at={meta.get('revoked_at','?')}  {meta.get('reason','')}")
    policy = doc.get("level_policy", {}) or {}
    out("  级别策略（level_policy）:")
    for lv in sorted(policy):
        p = policy[lv] if isinstance(policy[lv], dict) else {}
        out(f"    {lv}: actions={p.get('actions')} write_root={p.get('write_root')}")
    return EXIT_OK


def cmd_trust_export(ctx: Ctx, args) -> int:
    trust_path = need(ctx, "trust_path", "trust.json 路径（keys_dir）")
    doc, existed = load_trust(trust_path)
    if not existed:
        raise ToolError(f"名册不存在，无可导出: {trust_path}")
    payload = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    if args.path and args.path != "-":
        target = Path(args.path)
        if target.exists() and not args.force:
            raise ToolError(f"导出目标已存在，拒绝覆盖（--force 才允许）: {target}")
        atomic_write(target, payload.encode("utf-8"))
        sha = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]
        out(f"[OK] 已导出名册: {target}（{len(doc.get('trusted', {}))} 条目，sha256 {sha}…）")
    else:
        sys.stdout.write(payload)
    return EXIT_OK


def cmd_trust_import(ctx: Ctx, args) -> int:
    trust_path = need(ctx, "trust_path", "trust.json 路径（keys_dir）")
    src = Path(args.path)
    if not src.is_file():
        raise ToolError(f"导入文件不存在: {src}")
    try:
        incoming = json.loads(src.read_text(encoding="utf-8"))
    except Exception as exc:
        raise ToolError(f"导入文件无法解析: {src}（{exc}）")
    if not isinstance(incoming, dict):
        raise ToolError("导入文件不是 JSON 对象（应为 trust.json 导出件）")
    in_trusted = incoming.get("trusted", {})
    if not isinstance(in_trusted, dict):
        raise ToolError("导入文件缺 trusted 段（或不是对象）")
    # 完整性校验：任何 keyid 规则不符一律拒绝（--force 也不豁免）
    for machine, entry in in_trusted.items():
        if not MACHINE_RE.match(str(machine)):
            raise ToolError(f"导入条目机器名非法: {machine!r}")
        if not isinstance(entry, dict):
            raise ToolError(f"导入条目不是对象: {machine}")
        for k in ("keyid", "pub_hex", "level"):
            if k not in entry:
                raise ToolError(f"导入条目缺字段 {k}: {machine}")
        try:
            validate_pub_material(str(entry["pub_hex"]), str(entry["keyid"]))
        except ToolError as exc:
            raise ToolError(f"导入条目 {machine} 完整性不符: {exc}")
        try:
            lv = int(entry["level"])
        except Exception:
            raise ToolError(f"导入条目 level 非法: {machine}={entry.get('level')!r}")
        if lv not in (1, 2, 3, 4):
            raise ToolError(f"导入条目 level 超范围（1–4）: {machine}={lv}")

    doc, existed = load_trust(trust_path)
    trusted = doc.setdefault("trusted", {})
    revoked = doc.setdefault("revoked", {})
    revoked_kids = {str(k).lower() for k in revoked}

    # 事务式：先扫描冲突；无 --force 时整体拒绝（不写半个文件）
    conflicts = []
    for machine, entry in in_trusted.items():
        cur = trusted.get(machine)
        if cur and str(cur.get("keyid", "")).lower() != str(entry["keyid"]).lower():
            conflicts.append((machine, str(cur.get("keyid", "")).lower(), str(entry["keyid"]).lower()))
    if conflicts and not args.force:
        lines = "\n".join(f"    {m}: 本地 {a} ≠ 导入 {b}" for m, a, b in conflicts)
        raise ToolError("导入存在 keyid 冲突，整体拒绝（--force 才允许替换）:\n" + lines)

    added = skipped = replaced = blocked = 0
    for machine, entry in in_trusted.items():
        kid = str(entry["keyid"]).lower()
        cur = trusted.get(machine)
        if cur and str(cur.get("keyid", "")).lower() == kid:
            skipped += 1
            continue
        if cur and args.force:
            old_kid = str(cur.get("keyid", "")).lower()
            if old_kid and old_kid != kid:
                revoked[old_kid] = {"machine": machine, "revoked_at": now_iso(),
                                    "reason": f"replaced-by-import-{kid}"}
        elif kid in revoked_kids:
            blocked += 1
            continue
        trusted[machine] = {"keyid": kid, "pub_hex": str(entry["pub_hex"]).lower(),
                            "level": int(entry["level"]),
                            "added_at": str(entry.get("added_at") or now_iso()),
                            "added_by": str(entry.get("added_by") or "import")}
        replaced += 1 if (cur and args.force) else 0
        added += 0 if (cur and args.force) else 1
    policy = doc.setdefault("level_policy", dict(DEFAULT_LEVEL_POLICY))
    pol_added = 0
    for lv, p in (incoming.get("level_policy") or {}).items():
        if lv not in policy:
            policy[lv] = p
            pol_added += 1
    existing_rev = {str(k).lower() for k in revoked}
    for kid, meta in (incoming.get("revoked") or {}).items():
        if str(kid).lower() not in existing_rev:
            revoked[kid] = meta
    save_trust(trust_path, doc)

    if args.json:
        out(json.dumps({"ok": True, "source": str(src), "trust_path": str(trust_path),
                        "added": added, "skipped": skipped, "replaced": replaced,
                        "resurrect_blocked": blocked,
                        "conflicts": [{"machine": m, "local": a, "incoming": b} for m, a, b in conflicts],
                        "policy_levels_added": pol_added}, ensure_ascii=False))
    else:
        out(f"[OK] 已导入名册: {src} → {trust_path}")
        out(f"[i] 新增 {added} / 跳过(同 keyid) {skipped} / 替换 {replaced} / 因本地吊销而未复活 {blocked}")
        if conflicts:
            out(f"[i] --force 替换的 keyid 冲突 {len(conflicts)} 条（旧 keyid 已记入 revoked）")
        if pol_added:
            out(f"[i] level_policy 补入 {pol_added} 级（本地已有级别不覆盖）")
    return EXIT_OK


def cmd_sign(ctx: Ctx, args) -> int:
    letter = Path(args.letter)
    if not letter.is_file():
        raise ToolError(f"信件不存在: {letter}")
    keys_dir = need(ctx, "keys_dir", "keys_dir（或 tools_dir）")
    if args.key:
        key_path = Path(args.key)
    else:
        mid = need(ctx, "machine_id", "machine_id")
        key_path = keys_dir / f"{mid}.key.pem"
    if not key_path.is_file():
        raise ToolError(f"私钥不存在: {key_path}（先 keygen，或用 --key 指定）")
    exe, ver, core = resolve_openssl(ctx)
    with TempWork(tmp_area(ctx)) as wd:
        res = do_sign(letter, key_path, exe, wd, args.envelope)
    if args.print:
        if res["env_line"]:
            out(res["env_line"])
        out(res["sig_line"])
        return EXIT_OK
    if res["changed"]:
        atomic_write(letter, res["new_bytes"])
        out(f"[OK] 已签名并原地更新: {letter}")
    else:
        out(f"[OK] 签名一致（幂等，无变化）: {letter}")
    if res["env_line"]:
        out(f"[i] {res['env_line']}")
    out(f"[i] {res['sig_line']}")
    out(f"[i] keyid={res['keyid']}  Envelope={res['env_value'] or '-'}  摘要={res['digest'][:16]}…")
    return EXIT_OK


def cmd_verify(ctx: Ctx, args) -> int:
    trust_path = ctx.trust_path
    if trust_path is None:
        raise ToolError("缺少 trust.json 路径配置（keys_dir）")
    doc, existed = load_trust(trust_path)
    if not existed and not args.json:
        eprint(f"[warn] 名册不存在（{trust_path}）——所有 keyid 均按未受信处理")
    res = do_verify(Path(args.letter), doc,
                    lambda: resolve_openssl(ctx)[0],
                    lambda: TempWork(tmp_area(ctx)))
    code = STATUS_EXIT.get(res["status"], EXIT_ERR)
    if args.json:
        out(json.dumps({k: res[k] for k in ("file", "filename", "status", "keyid", "signer",
                                            "level", "envelope", "alg", "reason", "digest")},
                       ensure_ascii=False))
    else:
        out(f"verify: {res['file']}")
        out(f"  status   : {res['status']}  (exit {code})")
        if res["keyid"]:
            out(f"  keyid    : {res['keyid']}")
        out(f"  signer   : {res['signer'] or '(未受信/未知)'}")
        out(f"  level    : {res['level'] if res['level'] is not None else '(无)'}")
        out(f"  envelope : {res['envelope'] if res['envelope'] is not None else '-'}")
        if res["reason"]:
            out(f"  reason   : {res['reason']}")
    return code


def cmd_selftest(ctx: Ctx, args) -> int:
    results: list = []

    def chk(name: str, ok: bool, detail: str = ""):
        results.append((name, bool(ok), detail))
        out(f"  {'[OK]' if ok else '[FAIL]'} {name}" + (f"  {detail}" if detail else ""))
        return bool(ok)

    # 工作目录：默认放在本脚本旁边（一次性材料，与真实身份密钥完全无关）
    env_dir = os.environ.get("HCOM_SELFTEST_DIR")
    workdir = Path(args.workdir) if args.workdir else (
        Path(env_dir) if env_dir else _script_dir() / f".selftest-tmp-{ts_tag()}-{os.getpid()}")
    if workdir.exists():
        shutil.rmtree(workdir)
    workdir.mkdir(parents=True)

    out(f"=== ed25519-tool 自检（一次性临钥，全部写入 {workdir}）===")
    out(f"[i] 解释器: {sys.executable}  (Python {sys.version.split()[0]})")
    out(f"[i] 工具版本: {TOOL_VERSION}  规范: {SPEC_REF} / {CANON_PREFIX}")
    out("[i] 写盘范围: 仅上述自检目录；不读写任何真实身份密钥/名册")

    keep = bool(args.keep)
    try:
        # 1) openssl
        try:
            exe, ver, core = resolve_openssl(ctx)
            chk("openssl 可用且版本 >=1.1.1", True, f"{exe} [{core}]")
        except ToolError as exc:
            chk("openssl 可用且版本 >=1.1.1", False, str(exc))
            raise

        # 2) 临钥生成（PKCS8 PEM）
        k = workdir / "throwaway.key.pem"
        try:
            openssl_genkey(exe, k)
            ok = k.is_file() and b"-----BEGIN PRIVATE " + b"KEY-----" in k.read_bytes()[:64]
            chk("临钥生成（PKCS8 PEM）", ok, f"{k.name} {k.stat().st_size}B")
        except ToolError as exc:
            chk("临钥生成（PKCS8 PEM）", False, str(exc))
            raise

        # 3) DER 结构 4) keyid 规则
        with TempWork(workdir) as wd:
            der_p = wd / "t.der"
            rc, o, e = _run([exe, "pkey", "-in", str(k), "-pubout", "-outform", "DER", "-out", str(der_p)])
            der = der_p.read_bytes() if (rc == 0 and der_p.is_file()) else b""
        chk("公钥 DER 结构（44B + Ed25519 SPKI 前缀）",
            len(der) == PUB_DER_LEN and der.startswith(PUB_DER_PREFIX), f"len={len(der)}")
        pub_raw = der[-32:] if len(der) == PUB_DER_LEN else b""
        kid = keyid_of(pub_raw) if pub_raw else ""
        chk("keyid 规则 sha256(pub_raw)[:16]", bool(HEX16_RE.match(kid)), f"keyid={kid}")

        trust_doc = {"version": 1,
                     "trusted": {"selftest": {"keyid": kid, "pub_hex": pub_raw.hex(), "level": 1,
                                              "added_at": now_iso(), "added_by": "selftest"}},
                     "level_policy": dict(DEFAULT_LEVEL_POLICY), "revoked": {}}

        def vf(path):
            return do_verify(path, trust_doc, lambda: exe, lambda: TempWork(workdir))

        # 5) 签发 → 验签通过（真实走工具自身 canonical 代码路径）
        letter = workdir / "sample-letter.md"
        letter.write_bytes(
            ("主题：自检样例\r\nSession: selftest\r\nEnvelope: selftest-20260916-0001\r\n\r\n"
             "正文第一行：hello\r\n正文第二行：你好，世界\r\n").encode("utf-8"))
        with TempWork(workdir) as wd:
            res = do_sign(letter, k, exe, wd, "selftest-20260916-0001")
        atomic_write(letter, res["new_bytes"])
        raw_after = letter.read_bytes()
        chk("签发：写入 Sig 行（含 Envelope）",
            b"Sig: ed25519:" in raw_after and b"Envelope: selftest-20260916-0001" in raw_after,
            f"{len(raw_after)}B")
        vr = vf(letter)
        chk("验签：通过（status=ok）", vr["status"] == "ok", f"status={vr['status']}")

        # 6) 消息篡改 → 失败
        tampered = workdir / "tampered-msg.md"
        tampered.write_bytes(raw_after.replace("hello".encode(), "hell0".encode()))
        vr2 = vf(tampered)
        chk("消息篡改 → 验签失败（status=fail）", vr2["status"] == "fail", f"status={vr2['status']}")

        # 7) 签名篡改 → 失败
        m = re.search(r"Sig: ed25519:[0-9a-f]{16}:([A-Za-z0-9_\-]+)", raw_after.decode("utf-8"))
        b64 = m.group(1)
        flipped = ("A" if b64[0] != "A" else "B") + b64[1:]
        sig_tampered = workdir / "tampered-sig.md"
        sig_tampered.write_bytes(raw_after.decode("utf-8").replace(b64, flipped, 1).encode("utf-8"))
        vr3 = vf(sig_tampered)
        chk("签名篡改 → 验签失败（status=fail）", vr3["status"] == "fail", f"status={vr3['status']}")

        # 8) 重复签名幂等（字节完全一致）
        with TempWork(workdir) as wd:
            res2 = do_sign(letter, k, exe, wd, "selftest-20260916-0001")
        chk("重复签名幂等（字节完全一致）", res2["new_bytes"] == raw_after and not res2["changed"])

        # 9) Envelope 缺失 → '-' 路径
        letter2 = workdir / "sample-noenv.md"
        letter2.write_bytes("主题：无信封样例\r\n\r\n正文\r\n".encode("utf-8"))
        with TempWork(workdir) as wd:
            r3 = do_sign(letter2, k, exe, wd, None)
        atomic_write(letter2, r3["new_bytes"])
        vr4 = vf(letter2)
        chk("Envelope 缺失（'-'）→ 验签通过", vr4["status"] == "ok" and vr4["envelope"] is None,
            f"status={vr4['status']}")

        # 10) 未登记 keyid → untrusted；11) 无签名 → unsigned
        vr5 = do_verify(letter, {"version": 1, "trusted": {}, "level_policy": {}, "revoked": {}},
                        lambda: exe, lambda: TempWork(workdir))
        chk("未登记 keyid → untrusted", vr5["status"] == "untrusted", f"status={vr5['status']}")
        unsigned = workdir / "unsigned.md"
        unsigned.write_bytes("主题：无签名\r\n\r\n正文\r\n".encode("utf-8"))
        vr6 = vf(unsigned)
        chk("无签名 → unsigned", vr6["status"] == "unsigned", f"status={vr6['status']}")

        # 12) CRLF/LF 行尾保持
        crlf_ok = b"\r\n" in raw_after and b"\n" not in raw_after.replace(b"\r\n", b"")
        letter3 = workdir / "sample-lf.md"
        letter3.write_bytes("主题：LF 样例\nEnvelope: selftest-20260916-0002\n\n正文\n".encode("utf-8"))
        with TempWork(workdir) as wd:
            r4 = do_sign(letter3, k, exe, wd, None)
        atomic_write(letter3, r4["new_bytes"])
        lf_ok = b"\r" not in letter3.read_bytes()
        vr7 = vf(letter3)
        chk("CRLF 保持 CRLF / LF 保持 LF，且均可验签",
            crlf_ok and lf_ok and vr7["status"] == "ok",
            f"crlf={crlf_ok} lf={lf_ok} verify={vr7['status']}")
    except ToolError as exc:
        chk("自检流程中断", False, str(exc))
    finally:
        failures = [n for n, ok, _ in results if not ok]
        out("")
        out(f"=== 自检结果: {len(results) - len(failures)}/{len(results)} [OK]"
            + (f"，失败: {failures}" if failures else "，全绿") + " ===")
        if not keep and not failures:
            shutil.rmtree(workdir, ignore_errors=True)
            out(f"[i] 已清理自检目录: {workdir}")
        else:
            out(f"[i] 自检目录保留: {workdir}")
    return EXIT_OK if not [n for n, ok, _ in results if not ok] else EXIT_ERR


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise UsageError(message)


def build_parser() -> _Parser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--config", default=argparse.SUPPRESS,
                        help="配置文件路径（默认自动查找；可用 HCOM_CONFIG）")
    common.add_argument("--machine-id", dest="machine_id", default=argparse.SUPPRESS, help="本机 machine_id 覆写")
    common.add_argument("--tools-dir", dest="tools_dir", default=argparse.SUPPRESS,
                        help="工具目录覆写（keys 默认在其下）")
    common.add_argument("--keys-dir", dest="keys_dir", default=argparse.SUPPRESS, help="密钥/名册目录覆写")
    common.add_argument("--inbox-dir", dest="inbox_dir", default=argparse.SUPPRESS, help="信箱目录覆写")
    common.add_argument("--trust", dest="trust", default=argparse.SUPPRESS, help="trust.json 路径覆写")
    common.add_argument("--openssl", dest="openssl", default=argparse.SUPPRESS, help="openssl 可执行文件路径覆写")
    common.add_argument("--tmp-dir", dest="tmp_dir", default=argparse.SUPPRESS,
                        help="临时目录覆写（默认 <keys>\\.tmp）")

    p = _Parser(prog="ed25519-tool.py", description="信件身份工具族（Ed25519 签名/验签/名册/密钥）",
                parents=[common])
    p.add_argument("--version", action="version",
                   version=f"ed25519-tool {TOOL_VERSION} (spec {SPEC_REF}, canon {CANON_PREFIX})")
    sub = p.add_subparsers(dest="cmd", metavar="<子命令>")

    sp = sub.add_parser("keygen", parents=[common], help="生成 <keys>\\<machine>.key.pem（拒覆盖；--force 允许+备份）")
    sp.add_argument("--force", action="store_true", help="允许覆盖（旧私钥先备份为 .bak-<时间戳>）")
    sp.set_defaults(func=cmd_keygen)

    sp = sub.add_parser("publish", parents=[common], help="发布 <inbox>\\shared\\keys\\<machine>.pub.json（拒覆盖）")
    sp.add_argument("--force", action="store_true", help="允许覆盖")
    sp.add_argument("--key", help="私钥路径（默认 <keys>\\<machine>.key.pem）")
    sp.set_defaults(func=cmd_publish)

    sp = sub.add_parser("trust-add", parents=[common], help="登记公钥到本机名册（--mine→1 / --guest→2 / 默认 2）")
    sp.add_argument("machine", help="被登记机器名（machine_id）")
    g = sp.add_mutually_exclusive_group()
    g.add_argument("--mine", action="store_true", help="我的机器 → 默认级别 1")
    g.add_argument("--guest", action="store_true", help="他人/其他 agent → 默认级别 2")
    g.add_argument("--level", type=int, metavar="N", help="显式级别 1–4（覆盖默认）")
    sp.add_argument("--pub", help="pub.json 路径（默认 <inbox>\\shared\\keys\\<machine>.pub.json）")
    sp.add_argument("--keyid", help="直接给 keyid（须与 --pub-hex 成对）")
    sp.add_argument("--pub-hex", dest="pub_hex", help="直接给 32 字节公钥 hex（须与 --keyid 成对）")
    sp.add_argument("--added-by", dest="added_by", default="user", help="登记人标记（默认 user）")
    sp.add_argument("--force", action="store_true", help="keyid 冲突时允许替换（旧 keyid 记入 revoked）")
    sp.add_argument("--json", action="store_true", help="机器可读输出")
    sp.set_defaults(func=cmd_trust_add)

    sp = sub.add_parser("trust-list", parents=[common], help="列出本机名册")
    sp.add_argument("--json", action="store_true", help="机器可读输出")
    sp.set_defaults(func=cmd_trust_list)

    sp = sub.add_parser("trust-export", parents=[common], help="导出名册 JSON（给路径写文件；省略或 '-' 输出到 stdout）")
    sp.add_argument("path", nargs="?", help="导出目标路径（省略或 '-'=stdout）")
    sp.add_argument("--force", action="store_true", help="允许覆盖已存在的导出文件")
    sp.set_defaults(func=cmd_trust_export)

    sp = sub.add_parser("trust-import", parents=[common], help="导入名册 JSON（幂等；冲突整体拒绝，--force 替换）")
    sp.add_argument("path", help="要导入的 JSON 文件")
    sp.add_argument("--force", action="store_true", help="允许替换冲突条目（旧 keyid 记入 revoked）")
    sp.add_argument("--json", action="store_true", help="机器可读输出")
    sp.set_defaults(func=cmd_trust_import)

    sp = sub.add_parser("sign", parents=[common], help="为信件写/更新 Envelope+Sig（原地；--print 只输出行）")
    sp.add_argument("letter", help="信件文件路径")
    sp.add_argument("--envelope", help="Envelope 值 <from>-<YYYYMMDD>-<seq>（提供则同时更新 Envelope 行）")
    sp.add_argument("--print", action="store_true", help="只把行输出到 stdout，不写文件")
    sp.add_argument("--key", help="私钥路径（默认 <keys>\\<machine>.key.pem）")
    sp.set_defaults(func=cmd_sign)

    sp = sub.add_parser("verify", parents=[common], help="验签（退出码 0=ok 2=unsigned 3=untrusted 4=fail）")
    sp.add_argument("letter", help="信件文件路径")
    sp.add_argument("--json", action="store_true", help="机器可读输出")
    sp.set_defaults(func=cmd_verify)

    sp = sub.add_parser("selftest", parents=[common], help="一次性临钥全链自检（不触碰真实密钥）")
    sp.add_argument("--workdir", help="自检工作目录（默认 <脚本目录>\\.selftest-tmp-<时间戳>）")
    sp.add_argument("--keep", action="store_true", help="保留自检目录（默认成功即清理）")
    sp.set_defaults(func=cmd_selftest)

    return p


def main(argv=None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except UsageError as exc:
        eprint(f"用法错误: {exc}")
        return EXIT_USAGE
    if not getattr(args, "cmd", None):
        parser.print_help()
        return EXIT_USAGE
    try:
        ctx = load_ctx(args)
        return int(args.func(ctx, args) or EXIT_OK)
    except UsageError as exc:
        eprint(f"用法错误: {exc}")
        return EXIT_USAGE
    except ToolError as exc:
        eprint(f"错误: {exc}")
        return int(exc.code)
    except KeyboardInterrupt:
        eprint("已中断")
        return 130
    except Exception:
        import traceback
        eprint(traceback.format_exc())
        eprint("错误: 未预期异常（见上）")
        return EXIT_ERR


if __name__ == "__main__":
    sys.exit(main())