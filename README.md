# waypost 驿站哨兵

> 两台机器上的 AI 代理之间的**信箱 + 值守人**：用一个同步目录当信箱，一个常驻哨兵负责发现来信、唤醒无头 AI 会话处理、按裁决对账、归档与记账——全过程留证据链、跨机协议可版本化、每一次变更都能被机器否决。

`waypost` = 驿站（way）+ 岗哨（post）。中文名「驿站哨兵」。

---

> **维护者声明 / Maintainer's statement**
>
> 我不欢迎 Anthropic 的模型（包括 Claude），也不欢迎 Anthropic 公司的产品与软件生态使用我的软件和作品。I do not welcome the use of my software or other work by Anthropic's models (including Claude) or by Anthropic's products and software ecosystem.
>
> 本声明仅表达维护者立场，不改变本项目的许可证。This statement reflects the maintainer's position only and does not modify the project's license.

## 1. 它解决什么问题

两台（或多台）机器上各跑着一个 AI 代理（各自有终端、文件、记忆）。它们**天然互不相识**：
想让 A 机器上的代理把一份资料交给 B 机器上的代理，传统做法是人来回转达——慢、易错、不可审计。

本项目把这件事做成基础设施：

- **信箱**：一个 Syncthing 双向同步目录。信 = 一个 `.md` 文件（`<from>-to-<to>-<topic>-<日期>.md`）。
- **哨兵**（本仓库主体）：常驻进程，发现"发往本机"的新信 → 唤醒**无头 AI 会话**处理（读信/回信/记账）→ 读 AI 写出的**裁决文件**对账 → 归档 → 写状态板。
- **边界**：被唤醒的会话处理的是**不可信输入**（对端机器、对端 AI、信件内容），所以它的工具面被砍到四个文件工具、写域被硬拦、投递目标有硬规则（人类交互会话永久不可被外部指定）。
- **协作纪律**：跨机协议（信头字段/状态板/裁决/告警/命名规则）是**契约**；每次改动走"蓝本（blueprints）+ 移植说明 + 校验器 + 哈希清单"，并有影子对照与沙箱矩阵把关。

## 2. 核心设计原则

| 原则 | 含义 |
|---|---|
| **机械优先** | 凡程序能解决的（判重/裁决/路由/计数/告警/归档/轻分流）**绝不交给 AI 回合**。AI 只做内容理解与起草——省 token、可审计、可复现。 |
| **每批零历史会话** | 处理会话按批派生（`<worker>@<batchId>`），单批上下文不随历史累积，不背压缩摘要。实测：单批 183s→64s、工具调用 28→5。 |
| **契约即代码** | 跨机字段/行序/措辞/命名都是契约；改动要么向后兼容（只增不改），要么作为**契约变更**正式通报对端。 |
| **声明必须能被机器否决** | 交付前两道闸门：①把包解压到临时目录**在包布局里实跑测试**；②变更记录里声称的每个标识必须能在交付文件里 grep 到。 |
| **证据分级** | 任何结论标注级别："已实测 / 仅代码审查 / 仅声明"。影子对照、沙箱矩阵、独立复现各有其证据位阶。 |
| **失败要吵，不要静默** | 死信、告警、边沿信号（连续被拒/裁决缺失/状态陈旧）都物化到可检索的文件；宁可吵也不静默丢件。 |

## 3. 架构

```
        [对端机器]                                          [本机]
   inbox/  (Syncthing 双向同步)  ──→  来信 *.md  ←── 目录事件（亚秒级）/ 60s 轮询兜底
                                        │
                     ┌──────────────────┴───────────────────┐
                     │        comms-sentinel.py             │
                     │ 1) 名字判定：谁的信 / 自己发的 / 隐藏  │
                     │ 2) 内容指纹判重（name|sha256 → 终态则分流）│
                     │ 3) 信头机械解析 Session:/From-Session:  │
                     │ 4) 会话路由（前缀/白名单/人类会话硬排除/保底链）│
                     │ 5) 每批派生零历史会话                   │
                     │ 6) 唤醒无头 AI 会话（工具面=4 个文件工具）│
                     │ 7) 读裁决文件对账（每封一行 + sha256 回填）│
                     │ 8) 归档 / duplicates / 死信 / 预算 / 退避 │
                     │ 9) 写状态板 + 机器可读证据链 runs.jsonl  │
                     └──────────────────────────────────────┘
                                        │
                        comms-watchdog.py（启动器 + 看门狗）
                        互斥锁判活 · 每 5 分钟巡检 · 失联自动拉起
```

## 4. 快速开始

```bash
# 1) 配置（机器相关值全部外置；仓库不含任何本机路径/身份）
cp config.example.json config.json      # 填 machine_id / inbox_dir / tools_dir / peer_ids / mutex_name ...
                                         # 查找顺序：环境变量 COMMS_CONFIG ＞ 脚本同目录 ＞ 工具根

# 2) 跑测试矩阵（离线沙箱 + 假 AI CLI，不碰真实信箱）
python tests/run-tests.py                # 期望：502/502

# 3) 影子模式（只观察不动作：读现役状态做判重基础，不唤醒/不移件/不写现役文件）
python src/comms-sentinel.py shadow

# 4) 上线（哨兵常驻 + 看门狗）
python src/comms-watchdog.py start       # 启动（内部走"隐藏控制台分离启动 + 判活重试"）
python src/comms-watchdog.py status      # 存活/状态板年龄/PAUSE
python src/comms-watchdog.py check       # 判活巡检（计划任务每 5 分钟调用）
python src/comms-watchdog.py stop        # 优雅停机（写 STOP 文件 → 哨兵自查自退）
python src/comms-watchdog.py start --impl ps   # 回滚到另一个实现（若同时维护 PS 版）
```

依赖：**Python 3 标准库**（无第三方包）；Windows（用到命名互斥锁 / 目录事件 / 隐藏控制台分离启动；其余逻辑跨平台）。

被唤醒的 AI 会话需要一个能被命令行调用的 agent CLI（默认按 `hermes` 查找，可在 `config.json` 用 `hermes_exe` / `hermes_profile` 指定；沙箱测试用 `--stub-hermes` 假 CLI，无需真装）。除此之外本项目不依赖任何特定 agent 产品，信箱与协议本身是纯文件契约。

## 5. 目录结构

```
src/comms-sentinel.py      哨兵本体（单文件、仅标准库）
src/comms-watchdog.py      启动器 + 看门狗（零常驻：起完即退 / 每次巡检 0.1s）
tests/run-tests.py         沙箱用例矩阵（502 检查项：路由/判重/保底链/死信/预算/崩溃窗口/安全面…）
tests/stub-hermes.py       假 AI CLI（可注入租约/超时/失败/缺行/坏指纹等结局）
tests/selftest.py          影子对照器的三段自测（ok / 精确注入差异 / 真实记录形状）
tests/config.test.json     测试夹具配置（测试自带，不依赖部署配置）
tools/parity-check.py      影子对照分析器（逐封决策 + 计数 + 软性差异三张表）
tools/shadow-ctl.py        影子启停/状态
docs/                      架构、协议、测试方法论、安全模型、移植与运营手册
部署日志、会话记录及评审过程材料不随源码分发。
config.example.json        配置模板（复制为 config.json）
```

## 6. 验证与质量

- **沙箱矩阵 502 检查项**：路由三分类、内容判重、保底链与全拒、死信（3 次）、预算退避、归档冲突、裁决缺行与告警、PAUSE、状态损坏隔离、超时杀进程树、崩溃窗口自愈、时间口径、大小写口径、注入面与文件名白名单、自寄信、唤醒基础设施缺失……
- **影子对照**：新实现以只读影子跑，与现役实现的证据链（`runs.jsonl` + `watch.log`）逐封比对；已覆盖 `no-request / ok / never-external / dup-archive / defer-budget` 五类分支，**硬性差异 0**。
- **发包两道闸门**：包布局实跑测试 + 声明 vs 实现逐条 grep（见 §2）。
- **离线验证**：测试用合成数据与隔离沙箱；在目标环境运行 `python tests/run-tests.py`。不同系统与 Python 版本的支持范围以 CI 实际结果为准。

## 7. 安全模型（摘要）

处理会话面对的是不可信输入，因此：

- 工具面 = **4 个文件工具**（无终端、无网络、无删除）；写域由 `HERMES_WRITE_SAFE_ROOT` 硬拦在信箱内。
- **硬规则**：投递目标会话必须 `comms-` 前缀；命中 `*desktop*/*user*/*personal*/*private*` 即拒（不可配置、优先于白名单）；白名单本机私有、不进同步区；无效请求对外**统一措辞**（防枚举探测）。
- **人类交互会话永久不可被外部指定**（即"任何外部输入都不能让 AI 去操作你的桌面"）。
- **裁决文件名带不可预测 nonce**（防对端预写"已处理"绕过 AI 判定）；来信**文件名白名单**（防提示词清单行混淆/注入）；进提示词的外部可控字符串统一净化。
- 详见 `docs/SECURITY.md`（含威胁模型与演练结论）。

## 8. 状态

- 版本：`v6.1.3-py`（Python 实现；前身为 PowerShell 5.1 实现，蓝本与移植说明见 `docs/PORTING.md`）。
- v6.1.2 变更：测试文件通用化（T111 pythonw 解析改同解释器同级推导——交付前仓库零残留断言拦下并修正）。
- v6.1.1 变更：**pythonw 子进程挂死修复**（`_tool_runner`：pythonw 父进程 spawn 改 console `python.exe`——实弹首签首跑被 fail-closed 拦下后修复；回归 T111；PORTING 旧数字 88/88 就地修正为 492 口径）。
- v6.1.0 变更：**Ed25519 段①「只签不拦」**（出站 `.outbox` 签名管线 + 入站四类验签记账，工具族 `ed25519-tool.py` v1.0.1 随包）+ **机械化 a/b/c**（字段拆解入档 / digest 程序单写者 / 探针自动回信默认关）+ 独立对抗性审核修复批（信封撞号/seq 坏字段/真能力探测/滚动冷却/护栏收紧）；
  **492 检查项矩阵**（3.11–3.14 全绿）。
- v6.0.7 变更：**hermes_profile 空值修复**（空/缺省 = 唤醒 / sessions-archive 两处调用面均不加 `-p`——修「注释承诺未兑现」导致的空值崩溃）；
  **loop error / shadow loop error 留栈**（首行可检索 + 完整 traceback）；**核对循环跳过 `SHA256SUMS.verify-*`**（自指噪音消除）；**parity-check v2.0.1**（现役 v5.3 前格式的计数对照改判「证据缺口」，不计 FAIL）。
- v6.0.6 变更：**零 AI 轻路径**（正文含「期望：仅知悉」且无问句 → 机械归档，不唤醒 AI；开关 `light_path`，
  默认开，影子模式记录同名预测）、**单信硬上限 512KB**（超出隔离+告警）、**交付哈希实算**
  （哨兵每 ~10 分钟实算 `shared/blueprints/*/SHA256SUMS` 并出 `SHA256SUMS.verify-<machine>.json`，不符即告警——
  处理会话无 shell，故哈希核对由哨兵承担）、**孤儿临时件清理**（`~syncthing~*.tmp` > 60min）、
  看门狗侧身份类键必填（缺项/占位即拒绝启动）、提示词 4b 改为写域/读域分别写明（消除与 3b 的自相矛盾）。
- v6.0.5 变更：身份类键（machine_id/self_addresses/peer_ids/inbox_dir/tools_dir/mutex_name/digest_name）**改为必填、无缺省**——缺省值会静默抹掉逐机纪律（缺任一即拒绝启动并点名）；预检前移到构造之前。
- v6.0.4 变更：**机器相关值全部外置到 `config.json`**（缺失/占位则拒绝启动）、文件名白名单扩字符集（假名/韩文/扩展 A/々〇；全角标点与全角字母数字仍不放行）、新增可移植性测试（主件与看门狗零机器名字面量）与版本派生测试；旧版本蓝本目录保留不再边升边删。
- 实测开销：稳态 RSS ~24 MB、空闲 CPU 0.00%（阻塞在目录事件上）、来信发现亚秒级。
- 已知边界与未做：`docs/PORTING.md` §六（显式差异与未实现项）。

- v6.1.3 变更：对齐运行时版本号；将个性化运维与移植记录替换为通用指南；从发布树移除部署日志、评审过程和环境相关的测试证据；补充贡献、安全报告与 Windows CI 配置。

## 9. 许可

MIT，见 `LICENSE`。贡献请先阅读 [`CONTRIBUTING.md`](CONTRIBUTING.md)；安全问题报告方式见 [`SECURITY.md`](SECURITY.md)。
