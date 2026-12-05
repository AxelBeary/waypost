# 架构与设计决策

## 1. 组件

| 组件 | 文件 | 职责 |
|---|---|---|
| 哨兵 | `src/comms-sentinel.py` | 单文件、仅标准库。扫描信箱 → 判重 → 路由 → 唤醒无头 AI 会话 → 读裁决对账 → 归档/死信 → 写状态板与证据链。模式：`run`（常驻）/ `shadow`（只观察不动作）/ `once`（一轮，沙箱）/ `status` |
| 启动器 + 看门狗 | `src/comms-watchdog.py` | `start`（隐藏控制台分离启动 + 判活重试）；`check`（每 5 分钟判活，死了拉起）；`stop`（STOP 文件优雅停机 + 窄兜底）；`status`；`probe`（非破坏性启动方式探针）。零常驻 |
| 影子对照器 | `tools/parity-check.py` | 把影子的决策日志与现役证据链（`runs.jsonl` + `watch.log`）逐封比对，输出硬性/软性差异三张表 |
| 沙箱 | `tests/` | 假 AI CLI（可注入租约/超时/失败/缺行/坏指纹等结局）+ 502 检查项用例矩阵 |

## 2. 数据流（一轮处理）

```
目录事件（信箱）→ 扫描 *.md
  ├─ 名字判定：is_for_me(*-to-<本机>-) / is_outgoing(<本机>-to-) / 隐藏(*.tmp、~syncthing~*、.sync-conflict-*)
  ├─ 文件名白名单（ASCII+CJK，≤120）→ 不合规：隔离 + 告警（不进提示词）
  ├─ 快路径（state 命中 sz+mt±20 tick）→ 按状态决策（终态跳过 / 退避 / 死信）
  ├─ 慢路径（算 sha256）→ 内容指纹判重（name|sha256）：已处理过 → 归档 duplicates，不唤醒
  └─ 新候选 → 取批（≤10 封）→ 逐封解析信头 → 按目标会话分组（异目标留待下轮）
        → 派生每批会话名 <worker>@<batchId>
        → 写提示词（规则 0–8c）→ 唤醒 AI（工具面=4 文件工具，写域=信箱）
        → 读裁决文件（带 nonce 的文件名）逐封对账 → 落终态 → 归档
        → 预算/退避/计数/告警 → 写 STATUS + runs.jsonl
```

## 3. 关键设计决策（附理由）

1. **机械优先**：判重/裁决/路由/计数/告警/归档全部在程序里做，AI 只看内容。理由：省 token、可复现、可审计。**系统里唯一"非机械"的环节是理解信件与起草回信。**
2. **每批零历史会话**：处理会话按批派生 `<worker>@<batchId>`，而非长期复用同一会话。理由：长期会话会反复触发上下文压缩，注意力被历史批稀释（实测旧设计中单会话累积 507 条消息 / 956K 字符；改为按批后单批 9 条消息、处理时间 183s→64s、工具调用 28→5）。
3. **裁决文件化**：AI 不靠 stdout 汇报，而写结构化裁决（每封一行 JSON + sha256 回填）。理由：stdout 解析脆弱；裁决可对账、可留档、可判"缺失/重复/指纹不符"。**文件名带不可预测 nonce**，以防外部预写"已处理"绕过 AI。
4. **投递即冻结**：信发出后不原地改写，要改就补发说明信（主题 `correction:`）；接收侧按内容指纹判重、重复静默分流。理由：跨机异步，双写必然产生分歧。
5. **状态机显式**：`watch/done/skip/hold/arch/dead/dup` 七态 + 尝试计数/退避/预算。理由：所有失败都有终态且可人工回捞（死信物化 + `.reason.txt`）。
6. **崩溃一致性**：状态/状态板/证据链一律"临时文件 + 原子替换"；归档路径**先落终态再移文件**（崩溃窗口落在"终态 + 文件仍在根目录"，由滞留兜底 `REAP(stuck)` 自愈）。
7. **失败要吵**：死信、连续被拒、裁决缺失、状态陈旧、待办积压都有边沿告警；唤醒基础设施缺失（AI CLI 不存在）时不烧重试次数、转退避 + `wake-failed` 告警。
8. **契约可执行**：交付前两道机械闸门（包布局实跑测试 / 声明 vs 实现逐条 grep）。理由：文档里的"已修"不算数，能被机器否决才算。
9. **证据分级**：结论标注"已实测 / 仅代码审查 / 仅声明"三种级别；影子对照与独立复现各自独立留档。

## 4. 状态与文件布局（运行时）

| 文件/目录 | 作用 | 是否跨机可见 |
|---|---|---|
| `<inbox>/*.md` | 信件本体 | 是（同步区） |
| `<inbox>/archive/`、`archive/duplicates/`、`archive/<name>.@<sha8>.md` | 归档（收件方归档，同步传播） | 是 |
| `<inbox>/dead-letter/` + `*.reason.txt` | 死信终态区（不再自动拾取，人工回捞） | 是 |
| `<inbox>/STATUS-<machine>.md` | 状态板（对端读取心跳新鲜度；字段同时供人读） | 是 |
| `<inbox>/shared/alerts-<machine>.md` | 告警出口（append-only） | 是 |
| `<inbox>/pending-user/` | 待人工拍板事项（一事一文件） | 是 |
| `<tools>/watch-state.json` | 判重与状态机（键 `name\|sha256`；含 `_hour/_routing/_sessarch`） | 否 |
| `<tools>/runs.jsonl` | 每批一行的机器可读证据链 | 否 |
| `<tools>/watch.log` | 人类可读日志（轮转） | 否 |
| `<tools>/verdicts/` | 已消费的裁决文件存档 | 否 |
| `<tools>/config.json` | 本机部署配置（机器相关值全在这里） | 否 |
| `<tools>/PAUSE`、`STOP` | 暂停 / 优雅停机信号 | 否 |

## 5. 配置

机器相关值**全部外置**：`machine_id`、`self_addresses`、`peer_ids`、`peer_device_ids`、`inbox_dir`、`tools_dir`、`hermes_exe`、`hermes_profile`、`verdict_prefix`、`mutex_name`、`syncthing_exe`、`syncthing_home`、`session_main`、`session_backup`、`digest_name`、`reply_prefix`、`pythonw`。

查找顺序：环境变量 `COMMS_CONFIG`（显式指定即权威）＞ 脚本同目录 `config.json` ＞ 工具根 `config.json` ＞ `<哨兵所在目录>/config.json`（参考部署把哨兵放在 `py-sentinel/`，本仓新布局为 `src/` —— 候选表两者都试，故两种布局都能找到配置）。

**配置缺失或仍是占位值时，`run`/`shadow` 会拒绝启动**并给出指引——绝不半配置运行（那会导致"看不见信""写错目录"这类静默事故）。
