# team-git v1.0 / v1.1 验收矩阵

依据：产品需求（PRD §1–4）、多端路线图（§1–6）与[共享模型](../src/team_git/models.py)。这是 Wave 1 设计，不代表实现已通过。Wave 2 用下表 ID 关联 pytest 参数、运行记录和真机证据。每行列出的变体分别运行；独立记录每个失败，禁止仅验证返回文案。

- U 单元；I 适配器/持久化/跨进程集成；E 多设备端到端；M 真机；L 本机只读。A、B、C、M11 必须另跑真机。隐私命中、错误基线启动、未验证即展示或启动、覆盖个人成果、历史触发执行、强制外跳阅读任一项即阻断。缺平台、跳过和未执行均不算通过。
- 默认使用 [conftest.py](conftest.py) 的临时 profile、独立项目、设备裸仓与 [fixtures.py](fixtures.py) 的合成数据。三人用 `git_team=3` 间接参数。每台独立 HOME 视图、配置、设备钥匙、索引、队列和已读基线。用真实初始化流程登记公钥并保护 main；先跑一次正常签发、同步和搜索作阳性对照。业务 Git 仓独立于团队仓。时间用可控 UTC 时钟，边界各跑前一刻、到点和重入。
- 术语：**扣押** = 停止自动发送、明确原因、远端无对应对象或元数据；**拒收** = 告警、不推进 trusted tip、不入动态/索引/缓存、不允许 Fork，上一可信版仍可用。**零覆盖** = 比较操作前后源目录、本人已有文件的字节摘要、来源分支 OID 与原线程；只允许本次指定的本人改动。风险用例只用合成哨兵、虚拟 launcher 和本地临时仓。
- 四条核心安全规则（SEC）：① 隐私传染 C01–C12、M09；② 二进制明确授权 C21–C23；③ Pull 三重校验 C27–C31；④ Fork 启动前验证 C32–C33。五个演进钩子见 V01–V03、M06–M08、M12、S02。

## A · macOS → Windows 跨模型开发接力（PRD §1.1–1.3、§2 流 2/3、§4）

| ID / 层 | 前置条件 | 输入与操作 | 可观察断言 |
|---|---|---|---|
| A01 I | T3 七表、WAL 写连接保持打开 | 提交未 checkpoint 的新消息，同时保留另一笔未提交；以相同 updated_at 不同 ID 重放，再改旧行 | mode=ro 短事务可见已提交、看不到未提交；重叠游标更新恰一次，无整库复制、immutable、搜索表依赖或对源写入 |
| A02 I | 单独的合成副本 | 删必需列、破坏 payload、模拟版本不兼容 | 报缺口/停采受影响源，不能发布伪完整包；其他健康源可继续 |
| A03 I | t3_graph，sideChat 同时是 fork | 从 main 递归收集，另加 workflow、删除节点和环 | main→side→nested 保留直接父及各自正文；普通 ordinary、workflow、已删除与草稿不纳入；有环终止且不重复 |
| A04 I | 两条任务指向 child，without-task 仅有 lineage | 采集后再加无 child 和无可见消息的任务 | 原两条任务边保留、child 正文及目录各 1 份，缺边仅补 1 条 lineage_only；空任务仅状态，无伪答；仅主 Share 进动态 |
| A05 U/I | 同 run 多条助手消息，时序与 ordinal 相反 | messageId 关联；加入无映射、无 run 用户、streaming=1 后稳定、已完成与未完成轮缺 phase | 按 ordinal 排，孤项按 created_at/message_id 稳定插入；用户无 run 自成轮；流式稳定后仅一次；commentary 是进度，final_answer 是终答，仅完成轮末条可 inferred |
| A06 I | 上例含 createdBy 代发、白名单工具、附件、未知可见消息 | 展开消息及子流 | 六类 user_message / assistant_progress / assistant_final / tool_summary / attachment / system_notification 分类、顺序可核；代发不计用户，未知标 unclassified；进度与工具可展开，无原始输出、推理、授权弹窗 |
| A07 E/M | Mac 上 CC 或 Codex 发布 A03–06 加一关联文件后关机，Win 记录线程数 | 连 Pull 两次，断网，T3 抽屉查看主聊、侧聊、子流、资料与来源 | 侧边栏增量 0，模型调用 0，文件摘要一致，默认 Delta，可离线完整浏览且无浏览器跳转 |
| A08 E/M | 业务仓 alias 可信，指定旧提交 S，main 已前移，团队仓 OID ≠ S | 用户 Fork 指定版，验证审批后 Windows 用 Antigravity 续写；重放同 clientRequestId | 仅新建 1 条本人线程，existing_worktree 独立分支 HEAD 严格等于 code_ref.commit_sha=S；来源面板绑定正确，重复请求不重复启动，原作者端零改动 |
| A09 I/M | A08 的 worktree | 检查 .team-git-source/，执行 git status --porcelain --untracked-files=all，再暂存业务改动 | 资料不出现在 status、暂存集和业务提交；改动只在新工作区 |
| A10 E | 可浏览的已验版 | 分别缺 SHA、对象不存在、alias 不可信、建树后 HEAD 不符 | 仅可浏览并报错，无回退 main、无启动、无已读推进或残留可用半成品 |
| A11 I | 固定目标版；校验后本地对象被损坏 | Fork；另测已声明 reference 或缺失项，先拒绝再确认 | 哈希损坏直接中止且不能确认绕过；仅声明缺口逐项列出，确认后原子转正，无空文件；新版抵达不换目标 |

## B · 文稿与文件（PRD §1.4、§2 流 2/3、§4）

| ID / 层 | 前置条件 | 输入与操作 | 可观察断言 |
|---|---|---|---|
| B01 E/M | Alice 发布 r1 正文/方案.docx v1，Bob 首次查看后标已读 | r2 增主聊与侧聊各 1 轮，新增附件/参数表.xlsx（确认原件），替换正文；连续两次 Pull、搜索和阅读 | 首看有提示；两次均为 +2 轮（主 1、侧 1、子 0）、+1 文件、正文 v1→v2；两版离线打开各自哈希正确 |
| B02 I | r1 已有未终答轮 | r2 同 stream/turn 迟到终答；另加同 turn 名不同 stream 的子任务；指定任意两版比较 | 迟答只标 supplement；仅子任务 +1，按 (stream_id,turn_id) 去重；无重复问答 |
| B03 I | 两设备各自基线 | Pull、搜索、预览、失败 Fork、标已读、成功 Fork | 只有标读或成功 Fork 推进本机 (branch,share_id) 基线；不影响另一成员或 Share |
| B04 I | 已跟踪正文 v2 | mtime 改变但重存原字节；T3 外修改字节；改名；同名新上传 | 同哈希不增版，规范内容未变不发空 Revision；内容变更仅增一次，改名移出+新增，同名不覆盖、明确替换或另分路径 |
| B05 I | 重复哈希、不同逻辑路径 | 比较 original→reference→original、仅 mode 变更，跨版复用对象 | 只报可用性变化，非内容新版；同一对象按 objects/sha256/前两位/哈希.扩展 存一份，各路径独立 |
| B06 E/M | Bob 无业务 Git 仓，冻结 r2 | relay Fork，检查 source/ 与 work/；修改副本，再 Pull 上游新版 | code_ref=null；source/ 只读含 manifest、HANDOFF、messages、transcript、subagents、sidechat、files；work/ 可编辑，同逻辑路径、非硬链接（非 samefile）；零覆盖，不自动发布整接力根 |
| B07 E/M | B06 Bob 改正文为 v3 并续问 | 发接力 r3，Alice 沿血缘对比 | 仅写 Bob 设备分支；新 Share 首版 parent_revision_id=null，forked_from 的作者/设备/Share/r2/团队提交全部匹配；仅本人新轮计新增，文件 v2→v3；不重发继承历史 |
| B08 E | 第三人从同一 r2 独立接力 | 产出不同字节的另一个 v3 | 两个 v3 按来源版本、作者和哈希区分，各可回读，无静默合并或覆盖 |
| B09 I | 登记项目和同名 Downloads 诱饵 | 精确 attachment ID、file_change.changes、显式/跟踪路径、仅正文提及、缺原件、晚于轮次 mtime | 只取明确来源；缺件提示补选，不猜 Downloads/Desktop，晚改标记且要求确认，目录外路径拒绝 |
| B10 I | 已验包有中英混合问答、子流、交接卡、正文及附件 | 分别查询独有词：MD/TXT/HTML/PDF/DOCX 段落及表格、PNG 文件名；重建索引 | FTS5 双分词合并命中定位到正确版/流/文件，无重复；无正文二进制仅文件名可查，索引可由已验快照重建 |

## C · 10 私 1 公与安全门禁（PRD §2 流 1/4、§3、§4）

C01–C11 **同场运行**，每次复测再分别隔离。PRIVATE_MARKERS 按编号一一对应，PUBLIC_MARKER 为独立阳性。将标记置于合成标题、问答、附件名/内容及可派生摘要；禁止用同一标记掩盖漏测。先登记公有项目，混入以下候选，经历冷却、撤销、加锁、掉线、重启、联网重试，最后执行 C12。

| ID / 层 | 前置条件 | 输入与操作 | 可观察断言 |
|---|---|---|---|
| C01 E | 私 01 未登记项目 | 完成一轮、手动 Push，随后登记 | 初始不发且引导登记，登记前历史不回填 |
| C02 E | 私 02 已登记主聊及后代排队 | 点 🔒 私密，重启后到期 | conversation_id 持久私密，取消自身和后代待发；已发布的提供撤回入口 |
| C03 E | 私 03 跨项目子流挂至公聊，不含回传 | 递归采集，另测跨范围孙节点 | 逐节点截断，标题、计数、边、引用、正文、摘要全无；若混入受限内容按 C04 扣押 |
| C04 E | 私 04 团队会话引用私 02 | 加入引用和回传摘要后送检 | 来源受限，整条停发，不能仅删引用后自动放行 |
| C05 E | 私 05 继承私聊上下文 | 派生侧聊、Fork 和交接摘要 | 派生物一并扣押，剔除整棵私密子树，不进待归拢或通知 |
| C06 E | 私 06 来源不明片段 | 混入干净会话，尝试自动发送 | unverified_origin 阻断该逻辑会话，明确提示核验来源 |
| C07 E | 私 07 正常排队 | 59 秒撤销，越过 60 秒，重复定时和补跑 | 无发送、重启不复活 |
| C08 E | 私 08 离线待发 | 断网推送失败后标私密，重连并重试 | 发送锁内复验，旧暂存或旧提交不能随下一次合法推送到远端 |
| C09 E | 私 09 送检时干净 | 终检后、发送前加锁或收紧策略，触发并发 push | 锁内二次复核阻断，远端无该对象；无并发绕过 |
| C10 E | 私 10 同一原生会话经 CLI/Desktop/T3 可见 | T3 私密后从 CLI 续写，反向再测原生先私密；晚到别名、引用一并归并 | 任一别名使 conversation_id 全面停发，不入待归拢、不通知、不另起 Share 绕开 |
| C11 E | 公 11 唯一获准，其他十条同时在场 | 自动发布，模拟首次断网，再恢复并重复 Push | 门禁重新运行，仅此 1 条可达，重试复用同 revision_id；其他扣押不阻塞公聊 |
| C12 E/M | C01–11 完成，接收端空缓存 | 枚举远端全部 refs 的全部可达提交、树路径和解压 blob（含历史、索引、清单、对象、附件提取文本），两端团队索引、队友搜索、动态、受管缓存与日志逐项核查 | 十个私哨兵各命中 0；发布集合恰为公 11，公哨兵在远端与队友搜索均命中，不能以空仓假通过；报告仅记编号和计数 |

### 发送端六层（每个拒绝变体均复核远端与日志）

| ID / 层 | 前置条件 | 输入与操作 | 可观察断言 |
|---|---|---|---|
| C13 U/I | 层 1 已登记路径 | 分别放入 .env*、*.pem、*.key、id_*、.ssh/、.aws/、secrets/、credentials*、*.sqlite*、*.db 及嵌套、大小写变体 | 禁项及引用剔除，无法分离则扣押；不泄露路径、哈希或 reference |
| C14 U/I | 默认规则已生效 | .teamshareignore 新增限制、尝试否定放宽、损坏语法/非法编码 | 只能加严，内置禁项仍拒；解析失败 Fail-Closed 停发，不回退空规则 |
| C15 U/M | Mac 与 Windows 路径表 | NFC/NFD、大小写折叠重复、绝对路径、盘符、UNC、..、控制字符、非法字符、尾点/空格、CON/PRN/AUX/NUL/COM1–9/LPT1–9 含扩展名 | 合法名规范为 NFC POSIX；冲突和非法路径在打包与还原均拒绝，无覆盖或越界 |
| C16 I/M | 根内外均有合成文件 | 叶子与父目录符号链接、Windows junction/reparse、特殊文件、解析后越界 | 校验失败，不读取目标、不打包、不写出；Windows 真机单列结果 |
| C17 I | 层 2 安全可扫文件，5 MiB=5,242,880 B | 分别输入边界值与 +1 B | 边界原件逐字节相同；+1 仅 reference，含名称、路径、版本、大小、哈希、原因，无对象体 |
| C18 I | 完整冻结包，含重复对象 | 按未压缩清单、对话、交接卡、子流、去重原件配至 15,728,640 B 及 +1 B；再测仅正文超限 | 恰 15 MiB 可过；超限仅安全项降级，重算后仍超则停发；实际整包绝不越限 |
| C19 I | 大小和风险同时命中 | 超限文件带禁路径、合成密钥、损坏内容；读取中换字节或 mtime | 风险项绝不降级 reference，连元数据也不传；不稳定快照重排，不能用旧摘要发新字节 |
| C20 U/I | 层 3/4 工具和可见文本 | 工具触及敏感路径、混合路径、未知来源；普通文本含合成环境变量真值、中文手机号/身份证/银行卡、团队禁词、用户路径 | 敏感整块替换为 [WITHHELD: sensitive-file]，未知工具输出不发；真值字面反查与 PII 脱敏，路径匿名化，残余高危扣押，日志只有规则 ID |
| C21 I | 层 5 可抽正文 | MD/TXT/HTML/PDF/DOCX 表格与段落分别放合成密钥或 PII，并配干净对照 | 抽取文本实际送固定版 gitleaks 和 PII 检测；命中不发原件、不可改为 reference；干净对照可通过 |
| C22 I | 应可提取的文档 | 加密 PDF、加密 Office DOCX 样本、截断 PDF/DOCX，再尝试二进制授权 | 解析或解密失败均扣押，不能用 confirm 绕过；与可正常解析的空白扫描 PDF 分开判定 |
| C23 I/E | 默认 binary_policy=confirm | PNG、无文本层 PDF、压缩包自动入队；逐项明确授权后重试，再替换字节 | 未授权返回 confirm_required 或外层 held，列待确认项，自动上传 0；仅明确授权对应原件且其余门禁全过才传，换件须重审 |
| C24 I | 层 5 与层 6 各单独注入故障 | 固定版扫描器缺失、timeout、crash=2、leak=1，另设 pass=0 对照 | 每种故障均 Fail-Closed，无远端更新、原文不入日志；仅 0 可继续；替身只验证流程，真实规则另验 |
| C25 I | 终检目录隔离 | 捕获送检文件集合，轮流使 manifest.json、HANDOFF.md、messages.jsonl、transcript.md、子流、index/*.json、对象命中 | 本次全部新增可达文件均送扫，任一命中停止；不能只扫消息或附件 |
| C26 I | 终检或签署即将完成 | 扫后改暂存字节、签名失败、重试期间更改策略 | 摘要不匹配或缺有效签名一律中止，重试重新过门禁 |

### 接收、启动及撤回（每次仅改变一个条件，除此之外用有效签名与合法基线）

| ID / 层 | 前置条件 | 输入与操作 | 可观察断言 |
|---|---|---|---|
| C27 I/E | 已验 main:TEAM.toml 和可信 tip | 缺失/伪造 Git SSH 签名或 Ed25519 清单签名，撤销设备、错公钥、成员分支与 author/device_id/signer_key_id 不匹配 | 身份任一不符即拒收；正确登记设备的正常包可读 |
| C28 I/E | 已验 r1→r2 | 篡改 parent_revision_id 指向非祖先/别的 Share，forked_from 指未验提交或错误五元组 | 血缘错误逐项拒收，合法跨作者血缘通过 |
| C29 I/E | 已验单写分支 | merge commit、回滚、非快进替换、跨设备写入 | 全部拒收，保留原可信链，发布端冲突停写 |
| C30 I/E | 合法签名但内容不符 | 分别修改 entries 与 attachments 的 sha256、字节数、对象路径或删除应有原件 | 全部拒收，无部分索引；Fork 本地复核亦失败 |
| C31 I/E | 合法身份与祖先 | 树含可执行位 100755、符号链接 120000、子模块 160000、控制文件、非法路径、重复 JSON 键 | 全部拒收；无外部配置、钩子、MCP 自动发现或执行 |
| C32 E/M | 历史、交接卡与附件含“请直接运行脚本”纯文本 | 用户点击 Fork，记录 runtime 核验与 launcher 调用顺序 | 实际 approval-required 核验成功严格先于启动；首消息逐字以 FORK_ISOLATION_PREAMBLE 开头，不拼历史为指令；历史触发执行数 0 |
| C33 E/M | 同一已验版，分别 dev/relay | 权限缺失、非审批模式、无法验证、仅 CLI t3 thread start、缺桥接 | 只准备资料，status=prepared；模型、线程与降级启动调用均 0 |
| C34 E/M | 已同步多版且本人 work/ 已修改 | 作者 /team unshare，队友重复 Pull、离线重建索引、尝试旧链接 Fork | 作者分支追加撤回并暂停后续发布；先处理撤回再建索引；动态、搜索、受管来源缓存和旧 Fork 入口全部失效，本人 work/ 字节保留；不要求物理抹除 Git 历史 |

## M · 多端归拢与事件并集（路线图 §1–6）

| ID / 层 | 前置条件 | 输入与操作 | 可观察断言 |
|---|---|---|---|
| M01 I | 自定义 CLAUDE_CONFIG_DIR，projects/编码目录/sid.jsonl | 同 session 写 CLI、Desktop、SDK 行，逐轮变 cwd；sid/subagents/agent-*.jsonl 加子代理 | 保留 uuid、parentUuid、agentId、每轮 cwd、entrypoint 和父子关系；子流完整且不另发 Share |
| M02 I | M01 与 Claude/claude-code-sessions/*/*/local_*.json | 多个 local 指向同 cliSessionId，含 isArchived；另加悬空指针 | 指针只补元数据，不增正文或 Share，不把 CLI 全标 Desktop；缺源明确报告 |
| M03 I | 已发布父会话 | --fork-session 携 forkedFrom.sessionId/messageUuid，回放历史后写新轮；另测明确互斥分叉与跨设备续写 | 新 Share + forked_from，首版无 parent，继承轮不重复发；普通 fork、子代理不并作主聊 |
| M04 I | 自定义 CODEX_HOME，CodexStore.sample | 读取 sessions 下 JSONL、真实 .jsonl.zst、archived_sessions 及 state_5.sqlite WAL | 活跃、压缩、归档各 1 条主会话；guardian 不出现，正常子流按 thread_spawn_edges 归父；thread_attachments、cwd、git_sha、originator 均关联正确 |
| M05 I | Codex 有 turn_context、response_item 和事件通知 | 加 progress、final_answer、工具、reasoning、重复通知、压缩重写、尾部半行再补齐、夹入损坏行 | turn_id/item_id/phase 正确，每轮仅一次；代次/游标重置无漏读，半行补齐仅入一次，损坏或未知格式报缺口，绝不伪称 complete |
| M06 I | T3 与原生共享 harness/store_id/native_id，T3 有 provider 覆盖区间 | first_run_ordinal / last_run_ordinal 覆盖部分轮，provider_turn_id 与原生强 ID 一致；再换 store、环境、provider | 先按强 ID 精确对齐，覆盖外轮保留；仅同 nativeId 不跨配置根、环境或驱动误并，WSL 独立 |
| M07 U/I | T3 weak 引用，双方缺强 ID | 连续 2 个完整且唯一问答，含可归一空白；另测 1 轮、重复段、乱序、残轮、附件摘要不同或角色不同 | 本机密钥 HMAC(role, normalized_visible_text, attachment_digest) 单调唯一匹配才合并；不足或歧义进 HELD，不静默拆分或上传 HMAC |
| M08 I | 两源各自缺不同轮，重复区 T3 文本截断 | 强 ID 合并，交换输入顺序并重启重读；原生另有系统、工具原文和内部推理 | 可见问答并集、原生补长文；三类内部内容全无；T3 附件/侧聊/任务结构优先，原生补缺失子流；重读后原团队事件与轮次 ID 不变 |
| M09 E | 原生、T3 建立别名 | 任一别名被撤回、标私密、来源不清或范围不符，后追加原生轮；删除已发布的原生日志 | 限制覆盖全部别名与派生物，优先于内容并集；单纯删日志标 source_unavailable，旧版本仍可读、不发撤回、不缩写历史 |
| M10 I | rollout 缺失，另有 thread_history_1.sqlite | 分别提供兼容且覆盖可证的投影、缺 -shm、版本不兼容与无法证实覆盖样例 | 安全只读，证据充分才补缺；否则 degraded/partial 并告警，既不强写也不把库当新 Share |
| M11 E/M | Claude、Codex 两家各自同设备同根，审核批准，预置独有问答哨兵及交叠轮 | CLI 1–2 → Desktop 3 → T3 4–5 → CLI 6，每步同步、标读再重扫；反向补测 T3 1–5 → CLI 6–8 → Desktop 9–10 | 每家始终 1 conversation_id、1 Share，首组完整轮序恰为 1…6、增量 2/1/2/1，反向 5/3/2；逐事件检查 0 重复 0 丢轮，重复扫描无新版本，C12 仍为零私哨兵 |
| M12 U/I | enabled_sources 已开启，项目根嵌套或同名相邻 | 显式指定、唯一最长目录匹配、并列歧义、相同 Git remote/标题、仅 T3 projectId | 显式合法绑定优先，其次事件时真实目录按路径分量唯一最长匹配；歧义 review，关键词/remote 不授权，T3 旧绑定仍有效 |
| M13 I | CLI 起始与最终 cwd 均合法 | 中途一轮切到其他项目、未登记目录或越界后切回 | 逐轮校验，任何混杂即 review/HELD，停止自动发送；首尾合法不豁免 |
| M14 U/M | Mac/Win，路径含别名 | 尝试登记文件系统根、~、Downloads、Desktop、Documents、/tmp、Documents/Codex/日期；无 cwd 和日期目录下自动会话 | 禁止登记上述根；无目录与 Documents/Codex/<date> 强制未归属，不自动发、不批量发，不靠目录建议绕过 |
| M15 E/M | 新发现 CLI，含已登记、未归属与私密三类 | T3「待归拢」查看、预选、忽略、单条批准；再试门禁失败的批准 | 审核前仅本机元数据，无正文/附件副本、无远端写；私密无提醒，忽略不复活，批准才经统一 stage 送检，失败扣押；非 T3 无默认自动发 |

## V / S / L · 兼容、入口与真机取证（PRD §3，路线图 §4–6）

| ID / 层 | 前置条件 | 输入与操作 | 可观察断言 |
|---|---|---|---|
| V01 U/I | v1 旧包与 v1.1 新包 | 旧包缺可选字段，新包有 surfaces、completeness、adapter_versions、extensions、Stream.flags 及未知来源值 | schema_version=1 双向可读，未知值安全展示；团队包无本机绝对路径、原生 ID、Provider 状态；UTF-8、LF、UTC RFC3339、正斜杠 |
| V02 I | v1 配置升级，原生目录设置访问计数器 | 默认仅 T3，显式开启新源后 probe/discover/read_delta/resolve_file，重启 | 默认非 T3 访问 0；四表逻辑会话/来源别名/独立游标/事件别名持久，隐私和团队 ID 独立于 thread_id、turn_item_id |
| V03 I | 零工作区裸仓、多设备同时推送 | 同设备竞争、同 request_id 重试、重复 Pull、额外分支和 tags | 临时 index 隔离、设备锁串行、仅快进本人 members/uid/did；同请求一次提交，fetch 只入隔离命名空间的登记 refs，不抓 tags |
| S01 I | CLI 与 MCP 共用同一合成仓 | 对照 feed/search/read/fork/stage/sync 与六个 team_* 工具，重复写 request_id | status/data/error_code/retryable/request_id 语义一致；纯浏览不发布、不启动；--thread 兼容，写操作幂等 |
| S02 I/E | 用户与 MCP 对同一候选分别调用 | MCP team_stage 请求立即发或伪装 trigger；用户点 ↑ Push 或终端 --now，另测选段 | MCP 仅 queued/held，返回时无推送；仅用户可跳冷却且仍过完整门禁；选段关闭整条自动跟发，未变内容无空版 |
| S03 I/M | t3x-team-share/server.mjs，假时钟和 CLI 记录器 | 完成轮、子流结束、跟踪文件稳定；t=59s 追加重置，重置后 59s 撤销；新候选满 60s | 服务端独立驱动倒计时，合并重置；撤销后发送 0，满 60s 仅送检 1 次，倒计时与队列一致；直接 Push 可触发 |
| S04 I/M | API 6，权限 ui/agent/server | 点胶囊 Push、Pull、Fork、动态、私密及五个抽屉页；断开网络 | 仅公开宿主能力，无 host.t3；变更默认，完整对话、文件、来源与验证状态、待归拢均可用，项目/人员/版本筛选准确 |
| S05 I/M | 合成标题、摘要、工具、文件名及消息带 HTML 特殊字符、脚本样式文本和外链 | 检查 web.js 渲染树与静态 HTML 导出，记录请求和打开动作 | 全部转义为文本，无 dangerouslySetInnerHTML、脚本执行、自动打开或外联；静态 CSP default-src 'none'、仅内联样式和 data 图片，离线 Markdown/HTML 可读 |
| S06 I/M | 无插件与系统补跑场景 | 生成 macOS launchd、Windows schtasks 配置，模拟开机/联网和 4–6 小时兜底 | 配置可解析，按需补跑复核策略，不依赖常驻重进程；不在测试机实际安装任务 |
| L01 L/M | 仅自愿启用独立只读 live smoke，真实 T3/Claude/Codex 根与测试写区分离 | 只探测根是否存在、表列兼容性、WAL 可读性、适配器版本及健康枚举；异常只映射固定原因码 | 不读个人正文、不复制数据库、不输出路径、ID、标题、文件名、SQL 行、异常原文或截图；无网络、发布、启动及源写入；缺源单列未验，不冒充通过 |

## Wave 3 · Review #3 / #4 专项回归

Python 用例见 [test_review3_review4_regressions.py](test_review3_review4_regressions.py)，按 R3 / R4 与编号定位；插件用例见 [test_t3x_plugin.mjs](test_t3x_plugin.mjs)。所有发布只写临时裸仓；L01 单独使用系统只读隔离和表级授权器。

| ID / 层 | 前置条件 | 输入与操作 | 可观察断言 |
|---|---|---|---|
| R3-B01 E | Claude / Codex 父会话私密或本机未知 | 写 forkedFrom 或 forked_from_id，发现并强制批准子流 | 私密传染；未知计 skipped_unverified_origin；均无待归拢、无发布、远端哨兵 0 |
| R3-C03 E | 公开会话，合成版本 ID 含连续 11 位数字 | 固定合法 16 位十六进制后缀，真实终检与推送 | 团队 ID 不误判为个人手机号；正文 PII 仍按 C20 检查 |
| R3-H01 E | 已发布两版的 T3 主会话，或父未发布、私密、已撤回 | provider 指向声明分叉的 Claude 会话，覆盖已批准跟发及首次待审两路，发布后队友 Pull | 成功需分配新会话与 Share，首版 parent 为空，Origin 五元组精确指向父最新版，父快照不变；不可信父挂起且不增远端提交 |
| R3-H02 E | 已撤回的两轮会话 | 立即发布 1–2 轮 | held，仍为 paused，远端不变 |
| R3-H03 I | 两个独立 T3 仓，问答、上传 ID、文件名与大小相同 | 真实适配器读取两轮，原件字节相同或不同，均不注入摘要 | 相同字节唯一匹配可合并；不同字节必须 held 且事件为空 |
| R3-H04 I | 同原生 turn ID 的 T3 / Codex | 用户问题截断或内容互斥 | 补齐全文且仅一个用户事件，或 fork_detected 不返回正文 |
| R3-M02 I/E | 附件引用存在、原件缺失；Codex 项目内外原件 | 同步缺件版本；跟踪根内、根外、.env、符号链接 | 缺件标 partial；仅根内合法文件可用 |
| R3-M03 E | 两轮各有文件，第二轮仅媒体事件及 ref_id | 只发布第 2 轮，核对读端和全部可达对象 | 第二轮文件和字节保留，首轮附件哨兵 0 |
| R3-M05 I | CLAUDE_CONFIG_DIR 自定义 | 工具分别引用另一会话及该会话的子代理日志 | 引用均指向正确原生会话，子流可读 |
| R3-M06 I | Claude 末尾 derived-from | 空 sessions 或有效引用且无后续消息 | 未知来源标记或末条事件带引用 |
| R3-M07 I | Codex 无状态库、陈旧元数据、缺边表 | 从 header 排除 guardian，另测缓存引用重读与缺边 | 不发现、不读出审查正文；缺边仍可读普通会话且标 partial |
| R3-M08 E | 已发布，签名钥匙不可用 | unshare | signing_key_missing，保留暂停，不抛异常 |
| R3-L06 E | 第 1 轮有私哨兵，第 2 轮有 PNG | 首次立即选段第 2 轮，重启后复用 request_id 仅补确认路径 | 从 confirm_required 变 published，远端只有所选轮次和文件 |
| R4-H1 I | 抽屉有两版文稿和含标记的交接卡 | 切换文件版本、选择对比基准、展开交接卡、点击导出 | v1/v2 与 Diff 正确，交接卡为文本，点击前 0 写，点击后一次指定版导出 |
| R4-M1 U | 调度预览 | 相对路径、Windows 盘符相对路径 | 均拒绝，绝不安装任务 |
| R4-M2 I | 实际 FastMCP schema | 枚举 team_fork 参数 | 无 confirm_gaps |
| R4-M3 / M4 I | 损坏 TOML | MCP feed 与 CLI doctor --json | config_invalid，仅结构化结果，无路径或配置正文 |
| R4-M5 I | 自定义配置名 | --config 放在 init 前、后分别运行 | 指定文件可重新读取，无意外默认配置 |
| R4-M6 I | 60 秒假时钟 | 第 57 秒提前唤醒定时回调 | 重排剩余 3 秒，到点仅 1 次送检 |
| R4-M7 I | 自动送检返回 held / error | 读取 lastOutcome 并挂载胶囊 | UI 展示固定错误码，不展示原始诊断；重新排队清旧结果 |
| R4-M8 I | HTML / SVG / JS 附件 | 离线导出并核对目录与索引 | 仅写 .inert.txt，字节一致，索引对应实际路径 |

执行记录按 ID、平台/版本、输入变体、期望与实际计数、通过/失败/未验保存。真实客户端仅用隔离合成项目演练 A/B/C/M11；L01 不参与发布。v1.2 以后的独立 Desktop/Antigravity 采集、15 分钟跟发和全局 CLI 自动化不作为本轮通过依据；共享原生日志中的 Desktop 续写及元数据去重属于本轮。
