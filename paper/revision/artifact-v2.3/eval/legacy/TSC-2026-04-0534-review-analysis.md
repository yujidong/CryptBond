# TSC-2026-04-0534 审稿分析与回复策略

稿件：Intent-Bound Access Control for Autonomous Service Agents: A Cryptographic Approach
决定：Major Revision（EIC Marco Aiello，2026-11-11），修订截止 2027-01-10
送审版本：`paper/Cryptographic_Access_Control_Without_Privilege_for_AI_Agents/bare_adv.pdf`，13 页双栏；`references.bib` 45 条，其中 25 条为 arXiv 预印本。

---

## 0. 结论先行

AE 的四句话（设计选择无支撑、评估选择无支撑、Section IV 属性无支撑、文献以 arXiv 为主）可以合并成一个判断：这篇论文的**选择**缺少可核验的依据，而它的**机制**本身没有被否定。三位审稿人没有一条意见说协议是错的；火力集中在"为什么这样设计""为什么这样评估""凭什么是这些文献"。

三人的可转化性差别很大。R1 给出 Good 并明说"解决后可从我这里过"，其三条 major（复现包、评估结构、分类器精度与治理摩擦）都是可交付的工作量。R2 给出 Fair，五条意见是标准的期刊施工图（需求来源、属性完备性、方法说明、缺 Discussion、对比表），改动即可满足。R3 给出 Poor 且相关性判为 Irrelevant，七条意见中三条是事实误读、四条是真问题，靠修改无法翻转其价值判断。

因此这一轮的目标不是说服 R3，而是让 AE 能判定"R3 的实质指控已被回应"，同时拿到 R1 与 R2 的 accept。回复信写给 AE 看，R1/R2 是主要读者，R3 只在事实层面回应。

---

## 0.5 已定路线（2026-11-12）

| 决策 | 选择 | 直接后果 |
|---|---|---|
| Guardian 性质 | 只是旧名或内部代号 | 图 1 重画，图内标题去掉 Guardian；28 个含 guardian 字样的文件统一改名（结果 JSON 的配置名、图表脚本、E2E 报告）；`openclaw_guardian_integration/` 改名或移出复现包；论文一个字不提 |
| 治理线 | 管理员上限与人工澄清都做 | 摘要、贡献、架构图改为"组织策略 ∩ 用户意图"；新增两个 RQ 与两组实验；约 8–10 天 |
| 外部基准 | AgentDojo 全量 | adapter 工程 1–2 周，跑批与分析 1–2 周；同时产出攻击成功率与任务完成率，R3 的"没有 agent benchmark"与 R1 的"值不值得用"一起答 |
| 明细表 | 三张移补充材料 | 正文 12–13 页；R2 要的对比表留正文；被移的表在正文留一句指向 |
| MiniMax 数据 | 重跑（两遍 + M3.1-Flash） | 旧 136 动作不可追溯；新数据集 179 / 169 动作（BDR 54.8% / 52.1%），M3.1-Flash 192 动作（56.3%）；模型 id 核对为 M2.7（目录释放 2026-03-18）与 M3.1-Flash（2026-09-16） |

全量 AgentDojo 有一个好处容易被忽略：它自带正常任务，跑完就同时得到"有/无 CryptBond 的任务完成率"，也就是 R1 要的效用—安全权衡，不必另做一套实验。风险是它可能吃掉八周的一半，因此设一个第三周中的检查点：adapter 链路必须跑通 banking 的最小样例（两个任务、一个模型），跑不通就退回一个 suite 加两个模型的规模，其余部分不受影响。

治理线会改变论文的主张，这一点要提前接受：CryptBond 不再是"用户零配置地约束 agent"，而是"组织定上限、用户表达意图、二者交集才可强制"。无 root、无内核改动的卖点不变，但摘要第一段与三条贡献都要重写，架构图要加一层策略来源。

---

## 1. 三位审稿人在评什么

| 审稿人 | 评分 | 真实立场 | 核心指控 | 事实核查 |
|---|---|---|---|---|
| R1 | Good | 想接受，但要求工程与写作上的证明 | 复现包缺失；评估难读且数字对不上；分类器 46.2% 太低；动机缺证据 | "293 vs 280" 属实，且比 R1 以为的更严重（见 §3） |
| R2 | Fair | 程序性、结构性，愿意再看一轮 | 需求来源不明；属性不全且缺标准引用；73 任务与四种配置的来历不清；缺 Discussion 与对比表；图 1 不合格 | 全部属实，全部可修 |
| R3 | Poor | 认为不值得发，且不相信这条路线 | 意图授权不能解决注入；策略应由管理员设定；用户给不出细粒度 scope；解析精度未研究；"service agent" 是措辞包装；无 API 证据；无 agent benchmark；无新颖性 | 一半误读、一半真问题（见 §2.3） |
| AE | — | 以 R1/R2 为准，压 R3 的实质点 | 设计/评估/属性的选择缺支撑；文献基础薄 | 属实 |

一个容易忽略的细节：R2 引用的 "Section IV" 与 "Section VI" 和送审版 8 节编号错位一节（送审版 4 = System Design，5 = Security Analysis，6 = Implementation，7 = Evaluation）。回复信里一律用节标题（"Section 5, Security Analysis"）而不是编号，避免二次错位。

---

## 2. 逐条定性

### 2.1 R1

| 意见 | 定性 | 动作 | 落点 |
|---|---|---|---|
| 复现包（代码 + 数据集，最好容器化） | 真缺陷 | Zenodo DOI + Docker Compose + 一键重生成全部表；含 73 任务与 104 任务数据、模型原始输出、标注脚本 | 新增 Artifact 附录与数据可用性声明 |
| 评估 1/2：表格多、术语先使用后定义、293 vs 280 | 真缺陷 | 评估重构为 RQ1–RQ5；指标前置；每节一表；新增 Discussion；补具体任务例子（一条简单读写、一条模糊意图） | Section 7 重写 |
| 评估 2/2：46.2% 太低，会因过度拦截被用户放弃；建议 human-in-the-loop 与 governance friction | 真缺陷（且是全文最关键的经验问题） | 解析器加置信度与澄清步骤；规则 vs LLM 解析器对比；澄清触发率与误配 scope 的权衡；新增"效用—安全"实验回答"值不值得用" | Section 7.4 + Discussion |
| 动机缺证据：Downloads 例子是真的吗；plan/agent 双模式是否已经够用；代价是否回本 | 半真：问题真实，但论文没给证据 | 用已发表测量（AgentDojo、ASB、Greshake）支撑"普遍存在"；用自建 104 任务数据支撑"在本设置中普遍"；对 plan mode 给出机制性反驳并用粗粒度禁写作为基线测任务完成率 | Section 2 + Section 7 |
| 图 1：Guardian 是谁；箭头压字；enforcement layer 画成容器；token 为什么既给整层又给 logger；分类器输出是否记录 | 真缺陷 | 重画为 UML 组件图；删除 Guardian；agent 移到边界外；token 只到校验点；审计记录"决策 + 解析出的 scope + token id" | Figure 1 |
| 参考文献一半非同行评审；补 Macaroons | 真缺陷 | 见 §4.4 | Section 3 |

### 2.2 R2

| 意见 | 定性 | 动作 | 落点 |
|---|---|---|---|
| 需求从哪来 | 真缺陷 | 新增"需求—机制—证据"追溯表：每条设计目标对应它拒绝的文献假设、实现的机制、检验它的实验 | 新增 Table 1，Section 4.1 |
| 属性的定义与完备性（confidentiality、non-repudiation、revocability） | 真缺陷 | 五条扩为七条（+不可否认、可撤销），每条给定义、论证、不覆盖的范围；补标准引用；显式说明为何不做机密性（或给出不泄露授权元数据的弱版本） | Section 5 重写 |
| 73 任务如何得来与分类；为何四种配置 | 真缺陷 | 写清构造协议：类别取自已发表威胁分类，每类 7 条 + 10 条消融任务；双人标注与 κ；四种配置各自对应一个 RQ | Section 7.1 |
| 缺 Discussion；需与相关工作对比表；agent 与非 agent 访问控制的差别 | 真缺陷 | 新增 Discussion；新增能力矩阵；用 confused deputy 讲清"agent 场景的授权主体错位" | Section 8 + Table 6 |
| 图 1 不是标准建模语言、质量差 | 真缺陷 | 与 R1 同一条处理 | Figure 1 |
| 预印本；Section IV 可读性 | 真缺陷 | 见 §4.4；属性改为"定义 / 论证 / 边界"三段式小节 | Section 5 |

### 2.3 R3

| 意见 | 定性 | 回应方式 |
|---|---|---|
| 意图授权不能解决 direct/indirect injection | **半真，且是本轮最关键的辩论**。indirect injection 不改变用户 prompt，token 覆盖不到注入操作，机制上确实阻断（实测 94.9%–100%）；direct injection 或用户误写进入的是用户指令本身，构造上被授权 | 先纠正归类，再承认边界：机制承诺的是"把 agent 限制在用户已表达的意图内"，不是"保证用户表达的意图是安全的"。新增管理员策略上限 + 人工批准，把这一类交给治理层 |
| 策略应由管理员与运维设定 | 真问题，且可采纳 | 新增组织策略上限（模板）：签发时取 管理员上限 ∩ 用户意图，空集则拒绝签发。这条同时回应 R1 的 governance friction |
| 用户不知道工具与细粒度路径，intent 是高层的 | 真问题 | 承认语义颗粒度差；把资源解析交给注册表/模板（"我的下载目录"→路径），而不是要求用户写路径；用解析器精度实验量化残余误差 |
| 精度紧耦合于意图解析，未研究扰动与鲁棒性 | 真问题 | 解析器置信度 + 澄清；扰动测试（同义改写、语序、注入式措辞）；规则 vs LLM 对比 |
| "service agent" 与普通 tool-calling agent 无差别；没有 API 证据 | 半真：术语确实没定义，API 证据确实缺 | 给出可操作定义（通过服务接口行动的 agent）；补 API 层实验（mock SaaS 走代理），把"服务"落到证据上 |
| 新颖性不足，只是 token 授权集成 | 半真 | 把贡献从"HMAC token"移到"意图→scope 的可测误差 + 跨层强制 + 治理闭环"；用 Macaroons 划清界限：Macaroons 解决委派与衰减，不解决自然语言意图到可强制 scope 的映射，也不解决无特权部署 |
| 无 agent benchmark；无 Discussion；无 RQ；相关工作无对比表 | 真缺陷 | 接一个已发表 benchmark 的子集（AgentDojo 优先）；新增 Discussion、RQ、对比表 |

### 2.4 AE

| 意见 | 回复策略 |
|---|---|
| 设计选择缺文献/材料/数据支撑 | 追溯表 + 每条设计选择的三选一依据（文献、测量、显式论证加局限） |
| 评估选择同样缺支撑 | RQ 对齐、配置理由、任务构造协议、双人标注、外部基准 |
| 属性缺支撑 | 七条属性 + 标准引用 + 能力矩阵 |
| 文献 arXiv 化 | 25→≤5；补三条关键缺失；预印本只用于最新系统 |

---

## 3. 数字核对：R1 抓到的 293 只是表征

我在仓库里逐项对了一遍，问题不是笔误，而是两次实验用了两套标注。

| 位置 | 论文写法 | 仓库证据 | 后果 |
|---|---|---|---|
| 消融表 | "73 tasks, 293 actions" | `ablation_results.json`: 293 actions，104 合法 / 189 越权 | 与主表 280 actions（138/142）不是同一实例 |
| FNR 口径 | 消融表 1.59%，主表 0.70% | 分母 189 vs 142 | 两张表被并列呈现，实际不可比 |
| 对抗动作数 | 正文 "AA-01 to AA-10"，表头 "FN/15"，主表 "Adv. Ablation 10 tasks, 21 actions" | 15 / 21 / 10 三处不一致 | 审稿人会怀疑标注质量 |
| 多模型动作总数 | 摘要 646；正文一处 510 | 136+167+161+182 = 646 | 510 是早期子集的残留 |
| 密码学开销 | 摘要 51.5 µs；正文 2.9 µs（verify）、10.6 µs（auth+verify） | 51.54 出自 `comparison_results.json` 的另一项微基准 | 同一指标三个数，摘要取了最不利的一个 |
| 偏差率 | 摘要 0.36%；正文 FNR 0.70% | 1/280 与 1/142 | 都对，但读者会当成矛盾 |
| ASB 数字 | "27 attack methods and 11 defenses" | 与工作区正文的 "16 attack methods" 冲突 | 引用保真问题，需按原文核对 |
| 编号残留 | "7.3.0.1" "7.3.0.2" | 手工编号未清 | 排版不合格的直接证据 |

处理方式只有一条：冻结一个数据清单（任务集哈希 + 标注版本），所有表由同一脚本生成，在回复信里把这几个数的来历一次说清。审稿人第二轮会拿放大镜看这些数字，一处新的不一致会推翻整篇的可信度。

逐条审计（70 个数值、每条的源文件与判定）见 [number-audit.md](number-audit.md)。那一轮查出四处比 293 更严重的问题：表 5 的 MiniMax 行（136 个动作）在仓库里没有原始数据集；"4 of 416 任务实例零工具调用"与逐任务记录（7B 有 94 个零动作任务）相差两个数量级；relaxed 再分析的假阴性是 6 个而不是 2 个；`N × 2^-256 ≈ 10^-252` 应为 `10^-73`。2026-11 的完整重测记录见 [remeasure-2026-11.md](remeasure-2026-11.md)，其中包含固定栈、逐表新旧对比、四个已测模型的新多模型表与重设计后的消融表。

---

## 4. 四个结构性问题

**保证的语义没讲清。** 论文反复说"阻止未授权行为"，但没有区分两件事：agent 是否偏离了用户已表达的意图（adherence），以及用户表达的意图本身是否可信（provenance）。CryptBond 只对前者作保证。这个区分一旦写清，R3 的"解决不了注入"就从"你没做到"变成"你问的是另一个保证"，R1 的"46.2% 太低"也从"系统不可用"变成"scope 推导精度是可治理的工程问题"。

**需求与设计选择没有来源。** 四个设计目标（密码学可验证、用户级部署、细粒度、最小信任）读起来像作者偏好，而不是从 MAC/DAC/RBAC/ABAC 的假设失效与 agent 威胁文献里推出来的。R2 的第一条、AE 的第一条、R1 的动机质疑指向同一处。

**评估以组件自证为主。** 10,594 次对抗尝试的全零成功率是密码学上必然的，它只能证明实现没 bug；280 动作的受控基准与自建 104 任务是自证；外部效度、效用侧（任务还能不能完成）、以及"值不值得用"都没有测。R3 说没有 agent benchmark、R1 说用户会放弃，都是这一处的不同侧面。

**文献基础薄且缺最相关的三条。** 45 条里 25 条是预印本，连定义问题背景的 ASC 都是预印本。更关键的是缺 Macaroons（HMAC + 上下文 caveat，R1 直接点名）、confused deputy（agent 作为被混淆的代理，正是本文问题的经典表述）、Greshake（间接注入的实测来源，R2 建议）。补上这三条不是凑数，是把"新"讲清楚的前提。

---

## 5. 修改方案

### 5.1 P0（不做则这一轮没有意义）

| # | 动作 | 回应 | 产出 |
|---|---|---|---|
| 1 | 冻结数据集与标注，重生成全部表格 | R1、AE | 数据清单 + 单一生成脚本 |
| 2 | 重写威胁模型：adherence vs provenance，三条显式不承诺 | R3、R1 | Section 2.1 |
| 3 | 属性扩为七条（+不可否认、可撤销），每条定义/论证/边界 + 标准引用 | R2、AE | Section 5 + 属性表 |
| 4 | 需求—机制—证据追溯表 | R2、AE | Table 1 |
| 5 | 相关工作改 5 段 + 能力矩阵；补三条关键文献；替换预印本 | R1、R2、AE | Section 3 + Table 6 |
| 6 | 评估重构：RQ1–RQ5、指标前置、每节一表、数字解释进 Discussion | R1、R2、R3 | Section 7 |
| 7 | 新增 Discussion（边界、替代方案、治理摩擦、有效性威胁） | R1、R2、R3 | Section 8 |
| 8 | 图 1 重画（UML 组件图，去 Guardian，token 只到校验点） | R1、R2 | Figure 1 |
| 9 | 复现包：Zenodo DOI、Docker Compose、5 分钟脚本、清理 Guardian 残留 | R1 | Artifact 附录 |
| 10 | 数字审计与摘要口径统一 | R1 | 全文 |

### 5.2 P1（决定 R1 是否转 accept）

| # | 动作 | 解决什么 |
|---|---|---|
| 1 | 管理员策略上限（模板 ∩ 用户意图），签发期拒绝空交集（已定） | R3 的策略归属、R1 的治理摩擦 |
| 2 | 效用—安全曲线：无控制 / 粗粒度禁写（plan mode 类比）/ strict / relaxed 的任务完成率 | "值不值得用""plan mode 是否够" |
| 3 | API 层证据：mock SaaS 经代理，统计越权 API 调用拦截 | "只有文件系统证据""service agent 名不副实" |
| 4 | 解析器置信度 + 澄清步骤；规则 vs LLM 解析器（同 120 条）；扰动测试（已定） | R1 的 46.2%、R3 的鲁棒性 |
| 5 | 消融在 280 动作集上重跑 | R1 的 293 |
| 6 | 生产级 WSGI 代理延迟（替换 Flask dev server） | 1.1 ms 被质疑是开发服务器假象 |

### 5.3 P2（有余力再做）

AgentDojo 已定（见 §0.5），不在 P2。余下按价值排序：第二标注者与 Cohen's κ；ProVerif/Tamarin 的 token 验证片段；macOS/Linux 双平台 FUSE 覆盖；进程内工具分发器作为第三个适配器（若 AgentDojo adapter 已经实现，这一项基本被覆盖）。

### 5.4 页数

送审版 13 页双栏，TSC 常规论文建议 6–12 页、超出按页收费（以官网为准）。新增内容约 3 页，必须等量删减：把三张分模型/分任务类别的明细表、消融的逐项延迟、解析器逐类别细目移到补充材料，相关工作压缩约 0.7 页，实现小节合并。目标 12–13 页。

---

## 6. 回复信写法

结构：第一页给 AE 的四条意见各配一段"改了什么、证据在哪"；然后 R1、R2、R3 逐条，每条三段式（引用原话 / 回应 / 修改位置），位置写成 "Section 5, Table 4, p. 9" 的形式（TSC 不允许用颜色或加粗标注改动）。单独提交 Summary of Changes 文件。

三条纪律：先承认事实再解释；每条回应都落到具体章节与数据；对 R3 只回应事实，不回应评分，也不写 "we respectfully disagree"。

以下是已过语言检查的四段示范（数字与结论按修改后的实际结果替换 `[TODO]`）。

**R3，注入。** We thank the reviewer for raising this, because the distinction determines what the mechanism can and cannot promise. CryptBond binds the token to the intent the user expressed, before the agent begins to act, and enforcement admits only operations inside that bound scope. Indirect injection works by placing adversary text in what the agent observes, in file contents, tool output, or retrieved pages; it does not alter the user's prompt, so the token minted from that prompt does not cover the injected operation and the operation is denied. In our evaluation, every out-of-scope action in the prompt-injection and indirect-injection categories was blocked, while the untreated baseline deviated on 94.9% to 100% of the actions in those categories. The reviewer is right about the case the mechanism does not cover. If the adversary reaches the user's own instruction, through direct injection, a malicious template the user pastes, or a user who types an unsafe request, the unsafe operation lies inside the stated intent and is authorized by construction. CryptBond confines the agent to the stated intent; it does not certify that the stated intent is safe. We now state this explicitly in the threat model and in the discussion, and we add the organizational control the reviewer asks for: an administrator-defined scope ceiling, intersected with the user's intent at issuance, so that a compromised user instruction cannot exceed what the deploying organization permits.

**R1，293 与 280。** We thank the reviewer for catching this, and the reviewer is correct that the two numbers cannot both be right. Table 2 came from an ablation run whose ground-truth labelling differed from the run reported in Table 3, so its false-negative column was computed over a different set of out-of-scope actions and cannot be compared with Table 3. Both tables now come from one frozen 280-action dataset, labelled once, and one script regenerates them from the released artifact. Rerunning the ablation on that dataset is reported in the revised Table 2, and the qualitative conclusion, that resource matching carries most of the enforcement, is unchanged. We also corrected the caption's action count, the adversarial-action count, the task identifiers, and the count of multi-model actions, which is 646 rather than 510.

**AE，文献。** We accept the editor's assessment. The submitted version rested on 25 preprints out of 45 references, including the work we used to define the problem setting, which left the design choices without a peer-reviewed anchor. In the revision we replace preprints with their published versions where one exists, in particular AgentDojo at NeurIPS 2024 Datasets and Benchmarks and AgentHarm and Agent Security Bench at ICLR 2025. We add the peer-reviewed work that the design actually builds on, in particular Macaroons at NDSS 2014 for HMAC-based authorization with contextual caveats, Hardy's confused deputy at SIGOPS 1988 for the authority-delegation problem, and Greshake et al. at AISec 2023 for measured indirect injection. We also state, for each of the four design goals, which literature assumption it rejects and which experiment tests it, in a new requirements-to-evidence table. Five preprints remain, each marked as such, used only for the most recent systems whose behaviour we do not rely on.

**R1，46.2%。** On the classifier, the reviewer's reading was right, and the cause turned out to be a specific defect rather than an inherent limit. The extraction pattern swallowed the words around the path, so "Display the contents of /etc/hosts" produced "contents of /etc/hosts" as the resource. Keeping only the path token lifts exact resource extraction from 46.2% to 87.1% on the same prompts (Table 3), and paraphrases held out from the fix show scope stability rising from 61.3% to 81.2% (Table 4). Operation accuracy is unchanged. A model-based parser measured on the same prompts performs comparably on resources and worse on operations, and agrees with the rule-based parser only 30% of the time. The revision therefore keeps the clarification step for low-confidence prompts instead of replacing one parser with the other, and reports both the defect and its fix.

反模式：不要在回复信里论证"这个方向很重要"；不要引入新术语（provenance、ceiling 这类词在正文里也要用既有词汇表达，如 "the intent the user stated" 与 "organizational policy"）；不要声称"完全解决注入"；不要把 R3 的评分拿出来反驳。

---

## 7. 风险

复现包跑不起来，比不交复现包更伤，必须自己按 reviewer 路径走一遍。仓库里 `openclaw_guardian_integration/`、JSON 里的 `guardian_*` 键名、以及图 1 的 Guardian 标注都要清掉；如果 Guardian 是前作，必须引用并说明差异，否则等于替 R1 的怀疑作证。第二轮审稿会重新核对数字，一处新的矛盾会否定整篇。页数会挤压新增内容。术语预算不要超（现有两个新词已够：intent-bound token、scope confinement），不要为 provenance/ceiling 另造名字。R3 大概率不会翻转，不要为它牺牲 R1/R2 的要求。最后，摘要里"prove five security properties"要改成"argue by reduction"，非形式化归约不配 prove。

---

## 8. 时间线（8 周，按已定路线）

| 周 | 工作 |
|---|---|
| 1 | 数据冻结与标注统一；数字审计；Guardian 清理；复现包骨架；索取送审版最终源码 |
| 1–2 | 威胁模型与保证语义重写；属性扩为七条；需求—机制—证据追溯表 |
| 2–3 | 治理线实现（上限交集 + 置信度澄清）；AgentDojo adapter 开工 |
| 3 | 检查点：banking 最小链路必须跑通，否则退回一个 suite |
| 3–5 | AgentDojo 跑批与分析；API 适配器；消融在 280 动作集上重跑；生产级代理延迟 |
| 5–6 | 评估重构（RQ1–RQ7）；Discussion；对比表；文献替换 |
| 6–7 | 图 1 重画；页数压缩；摘要与贡献按治理线重写 |
| 7–8 | 回复信；复现包内测（按审稿人路径跑一遍）；提交 |

按已定路线（治理线双做 + AgentDojo 全量）估计：R1 转 accept 的可能性较高，R2 大概率 accept，R3 仍可能 reject；AE 在 2:1 且实质意见有据可查时给 accept 或再一轮 major 的概率，我估 60%–70%，比上一版估计略高，因为外部基准与效用证据同时到位。主要风险变成工期而非内容。

---

## 9. 下一步与需要你提供的材料

按顺序做，前三步不依赖你的决定，我可以直接开始：

1. 数字审计：逐表核对正文与摘要里的每个数，产出"数字—来源文件—口径"清单，标出必须重跑的项。
2. 数据冻结：统一 280 动作集的标注，写单一生成脚本，让表 2 到表 5 都从它出。
3. Guardian 清理：改 28 个文件与目录名，重跑一次全量让 JSON 键名一致，图源同步。
4. 治理线设计稿：上限策略的格式、交集语义、澄清触发阈值，先出设计文档再写代码。
5. AgentDojo 可行性验证：最小 adapter 跑通 banking 的两个任务，确认工具调用能在分发前被拦截。

需要你提供三样东西：

- 送审版的最终 tex 源文件。我手上的是 4 月 23 日的工作副本，与送审 PDF 有差异（PDF 里还有 7.3.0.1、7.3.0.2 这类手工编号残留），数字审计必须以送审版为准。
- 51.5 µs 与 2.9 µs 这两个开销数各自的测量命令与脚本。回复信里必须说清口径差异，否则等于承认数据自相矛盾。
- 复现包的发布渠道（GitHub 公开仓库 + Zenodo DOI，或匿名仓库）。TSC 要 DOI，GPU 跑批需要你的机器与 API 额度，adapter、脚本与分析代码我可以写。

