# CryptBond 学术写作与论证结构审查

日期：2026-11-22

## 审查方法

本轮使用 academic-writing 技能检查摘要、引言、Related Work、Design、Evaluation、Discussion 和 Conclusion，并将段落风格检查与全文论证结构检查分开进行。局部句子通过检查，不代表全文逻辑已经连贯；因此另做了段落论点序列和研究问题顺序审查。

对照文本包括：

- [Macaroons, NDSS 2014](https://www.ndss-symposium.org/ndss2014/ndss-2014-programme/macaroons-cookies-contextual-caveats-decentralized-authorization-cloud/)：正式发表的授权凭证论文。
- [AgentDojo, NeurIPS 2024](https://arxiv.org/html/2406.13352)：正式发表的 agent benchmark，全文 HTML 用于结构检查。
- [Agent Security Bench, ICLR 2025](https://ar5iv.labs.arxiv.org/html/2410.02644)：正式发表的 agent 安全 benchmark，用于观察覆盖范围扩张对叙事的影响。
- [Progent](https://arxiv.org/html/2504.11703v1)：直接相关的 privilege-control 系统预印本，仅用于技术叙事对照，不将其称为已发表顶会论文。

## 对照论文的结构特点

### Macaroons

Macaroons 从一个受控共享问题出发，以 target service、object、operation 和 caveats 构成统一语义。私人图片共享的例子贯穿动机、形式化和端到端评估，因此读者不需要在每节重新理解论文研究对象。其关键优点是设计对象稳定，后续段落持续回答同一个问题。

对 CryptBond 的启示是：confirmed task instance 必须像 Macaroons 的 credential semantics 一样尽早成为稳定对象，Related Work、协议和评估都围绕它展开，而不能分别在 token、governance 和 benchmark 三条线上展开。

### AgentDojo

AgentDojo 的组件很多，但其论证链保持集中：prompt injection 问题，动态环境，user/injection task，状态上的 utility/security 检查，然后按基线、攻击分析和防御评估展开。完整结果和实现细节进入附录。每个设计组件都解释它如何支撑后续度量。

对 CryptBond 的启示是：多实验并不必然导致散乱，前提是研究问题连续、scope 来源和执行状态清楚。RQ4 应该连续呈现所有在线效果，RQ5 再讨论模型和外部策略比较。

### ASB 与 Progent

ASB 展示了广覆盖 benchmark 的成本：场景、攻击、防御、工具和指标同时扩张时，论文容易采用清单式组织。Progent 的 challenge-to-mechanism 对应关系值得借鉴，但其多层级标题和长例子也说明直接相关论文并非都应作为文风模板。

对 CryptBond 的启示是：不能把每个新增 reviewer concern 都变成一个新的正文中心。比较、限制和实现变体需要进入稳定的设计或评估位置，详细清单留给表格和补充材料。

## 修订前的主要问题

1. **方法论中心出现太晚且重复。** 引言先展示 token 和实验目录，Related Work 后才总结 service-interface abstraction、task-instance authorization 和分层评估，Discussion 又重复一次。
2. **同一设计被解释多次。** Requirements、Governance、Architecture、Implementation 都重新描述 proposal、confirmation、ceiling、signing 和 verification。
3. **RQ4 与 RQ5 交错。** 在线文件系统之后插入五模型 post-hoc 研究，然后才回到 AgentDojo 和服务，Progent 又在最后出现。
4. **修订历史进入主论证线。** 旧 parser 错误、checker 对齐、旧延迟和 legacy 记录使正文像逐条补丁的累积。
5. **结果数字复述表格。** RQ2 和 RQ3 尤其明显，同一 FP 或 clarification 计数在 Governance、结果和 Discussion 中多次出现。
6. **Related Work 末尾重复贡献。** 六条研究线索之后再加一个自有方法论总结，削弱了 Related Work 本身的比较功能。

academic_review 的定量结果支持这一判断：修订前引言和 Discussion 的局部风格基本通过，Related Work 有短句节奏问题，Evaluation 出现高优先级 numeric recitation。由此可见，主要问题是全局依赖关系，而不是单纯语法。

## 已实施的结构性修订

- 摘要改为问题、授权对象、机制、一个主要安全结果、一个成本和剩余问题，不再罗列全部比较器和实验臂；AgentDojo ASR 移至 RQ4，不再作为贡献标题，引言中心改为 intent–action coupling、外部权限分离和 task-linked audit。
- 引言第三段明确提出 confirmed task instance 是授权对象，并用主要结果替代实验目录；进一步将 vision 表述为授权从 principal 扩展到 principal–agent 之间的 intent–action 关系，且该关系的认证与管理不交给 agent 自己。
- Related Work 保持六条研究线索，删除末尾重复的自有贡献总结；代表系统段落改为共同假设与差异的论证，并进一步比较授权对象、scope 来源、动态适应和验证边界。
- Problem Formulation 单独承担 service-interface 抽象、身份不可区分性和威胁边界。
- Governance 只保留授权规则，不再提前出现实现函数名和 RQ3 结果。
- Architecture 只描述信任边界和请求流，不再重复 scope 来源与治理规则。
- Prototype Implementation 并入 System Design，只保留具体实现事实；Security 随设计之后出现。
- Evaluation 按 RQ1 至 RQ5 连续组织。性能归入 RQ1；RQ2 删除重复解释；RQ3 删除修订历史并减少计数。
- RQ4 连续覆盖在线文件系统、proposal/recovery、AgentDojo 和 stateful service；RQ5 随后集中讨论模型变化和 Progent。
- 新增两幅矢量结果图，分别综合主要安全结果和 confidence/recovery 权衡；表格继续保留精确分母，图形负责比较趋势。
- Discussion 只综合保证、效用、替代方案和有效性条件，不再重复方法论贡献。
- Conclusion 缩短为主要发现和剩余 scope/content 问题。

## 修订后的论证链

1. Fallible agent execution creates an authorization gap.
2. Identity-only checks cannot represent the confirmed task instance.
3. Service interfaces provide a common representation of security-relevant actions.
4. Confirmed task-instance credentials bind those actions to user and organizational authorization.
5. External verification enforces the issued scope at covered boundaries.
6. RQ1–RQ3 separate token correctness, policy cost, and scope derivation.
7. RQ4 evaluates actual online effects, while RQ5 examines model variation and external comparison.
8. Discussion interprets utility and applicability, and Conclusion states what remains open.

这条链现在只出现一次完整展开，其他章节通过引用和局部结论推进它。

## 当前判断

主论文在结构收束后由 13 页降为 11 页；加入两幅由冻结 JSON 生成的安全结果与治理/效用图后为 12 页，进一步深化 Related Work 的授权对象、scope 来源和信任边界比较后为 13 页，逐图调整字体、留白和插图尺寸后为 12 页，最终恢复全部原始支撑引用并更新 archival metadata 后为 13 页；Table 1 前移和图表首次引用就近调整后，clean 与 blue 均为 14 页。技术表格、补充材料和原始证据仍保留。缩减内容主要是重复设计描述、正文计数和修订历史。修订后的 Evaluation 不再出现高优先级数字堆叠，Related Work 的复查也无高优先级发现。

当前逻辑递进明显好于修订前，更接近 Macaroons 的稳定授权对象和 AgentDojo 的问题驱动评估组织。论文仍包含比这两篇对照更多的证据类型，因此 Setup 中的 scope provenance 和执行状态映射必须保留。后续写作应优先维护这条论证链，而不是继续在正文中追加新的独立贡献段落。
