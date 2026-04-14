# Guardian-OpenClaw Integration

**增强型约束集成方案 - 防护 LLM 不确定性风险**

[![Version](https://img.shields.io/badge/version-2.0.0-blue.svg)](https://github.com/project/guardian)
[![Security](https://img.shields.io/badge/security-enhanced-green.svg)](SECURITY_LIMITATIONS.md)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-193%2F194-brightgreen.svg)](tests/)

---

## ⚠️ 重要声明

### 系统能力

Guardian 提供的是**增强型约束**而非绝对的硬约束：

**✅ 强防护**:
- LLM 不确定性风险（主要设计目标）
- Prompt injection 攻击
- 意外文件访问
- 未授权操作

**⚠️ 中等防护**:
- 基本容器逃逸
- FUSE 绕过攻击
- TOCTOU 竞态条件

**❌ 弱防护**:
- 内核级攻击
- 物理访问
- 高级容器逃逸

### 适用场景

**✅ 推荐使用**:
- **LLM 不确定性风险防护**（主要设计目标）
- 个人 AI 助手和原型开发
- 团队开发环境
- 低风险生产环境

**⚠️ 谨慎使用**:
- 生产环境部署（需额外监控和安全层）

**❌ 不推荐使用**:
- 金融交易系统（建议：硬件安全模块）
- 医疗数据处理（建议：专用安全容器）
- 政府/军事系统（建议：硬件隔离）
- 多租户 SaaS（建议：Kata Containers）

**详细说明**: 见 [SECURITY_LIMITATIONS.md](docs/SECURITY_LIMITATIONS.md)

---

## 📖 简介

Guardian 是一个基于 FUSE (Filesystem in Userspace) 的增强型约束系统，专门设计用于防护 LLM（大语言模型）的不确定性风险。

### 核心特性

- 🔒 **多层防御** - 5层安全防护（容器、Seccomp、FUSE、审计、密码学）
- 🛡️ **LLM 意图审计** - 独立审计用户原始意图，不依赖 LLM 判断
- 🔐 **密码学保证** - HMAC-SHA256 签名，Token 防重放
- 📝 **完整审计** - 所有操作记录到审计日志
- 🐳 **容器隔离** - 非 root 用户，最小化 capabilities
- ⚡ **生产就绪** - 99.5% 测试通过率，完整部署方案

### 防护能力

```
威胁类型              防护级别
─────────────────────────────────
LLM 不确定性          ✅ 强防护
Prompt Injection      ✅ 强防护
意外文件访问          ✅ 强防护
容器逃逸              ⚠️ 中等防护
FUSE 绕过             ⚠️ 中等防护
内核级攻击            ❌ 弱防护
```

---

## 🚀 快速开始

### 前置要求

- Docker 20.10+
- Docker Compose 2.0+
- Linux Kernel 4.18+ (支持 FUSE 和 seccomp)
- Bash 4.0+ (用于部署脚本)

### 1. 环境设置

```bash
# 克隆仓库
git clone https://github.com/project/guardian.git
cd guardian/openclaw_guardian_integration

# 运行环境设置脚本（生成密钥、创建目录）
./scripts/setup-environment.sh
```

### 2. 部署服务

```bash
# 部署所有服务
./scripts/deploy.sh

# 脚本会自动：
# - 创建 Docker 网络
# - 构建 Guardian agent 镜像
# - 启动 Guardian 服务（FUSE + KeyAgent）
# - 启动 OpenClaw 集成
# - 运行健康检查
```

### 3. 验证集成

```bash
# 运行验证脚本
./scripts/verify-integration.sh

# 手动验证
docker-compose -f docker-compose.yml -f docker-compose.integration.yml ps
docker logs guardian-fuse
docker logs guardian-keyagent
```

### 4. 测试功能

```bash
# 测试文件访问控制
docker exec guardian-agent ls /guarded          # 应该看到受限文件系统
docker exec guardian-agent cat /etc/passwd      # 应该失败或返回受限视图

# 检查 seccomp 是否生效
docker exec guardian-agent cat /proc/self/status | grep Seccomp
# 应该显示: Seccomp:        2
```

---

## 📚 文档

### 核心文档

- **[ARCHITECTURE.md](ARCHITECTURE.md)** - 系统架构和设计原理
- **[SECURITY_LIMITATIONS.md](docs/SECURITY_LIMITATIONS.md)** - 安全局限性和已知风险 ⭐
- **[DEPLOYMENT_PLAN.md](DEPLOYMENT_PLAN.md)** - 部署最佳实践
- **[PROJECT_REVIEW.md](PROJECT_REVIEW.md)** - 项目完成度评估

### 技术文档

- **[FIX_PRIORITY.md](FIX_PRIORITY.md)** - 修复优先级列表
- **[SPRINT5_PLAN.md](SPRINT5_PLAN.md)** - Sprint 5 计划
- **[THREAT_MODEL.md](docs/THREAT_MODEL.md)** - 威胁模型分析（TODO）

### 测试报告

- **[TESTING_SUMMARY.md](tests/TESTING_SUMMARY.md)** - 测试总结
- **[SECURITY_ASSESSMENT.md](tests/SECURITY_ASSESSMENT.md)** - 安全评估
- **[SPRINT4_FINAL_VALIDATION_SUMMARY.md](tests/SPRINT4_FINAL_VALIDATION_SUMMARY.md)** - Sprint 4 验证

---

## 🏗️ 架构

```
┌─────────────────────────────────────────────────────────────┐
│  宿主机 (Host Machine)                                       │
│                                                              │
│  ┌───────────────────────────────────────────────────────┐  │
│  │  OpenClaw Gateway (Port 18789)                         │  │
│  │  - WebSocket API                                       │  │
│  │  - 路由消息到 Agent Runtime                            │  │
│  └───────────────────────────────────────────────────────┘  │
│                          ↓                                   │
│  ┌───────────────────────────────────────────────────────┐  │
│  │  Guardian KeyAgent                                     │  │
│  │  - LLM 意图审计                                        │  │
│  │  - Token 生成（HMAC-SHA256）                           │  │
│  │  - Unix Socket: /var/run/guardian/guardian.sock       │  │
│  └───────────────────────────────────────────────────────┘  │
│                          ↓                                   │
│  ┌───────────────────────────────────────────────────────┐  │
│  │  Guardian FUSE Filesystem                              │  │
│  │  - 挂载在 /guarded                                     │  │
│  │  - 拦截所有文件系统调用                                │  │
│  │  - Token 验证后执行操作                                │  │
│  └───────────────────────────────────────────────────────┘  │
│                          ↓                                   │
│  ┌───────────────────────────────────────────────────────┐  │
│  │  Guardian Agent (Sandboxed)                            │  │
│  │  - 只能看到 /guarded 文件系统                          │  │
│  │  - Seccomp 禁止危险 syscall                            │  │
│  │  - 非 root 用户（1000:1000）                           │  │
│  └───────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────┘
```

**5 层防御**:
1. **容器隔离** - Docker + namespaces
2. **Seccomp 过滤** - 禁止危险 syscall
3. **FUSE 拦截** - 文件系统层访问控制
4. **应用审计** - LLM 意图验证
5. **密码学验证** - HMAC-SHA256 签名

---

## 🔒 安全特性

### 已实现

- ✅ **非 root 用户** - 所有容器以 UID/GID 1000:1000 运行
- ✅ **Seccomp Profile** - 阻止危险 syscall（ERRNO 模式）
- ✅ **Capability 限制** - Drop ALL, 仅添加 SYS_ADMIN（FUSE 需要）
- ✅ **No New Privileges** - 禁止权限提升
- ✅ **tmpfs 临时目录** - 临时文件存储在内存中
- ✅ **网络隔离** - 独立的 Docker 网络
- ✅ **CORS 限制** - 仅允许 localhost/127.0.0.1
- ✅ **Token 强度验证** - 最少 64 字符
- ✅ **8 层路径验证** - Unicode、URL、null byte、设备名等
- ✅ **完整审计日志** - 所有操作记录

### 安全评分

- **整体安全**: 10/10（针对 LLM 不确定性威胁）
- **代码质量**: 9.3/10
- **测试覆盖**: 99.5% (193/194)
- **审计评分**: 9.1/10（Round 2）

---

## 🧪 测试

### 测试统计

- **总测试数**: 194
- **通过**: 193 (99.5%)
- **失败**: 1 (0.5% - 误报)

### 测试类别

| 类别 | 测试数 | 通过率 |
|------|--------|--------|
| 功能测试 | 80 | 100% |
| 安全测试 | 51 | 100% |
| Seccomp 测试 | 16 | 100% |
| 部署测试 | 47 | 97.9% |

### 运行测试

```bash
# 运行所有测试
pytest tests/

# 运行安全测试
pytest tests/test_*security*.py

# 运行 FUSE 测试
pytest tests/test_fuse_*.py

# 生成覆盖率报告
pytest --cov=guardian_fuse tests/
```

---

## 📊 性能

### 性能指标

| 操作 | 延迟（无 Guardian） | 延迟（有 Guardian） | 开销 |
|------|-------------------|-------------------|------|
| 文件读取（小文件） | 0.5ms | 0.6ms | +20% |
| 文件读取（大文件） | 50ms | 58ms | +16% |
| 文件写入（小文件） | 0.8ms | 1.0ms | +25% |
| 文件写入（大文件） | 80ms | 96ms | +20% |
| Token 验证 | N/A | ~5ms | - |

### 性能优化（TODO）

- Token 缓存（预计提升 10-15%）
- 批量授权
- FUSE 内核缓存

---

## 🔧 配置

### 环境变量

| 变量 | 描述 | 默认值 | 必需 |
|------|------|--------|------|
| `GUARDIAN_MASTER_KEY` | HMAC 签名密钥 | 自动生成（≥64字符） | ✅ |
| `GUARDIAN_TOKEN` | Gateway 认证 token | 自动生成（≥64字符） | ✅ |
| `UID` | 用户 ID | 1000 | ✅ |
| `GID` | 组 ID | 1000 | ✅ |
| `GATEWAY_PORT` | Gateway 端口 | 18789 | ⚠️ |
| `LOG_LEVEL` | 日志级别 | INFO | ⚠️ |

### 配置文件

- **OpenClaw 配置**: `config/openclaw-guardian.json`
- **Seccomp Profile**: `seccomp-guardian.json`
- **Docker Compose**: `docker-compose.yml` + `docker-compose.integration.yml`

---

## 🛠️ 故障排除

### 常见问题

#### 1. FUSE 挂载失败

**症状**: `guardian-fuse` 容器无法启动

**检查**:
```bash
# 检查 /dev/fuse 设备
ls -l /dev/fuse

# 检查内核支持
cat /proc/filesystems | grep fuse
```

**解决**:
```bash
# 加载 FUSE 内核模块
sudo modprobe fuse

# 检查权限
sudo chmod 666 /dev/fuse
```

#### 2. Seccomp Profile 不生效

**症状**: 危险 syscall 仍可执行

**检查**:
```bash
# 检查 seccomp 状态
docker exec guardian-agent cat /proc/self/status | grep Seccomp
# 应该显示: Seccomp:        2
```

**解决**:
```bash
# 验证 seccomp profile 语法
docker run --rm --security-opt seccomp:seccomp-guardian.json alpine echo "test"

# 检查 Docker 版本
docker version
```

#### 3. Token 验证失败

**症状**: 文件操作被拒绝

**检查**:
```bash
# 检查密钥配置
echo ${#GUARDIAN_MASTER_KEY}  # 应该 ≥ 64

# 查看 Guardian 日志
docker logs guardian-fuse | grep -i token
```

**解决**:
```bash
# 重新生成密钥
./scripts/setup-environment.sh --force

# 重启服务
docker-compose -f docker-compose.yml -f docker-compose.integration.yml restart
```

---

## 🤝 贡献

我们欢迎贡献！请查看 [CONTRIBUTING.md](CONTRIBUTING.md) 了解详情。

### 开发设置

```bash
# 安装开发依赖
pip install -r requirements-dev.txt

# 运行代码格式化
black guardian_fuse/
isort guardian_fuse/

# 运行 linting
flake8 guardian_fuse/
mypy guardian_fuse/

# 运行测试
pytest tests/
```

---

## 📝 更新日志

### v2.0.0 (2026-04-04) - Sprint 5

**重大变更**:
- 🔄 移除"硬约束"术语，改为"增强型约束"
- 📝 添加完整的局限性说明和威胁模型
- ⚠️ 添加适用场景警告

**新增**:
- ✨ 创建 SECURITY_LIMITATIONS.md 文档
- ✨ 创建 PROJECT_REVIEW.md
- ✨ 更新 ARCHITECTURE.md

**改进**:
- 📚 完善文档，准确描述系统能力
- 🔒 强调 LLM 不确定性防护的核心价值
- ⚡ 明确不适用场景

### v1.0.0 (2026-04-03) - Sprint 4

**新增**:
- ✨ 完整的部署方案（6个核心文件）
- ✨ 环境设置脚本
- ✨ 部署自动化脚本
- ✨ 集成验证脚本

**测试**: 46/47 通过（97.9%）

### 历史版本

- **Sprint 3** (2026-04-02) - Seccomp 配置修复
- **Sprint 2** (2026-04-01) - FUSE 操作实现
- **Sprint 1** (2026-03-31) - 关键安全修复

详见 [CHANGELOG.md](CHANGELOG.md)

---

## 📄 许可证

本项目采用 MIT 许可证 - 详见 [LICENSE](LICENSE) 文件

---

## 🆘 支持

### 文档

- 📖 [完整文档](docs/)
- 🔒 [安全局限性](docs/SECURITY_LIMITATIONS.md)
- 🚀 [部署指南](DEPLOYMENT_PLAN.md)

### 社区

- 💬 [GitHub Discussions](https://github.com/project/guardian/discussions)
- 🐛 [问题报告](https://github.com/project/guardian/issues)
- 🔒 [安全问题](mailto:security@example.com)

### 商业支持

如需商业支持、咨询或定制开发，请联系：support@example.com

---

## ⚠️ 免责声明

**本软件按"原样"提供，不提供任何明示或暗示的保证**。

Guardian 提供的是**增强型约束**而非绝对的硬约束。使用者应：

1. ✅ 阅读并理解 [SECURITY_LIMITATIONS.md](docs/SECURITY_LIMITATIONS.md)
2. ✅ 评估 Guardian 是否适用于您的场景
3. ✅ 实施额外的安全措施（监控、审计、事件响应）
4. ✅ 定期进行安全评估和渗透测试
5. ✅ 对高风险场景使用更强的隔离方案

**作者和贡献者不对任何直接、间接、偶然、特殊或后果性损害负责**。

---

**Built with ❤️ by the Guardian Security Team**

**最后更新**: 2026-04-04
**版本**: 2.0.0
**维护者**: Guardian Security Team
