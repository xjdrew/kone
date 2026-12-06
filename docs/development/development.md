# 开发指南

面向修改 KONE 核心、管理服务和 Web 的开发者。完成本文后应能启动开发环境、定位模块、选择测试并提交可评审的变更。构建产物与发布操作见 [打包指南](packaging.md)。

## 1. 准备环境

| 工具 | 项目版本或要求 |
| --- | --- |
| Go | 1.27 及以上，`go.mod` 声明最低版本 |
| Node.js | 22.12 及以上，任务与发布脚本使用；附带 npm |
| Bun | 1.4 及以上，前端锁文件、开发、构建与快速测试 |
| just | 1.55 及以上 |
| Git、Bash | Windows 使用 Git Bash |
| C 编译器 / CGO | 执行 race 检查时需要 |

本地初始化按最低兼容版本检查，允许更高的稳定版本，不要求与 CI 完全一致。Go 版本探测使用本机 SDK，不触发工具链自动下载。Git、Bash、npm 只检查可执行性；Windows 使用 Git Bash，并确保 `go`、`bun` 等命令已加入当前终端的 PATH。

Windows 下的 Bun 检测、依赖安装与构建统一通过 Git Bash 解析命令，兼容直接安装的 `bun.exe` 和 npm 等安装方式生成的启动脚本。

Web 脚本显式调用工具包的官方入口，避免依赖包管理器生成的 Windows `.exe` 启动器；任务失败由工具和 KONE 输出原因，just 不再追加重复的外层报错。仅调整环境入口时复用现有检查及实际构建验证，不新增环境模拟单测。

CI 通过 `go-version-file: go.mod` 安装被测源码指定的 Go 工具链，容器验收也使用该版本。`go.mod` 的 `go` 行声明最低版本，`toolchain` 行指定推荐版本。本地使用默认的 `GOTOOLCHAIN=auto` 时，较旧的 Go 会尝试切换到推荐版本。

CI 固定 Node 26.13.0、Bun 1.4.4 和 just 1.59.0。`web/package.json` 的 `packageManager` 记录参考 Bun 版本，依赖由锁文件固定。

在仓库根目录运行：

```sh
just init
just dev
```

`init` 检查工具并安装项目依赖；`dev` 构建并打开代理暂停的管理界面。仅调试前端时运行 `just dev web`。前端使用 Vite、TanStack Router/Query、Radix 无样式交互组件、i18next、CSS Modules；Oxlint/Oxfmt 与 TypeScript 检查位于 `just ci test-web`。单独执行 `just` 查看入口，所有日常命令支持 `--help`。

预期结果：管理页可打开，代理保持暂停。配置与权限检查在用户启用时执行；开发启动不会自动修改系统网络。

## 2. 定位模块

```mermaid
flowchart LR
  CLI[cmd / application<br/>CLI 与桌面入口] --> C[pkg/control<br/>认证、配置、任务、生命周期]
  W[web<br/>页面与交互] --> C
  C --> D[pkg/desktop<br/>特权助手]
  C --> K[pkg/kone<br/>规则、DNS、流量与观察]
  D --> K
  K --> P[pkg/proxy<br/>出站协议]
  K --> T[sing-tun<br/>设备与协议栈]
```

| 位置 | 修改内容与验证入口 |
| --- | --- |
| `cmd/`、`pkg/application/` | 参数、GUI/CLI 分流、托盘动作；包内测试及 CLI 集成测试 |
| `pkg/control/`、`pkg/desktop/` | 持久配置、权限、IPC、启停恢复；控制 API 与助手测试 |
| `pkg/kone/`、`pkg/proxy/` | 转发、DNS、规则、观察和代理；包内回归及 `test/integration/` |
| `pkg/connectionhealth/` | 健康记录、账本、保留、状态转换和存储；包内边界与镜像一致性测试 |
| `pkg/geoip/`、`pkg/dnsconfig/`、`pkg/process/` | 数据、平台解析上下文和进程归属；平台边界测试 |
| `web/src/` | React/TypeScript 页面、API、领域转换与图形；Bun 核心测试及 Playwright 浏览器验收 |
| `pkg/locale/catalog/` | Web/桌面共用离线语言资源；增加 JSON 后构建自动发现 |
| `scripts/tasks/`、`scripts/ci/`、`scripts/release/` | 日常入口、CI、发布；任务与发布脚本测试 |

核心原理见 [技术架构](../technical/architecture.md)。Web 重构先读 [产品 PRD](../requirements/prd.md) 和 [Web 规格](../requirements/web-ui.md)，保持状态、权限和数据语义。

## 3. 日常修改流程

1. 读取修改目录的约束；新任务从最新 `origin/master` 建立 `codex/<topic>`，相关任务复用分支。
2. 检查实现与测试，确定输入边界、兼容性和失败路径。并行编辑使用独立 worktree。
3. 实现最小变更。Go 使用 `gofmt`、`log/slog` 和严格 TOML；代码放 `cmd/`、`pkg/`，前端资源使用 LF。
4. 补包内单元测试与 `test/integration/` 端到端测试；缺陷修复补回归。行为或配置变化同步更新文档、示例和用户向 CHANGELOG。
5. 执行相关检查，审查 diff，仅提交本任务文件。保留用户改动。新增依赖先确认维护状态、平台兼容性与 GPL-3.0-or-later 许可要求。修改系统网络前校验配置，检查并发与外部输入，日志中隐藏凭据。

## 4. 选择质量检查

```sh
just quality
just quality vet
# 提交前需要完整便携检查时：
just quality full
```

| 入口 | 覆盖范围 |
| --- | --- |
| `just quality` | 格式、vet、应用 Go 单测及 Web 单测；Go 单测不带 race |
| `just quality fmt` | 格式化 Go 与 just 文件 |
| `just quality vet` | 全模块 Go 静态检查，包含 `with_gvisor` |
| `just quality full` | race、全包覆盖率、Web/脚本测试、浏览器、fuzz 与漏洞检查；可能下载浏览器 |
| `just ci test-web-e2e` | 浏览器交互及真实管理服务的保存、刷新、重启闭环 |
| `just quality benchmark` | 生成可复现性能样本，见 [性能观察](performance.md) |

便携测试使用合成/回环服务；真实管理浏览器测试保持代理暂停。TUN、DNS、路由和权限恢复测试只在隔离 CI runner 中运行，不在个人主机伪造 CI 标记绕过限制。

### CI 与覆盖率

PR 执行九个检查：Web、Linux/macOS/Windows 平台、跨平台构建、质量性能、Windows 三种独立原生栈。所有产物包含 `system/gvisor/mixed`；平台原生验收逐栈执行。工作流定义见 [go.yml](../../.github/workflows/go.yml)。

Linux/macOS 使用 `just ci test` 执行全包 race 检查并记录各用例结果，不做覆盖率插桩；macOS AppKit 与私有 helper 用例包含在这次全包执行中。需要单独排查时仍可运行 `just ci test-macos-desktop`。Windows 保留全包覆盖率报告与下述 PR 基线门禁。

平台、原生 Windows、构建和质量任务分别缓存编译产物，源码变化后通过回退键恢复并保存新增结果；模块下载缓存仅随依赖与工具链变化。Windows 原生三种栈使用同一编译缓存，因为栈在运行时选择。缓存不会跳过测试执行，也不会替代精确源码的发布验证；Web 测试流程保持独立。

Linux 在原平台任务内通过 `just ci docker-build` 从源码构建容器，再执行 `just ci docker-check`；临时 CI 检出与打包产物不进入容器构建上下文。

每个 PR 在 Windows 用相同工具链、race、atomic 和包枚举方式重测精确 base SHA。KONE 全包语句覆盖率不得下降，包括未执行代码的包；重复 block 合并后按语句数精确比较，空或缺失报告失败。外部 sing-tun 模块另验补丁，不进入 KONE 分母。

```sh
# 前提：目标 base SHA 已检出到 .coverage-base
just ci test-coverage .coverage-base ../coverage-base.out
just ci test-coverage
just ci coverage-check coverage-base.out coverage.out
```

第一条覆盖文件路径相对于被测模块。历史源码无需自带当前 justfile；不要用当前应用代码代替目标 SHA。

## 5. 验收按风险定位

| 改动 | 关键证据 | 仍需部署验证 |
| --- | --- | --- |
| 启停、DNS、恢复 | `pkg/control/*test.go`、`test/integration/` 的生命周期、系统 DNS、IPv6 用例 | VPN 组合、权限弹窗、休眠换网、物理网络 |
| 规则与配置 | 控制版本冲突、撤销、临时规则、凭据保留；浏览器真实服务闭环 | 已缓存 Fake-IP 的应用行为 |
| 连接观察与独立计数 | `observation_test.go`、`web/test/core.test.ts`、高基数容量用例 | 长时负载、目标设备性能 |
| 认证与移动管理 | `pkg/control/server_test.go`、`lan_test.go`、三浏览器自动化 | iOS/Android 证书信任、软键盘、锁屏与横竖屏 |
| 桌面与安装 | AppKit/托盘、IPC、原生 TUN、安装包检查 | 干净机器安装、升级、卸载及签名信任 |
| Shadowsocks | 独立 SIP004/SIP007 对端与固定官方服务端的 TCP/UDP 互操作 | 其他服务端、版本及网络环境 |

SS 支持三种 AEAD2017 方法。官方对端由 [互操作脚本](../../scripts/test-shadowsocks-interop.sh) 固定镜像 digest 并校验二进制版本；升级时同时核对源码、digest、版本。保留域名远端解析、错误密码、取消和双向载荷用例。测试通过仅证明对应 SHA 与环境，不能用编译成功替代原生验收。

### Web 的快速验证与翻译

1. 页面改动前按 [设计规则](../design-system/kone/MASTER.md) 明确任务、信息优先级和错误状态，再实现。
2. `just ci test-web` 执行格式、lint、严格类型检查、Bun 核心用例与两项原生/真实服务门禁契约。
3. `just ci web-build` 更新内嵌资源并验证 LF/CRLF 构建一致性；随后 `just ci test-web-e2e` 验证三浏览器及真实 Go 服务。后者不自动替代前者。
4. 实际浏览器检查桌面与 320 px、en/zh、键盘焦点、设置草稿、断连和原地操作。外网样本仅手动测试，CI 不依赖 Google 或 Telegram。

新增语言复制 `pkg/locale/catalog/en.json`，修改 `metadata.tag/name/dir` 并翻译 `messages`；保留参数和复数后缀。Web/Go 自动注册资源并逐键回退 en。API 用稳定 `code/params`，原始技术详情单独展示；不要用英文句子判断业务分支。依赖由 `web/bun.lock` 固定，更新后检查随包第三方许可。

## 6. 维护资产与提交

图标以 K1 表盘为意象：深色底、浅色圆环、K 形指针和表示流量方向的金色指针；源图由项目绘制。图标源为 [icon.svg](../../web/public/icon.svg) 和 [tray.svg](../../web/native/tray.svg)，派生 ICO、ICNS、托盘及 Web 资源统一生成：

```sh
just ci icons generate
just ci icons check
```

Windows 网关额外放行规则可通过 `just ci windows-firewall-update --help` 查看参数；该维护任务不随构建自动执行。使用 `just ci windows-firewall-check` 核对规则，按实际受信任网络范围配置。

内置 GeoIP 来源与摘要见 [DB-IP 归因](../../licenses/DB-IP.md)。转换入口为 `just ci geoip-convert --help`；更新时一并提交来源清单、归因、数据回归与生成资产。运行时导入见 [配置指南](../user/configuration.md#6-geoip-数据)。

CHANGELOG 按日期或版本归类，使用 Features、Bugfixes 和 Changes，每项概述用户可感知的变化或必要迁移。PR 标题用 Conventional Commits。指定版本时在合并提交保留 `Release-As: X.Y.Z`，只能提高自动计算的版本。推送后用 `gh` 创建或更新面向 `master` 的 PR，检查并修复 CI；不直接推送 master 或自行合并。提交说明写清行为变化、验证结果和未验证的平台边界。
