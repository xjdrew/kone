# KONE Go 技术债务研究与偿还方案

状态：维护者已批准并开始实施，2026-12-06。研究基线为 master `9fb12b1ba022ac53c6a9e89a2c267ff26217b87d`。下文保留研究时的证据和建议；执行以[已确认决策](go-technical-debt-memo-2026-12-06.md)和[更新后的实施计划](../proposals/go-debt-repayment.md)为准：不保留旧接口/字段兼容，未处理异常上限 64 条，性能只在 WSL 验收。

优先偿还配置快照可变、连接健康状态分叉、资源保留无界、探测预算回退和持久化边界缺失。然后删除被替代的 Smart 实现、收缩兼容代码与测试，最后调整包职责。按文件大小拆包或按测试数量删测试，都无法直接解决这些问题。

## 1 研究范围与判断依据

依据[开发指南](../development/development.md)、[产品 PRD](../requirements/prd.md)、[Web 交互规格](../requirements/web-ui.md)、[设计规范](../design-system/kone/MASTER.md)、[性能观察指南](../development/performance.md)和[打包指南](../development/packaging.md)。Go 风格核对采用维护者工作区已暂存的 `docs/coding-guide/go-style-guide.md`，Git blob 为 `f5b7e593bc5b5b4c589c555c6e990fbbb5df8512`；它尚未进入上述 master 基线，本轮未修改或代为提交。

检查覆盖 GUI/CLI 入口、文件与管理配置、控制服务、特权助手、规则与出站、DNS/Fake-IP、观察、诊断、健康监控、数据仓库和平台边界，并追溯相关测试、Web 调用和关键历史提交。符号无调用的判断包含仓库 Go 源码、测试与协议入口搜索；无法据此证明没有仓库外 Go 调用者。

静态盘点如下，行数含注释和空行，包含全部平台文件，不等于当前平台实际执行范围：

| 范围 | 生产 Go 文件 / 行 | 测试 Go 文件 / 行 | 顶层 Test 函数 |
| --- | --- | --- | --- |
| cmd | 3 / 174 | 1 / 106 | 4 |
| pkg | 208 / 31,108 | 186 / 24,839 | 658 |
| test/integration | 0 / 0 | 56 / 7,987 | 76 |

`pkg/kone` 有 103 个生产文件、16,417 行；`pkg/control` 有 27 个、5,948 行；`pkg/desktop` 有 26 个、3,684 行。这些数字用于定位责任集中处，不能单独证明设计不合理。

本文 P1 表示优先处理的正确性、资源或契约问题；P2 表示维护成本和结构问题；P3 表示随职责调整处理的风格与文档问题。优先级不是在宣称发生了生产事故。

## 2 已确认的正确性与资源债务

### F1 配置快照遗漏候选列表深拷贝

**P1，已复现。** [one.go](../../pkg/kone/one.go) 的 `cloneConfig`（107 行）深拷贝出站、规则端口、DNS 集合及指针，却遗漏 `Policy.Smart.Candidates`。该切片定义在 [smart.go](../../pkg/kone/smart.go)，经 `FromConfig`、`ReloadVersion` 和 `Snapshot` 传递；新健康模块的 `healthCandidateOutbounds` 直接读取它。

以带一个有效候选出站的配置构建引擎，不调用 `Run`，修改 `one.Snapshot().Config.Policy.Smart.Candidates[0]`，再次读取得到修改值；最初传入 `FromConfig` 的配置也被修改，快照版本仍为 `1 → 1`。调用者可以绕过校验和版本发布改变运行配置，并产生潜在并发读写风险。

现有 [snapshot_test.go](../../pkg/kone/snapshot_test.go) 验证了出站和规则的复制，但没有覆盖新增候选字段。应由配置所有者提供一个明确的深拷贝操作，覆盖全部引用字段；管理层也复用它。回归必须同时验证输入配置、返回快照和旧代次互不影响，并在 race 环境复验。

### F2 连接健康的状态操作和查询在两个所有者中分叉

**P1，查询差异已复现。** 引擎的 [connection_health.go](../../pkg/kone/connection_health.go) 拥有 `HealthLedger` 和处理历史；[connection_health_runtime.go](../../pkg/kone/connection_health_runtime.go) 又直接读取账本锁和内部 map。控制层的 [connection_health.go](../../pkg/control/connection_health.go) 同时实现暂停归档、筛选、分页、标记处理、确认合并和向引擎重放。

同一目标先失败、标记处理、再次失败后，具有当前异常和过去处理记录。引擎 `Filtered(status="history")` 将结果投影为过去的 `history / user`；把完全相同的数据归档后，暂停 HTTP 查询返回当前的 `attention / 空 resolution`。这是同一历史查询的两套实现，差异发生在 `Filtered` 229 行与控制路由 124 行附近。

还有两处明确的语义分叉：暂停处理直接改结构体，不复用账本 `Resolve` 的 `WebUnreachable` 清理和 20 条转移限制；镜像恢复暂停时的用户处理却发送 `rule_applied`，真实引擎将其解释为 `manual`，与 `handled → user` 不同。当前镜像合并只拷贝部分处理字段，难以保证处理修订和转移历史一起保留。

保留运行引擎与普通权限管理进程的隔离，但状态转换、查询投影、处理原因和代次检查应来自同一个领域实现。控制层只保存暂停镜像及待重放的明确命令，不自行定义第二套状态机。活动态与暂停态用同一组输入验证过滤、排序、分页和历史展示的一致性。

最终接口核对还确认 `control.State.State`、HTTP `/state.state` 是 `DataState/data_state` 的同值别名，Web Shell 又用两者做运行态回退；这没有独立业务含义。按不兼容旧字段的决定删除别名，仓库调用只读取控制状态与数据状态各自的字段。

### F3 健康账本的历史与样本没有容量策略

**P1，增长已复现。** 热工作集 `latest` 上限为 512，队列上限为 128；这些限制不覆盖 `HealthLedger.entries` 和每条记录的 `Results`。账本只限制单目标的 `Transitions` 为 20 条，没有清理已处理目标；不同协议、端口、来源等样本可以不断追加。

使用内存账本连续创建并处理 2,000 个不同目标后，仍保留 2,000 个目标；一个目标写入 1,000 个不同 TCP 端口后保留 1,000 条结果。未处理异常摘要长期保留符合 HEALTH-03；已处理历史与原始样本有界则是 SMART-04 和设计规范的另一个要求，两者需要分别实现。

容量债务还放大了存储和查询成本：`persistLocked`（102 行）每次修改都在账本锁内编码、写入、Sync 并替换完整文件；`Filtered` 每页先复制和排序全部匹配记录，控制层每两秒通过多页调用读取完整镜像。大账本下会重复全量复制与排序。当前没有测量足以量化其对业务转发的影响，不能预先承诺性能收益。

先定义每目标样本上限和已处理历史保留策略，保留异常摘要与必要计数，明确截断字段和存储错误。再增加一致快照读取或修订标识，避免分页镜像混合不同状态；依据测量决定是否需要增量日志或索引，暂不引入数据库依赖。

### F4 新健康模块丢失滚动一分钟探测上限

**P1，已复现。** 旧 `smartCoordinator.takeAttempt`（[smart.go](../../pkg/kone/smart.go) 356 行附近）同时使用突发 6 次的令牌桶和 `recentAttempts` 的滚动一分钟 30 次限制；新 `connectionHealth.attempt`（[connection_health_runtime.go](../../pkg/kone/connection_health_runtime.go) 327 行）仅保留令牌桶，每两秒补一个令牌。

无网络调用的原函数计数复现：起始取 6 次，再每 2.01 秒取一次，共 **50.282 秒放行 31 次**。令牌桶表达平均速率和突发量，不等于 PRD 的每分钟最多 30 次。旧测试 `TestSmartRateLimitIsThirtyActualAttemptsInAnyMinute` 仍然通过，但它验证的是已退出生产启动路径的旧模块。

将预算归还现役健康调度所有者，保留突发量和滚动窗口两种约束；在实际连接尝试处计费。通过可注入时钟验证窗口边界、取消、预算不足和多个工作者的共享预算，避免常规测试等待一分钟。

### F5 健康持久化边界缺少完整的结构校验

**P1，部分已复现。** 管理配置的 [store.go](../../pkg/control/store.go) 在读取边界检查大小、未知字段、单个 JSON 值和正版本；健康账本及暂停归档没有同等完整的格式边界。

控制层 `readArchivedHealth`（[connection_health.go](../../pkg/control/connection_health.go) 29 行）用默认空切片承接 `json.Unmarshal`，归档为 `{}` 时，真实路由返回 HTTP 200、`entries: []`、`total: 0`。文件缺少必要结构却表现为空历史。`OpenHealthLedger` 只额外检查 Entries 非 nil，未核验条目键与目标、状态、代次和 Next 的一致性；两者都先无界 `os.ReadFile`。

应分别为账本和暂停镜像定义存储格式及迁移入口，在读取边界校验必需结构、索引和资源限制；损坏或不支持的版本保留原文件并报告。未处理摘要不能因文件超过某个任意阈值而被清空。对于合法大账本，采用可分页/流式读取或显式容量处置，具体策略随 F3 一并确定。

## 3 功能退役和可精简代码

### F6 一期 Smart 协调器已被替代但整条链路残留

**P2，替代关系已通过调用链和历史确认。** `4f1eb58` 引入一期建议；`882fa0b` 将 `One.Run` 的 `Smart observations → one.smart.run` 替换为 `Connection health → one.health.run`，随 PR #54 合入 `adcdaef`。master 仍保留：

| 残留位置 | 当前作用 |
| --- | --- |
| [smart.go](../../pkg/kone/smart.go) | 726 行，旧工作队列、预算、证据、建议及动作；生产没有启动 `run` |
| [one.go](../../pkg/kone/one.go)、[geoip_update.go](../../pkg/kone/geoip_update.go) | 初始化、配置/GeoIP 更新时失效旧协调器 |
| [dns.go](../../pkg/kone/dns.go) 372 行 | 成功业务查询仍调用旧 `observe`，最终因无运行上下文退出 |
| [control/smart.go](../../pkg/control/smart.go)、[desktop/smart.go](../../pkg/desktop/smart.go) | 旧 HTTP 接口、助手 RPC 与规则接受事务 |
| 三个 smart_test.go | 12 个核心测试、2 个旧 HTTP 测试、1 个旧 RPC 测试，共 15 个旧行为测试 |

Web 业务已改用 `/connection-health`；架构文档也将 `/smart` 标为一期内部接口。旧协调器内部机制的测试不再证明现役调度正确，F4 就是具体例子。

建议移除旧调度和 DNS 钩子，并按兼容决策处理 HTTP/RPC。**不能整文件直接删除**：`SmartConfig` 的旧字段涉及授权迁移，`preferredProxy`、`smartDomain`、`smartPublicTarget`、`smartNetworkFingerprint` 仍被新健康模块使用。应将现役助手归入相应职责后再删旧运行时。

测试也有依赖：`healthTestEngine` 调用了旧文件中的 `smartTestEngine`；`pkg/control/smart_test.go` 中的 `TestLayeredMigrationKeepsLegacyOrderUntilConfirmed` 验证有效的规则迁移，须迁移保留。公共地址、私有解析、取消、版本失效、严格预算等仍有效的契约，应在现役模块测试中保留或补足。

### F7 纯直连确认行为退出后仍维护整套状态

**P2。** `d84ead6` 移除纯直连启用确认阻断，现 PRD 明确无代理和空规则不能阻止启用。但 `DirectOnlyConfirmed` 仍贯穿 Document、SaveRequest、storedDocument、配置比较、保存转换、重置、Readiness 和 Web 类型；[store.go](../../pkg/control/store.go) 259 行仍计算“切回纯直连时清除确认”。

目前这些分支不影响纯直连是否可运行，只承担旧字段读写兼容。应将兼容收敛在 profile/API 适配边界，领域配置和文档比较不再维护无行为意义的确认状态。是否彻底移除 JSON 字段、是否继续输出固定兼容值，交由备忘中的兼容范围决定。

`directOnly` 本身还用于有效的就绪信息，不能一起删除。[readiness_test.go](../../pkg/control/readiness_test.go) 中关于旧确认字段读写的断言可收缩，但无代理可启用、旧 profile 保留设置的回归必须继续存在。

### F8 小型无调用接口和无读取成员

**P2，已完成仓库调用搜索。**

| 符号 | 证据与建议 |
| --- | --- |
| `Rule.Explain`，[rule.go](../../pkg/kone/rule.go) 186 行 | 只是转调 Decide，无仓库调用；实际模拟使用 ExplainRouting/ExplainDecision。确认 Go API 范围后删除 |
| `TrafficObserver.WindowDurations`，[observation_query.go](../../pkg/kone/observation_query.go) 233 行 | 无仓库调用，固定返回五个窗口；确认 API 范围后删除 |
| `DnsTable.RefreshPolicies`，[dns_table.go](../../pkg/kone/dns_table.go) 241 行 | 无仓库调用；真实热更新通过快照和 DNS 策略重新判断。清理失效注释及方法 |
| `Proxy.dialer`，[proxy.go](../../pkg/proxy/proxy.go) 41、122 行 | 构造时赋值，Proxy 方法不再读取；DialContextVia 每次使用当前 forward 生成拨号器。移除字段，但保留 FromUrl 对协议、认证参数的构造校验 |

这些发现不依赖“文件旧”或“导出少”的推断。Windows/macOS build tag、RPC 按名称调用、接口隐式实现均已纳入检索；例如 `JudgeFlow` 是 sing-tun 回调，不能按只有测试显式调用而删除。

以下代码有明确存续依据，本方案保留：

| 容易误判的对象 | 保留理由 |
| --- | --- |
| Sankey 与路径聚合 | 当前 Web 不再渲染，但 `/traffic`、helper 停机归档、原生观察测试和性能样本仍调用；[技术架构](../technical/architecture.md)明确将其保留为兼容能力。若要彻底退役，须另行确认接口范围，不能当成无调用代码删除 |
| legacy manager-addr 读取 | 文件模式和新 API 已严格拒绝，但 `readProfileConfig` 只迁移既有管理 profile 并保存原件；这是配置升级边界 |
| 旧规则版本与持久 Fake-IP 迁移 | 保护规则顺序、客户端缓存地址与历史归属，属于现行需求 |
| 本地 bootstrap token | 当前启动链接、初次设置和认证仍实际调用；它与已移除的远程配对码不是同一功能 |
| native 平台文件、代理 stage error 与 typed-nil 检查 | 分别承担平台运行、目标确认及资源生命周期契约；不能用本机编译或单纯搜索显式调用判死 |

## 4 数据语义和校验债务

### F9 配置复制依赖序列化且反复重做完整解析

**P2，路径已确认。** 除 F1 的核心复制外，管理层 `cloneDocument`（[store.go](../../pkg/control/store.go) 124 行）使用 TOML Marshal → ParseManagedConfig，忽略两端错误；`Undo` 另做 TOML → map；助手归档 `cloneDesktopValue[T any]`（[remote.go](../../pkg/desktop/remote.go) 437 行）通过 JSON 深拷贝并忽略错误。

这使“复制已有合法状态”隐含了校验、默认值规范化、序列化字段筛选和失败后返回零值等行为。例如 `DNS.SystemContext` 的 `toml:"-"` 在管理层复制中被丢弃，核心复制却保留；这应是持久配置与有效运行配置的明确区别，而不是复制方法的副作用。当前调用者的合法类型通常可以序列化；本轮未证明存在现行序列化失败导致的生产故障。

同一构造链反复解析出站：`parseConfig` 前后调用 `validateOutbounds`，规范化再调用 FromUrl；`FromConfig` 验证原配置和有效 DNS 配置，`NewOutbounds` 又校验并重新 FromUrl。`Proxy.dialer` 的无用构造结果也包含在这条链中。应集中“解析并规范化”与“编译运行快照”，复用解析结果；公开构造器和不可信边界仍独立守约。

建议先建立有清晰语义的类型化 Clone；HTTP 保存响应由有名类型承载 `applied/apply_error`，内部代码不再依靠 `map[string]any` 判断事务结果。控制层确有动态配置编辑和 TOML 导入的需要，不能为了类型统一把这些边界全部改成同一个结构体。

### 零值与持久化语义清单

| 概念 | 当前语义及问题 | 偿还约束 |
| --- | --- | --- |
| 出站 Enabled、CheckEnabled、CheckTLS | `*bool` 缺失默认 true，false 是显式关闭 | 保留三态，不机械换成 bool |
| DNS Servers | 缺失与空集合均为自动发现；私有路由解析失败不能公共回退 | 入口规范化一次，运行配置显式记录来源 |
| DNS Mode 与 System | Mode 非空时优先，否则兼容 System | 旧读取适配为一个内部模式；迁移前保留旧 profile 意图 |
| Smart Enabled 与 AutoEnabled | 前者是一期授权，后者才授权自动调整 | 严禁将旧 true 迁移为 AutoEnabled=true |
| HealthIncident Expires、ClosedAt | `time.Time` 配合 `omitempty` 仍输出零日期；实测 Expires 为 `0001-01-01T00:00:00Z` | API 用可选值或明确编码规则；Web `timestamp` 当前会把该字符串当有效时间，不能用零日期表达缺失 |
| 集合 nil、空数组 | 健康零结构 Results 编为 null；流量 HTTP 边界已有 jsonArray 规范化 | API 的集合契约在序列化边界保证；磁盘格式按自身版本处理，不在每层补空数组 |
| 配置版本、策略代次、健康代次 | 都可用 uint64，但分别用于持久 CAS、运行快照失效、单目标处理 | 命名明确为 revision/generation，跨边界显式转换，不合并成一个 version |
| 秒、毫秒、Duration | DNS 配置有秒数，诊断 API 用 DurationMS，内部用 time.Duration | 保持旧配置单位；边界转换一次，内部新操作显式时间单位 |
| Outbound ID 与 Name | Smart 候选保存稳定 ID，规则与运行拨号使用名称 | 建立明确查找/改名事务，不能把不同语义字段强行同名 |
| uint64 与 Web number | 日志 ID 已编码为字符串，配置修订等仍为 JSON 数字 | 明确 JS 安全整数边界；数值超过 2^53 的方案是契约完善项，未发现现实版本已达到此范围 |

应采用按领域命名的少量类型，例如健康状态、处理原因、配置修订和策略代次；任务的 `succeeded` 与连接的 `reachable` 是不同业务概念，不创建包罗所有状态的统一枚举。

### 校验应该留在哪里

| 边界 | 保留的校验 | 可收敛的内部工作 |
| --- | --- | --- |
| HTTP / TOML / profile / 数据导入 | 大小、类型、未知字段、完整文档、引用与格式版本 | 已验证状态的 Clone 不再次解析 |
| 普通权限管理端到特权 helper | 独立身份、请求范围、配置、GeoIP 数据与设备所有权 | 不因父进程验过而跳过特权边界验证 |
| DNS、代理握手、OS 输出 | 地址族、事务/问题匹配、认证、能力及真实资源身份 | 合法类型建立后不在纯查询/展示函数重复猜测 |
| 在线变更、恢复、探测提交 | 当前配置/网络/目标代次、资源归属、取消状态 | 让所有者完成一次事务内检查，调用者复用结果 |

因此“过度防御”主要体现为内部复制重新解析和同一构造链重复校验，而不是所有 nil/版本/权限检查。[process/resolver.go](../../pkg/process/resolver.go) 的查询前后时效检查、typed-nil 设备检查、特权配置重验和恢复前归属检查都有实际不变量，不能批量删去。

## 5 测试的保留与精简方案

### F10 测试同时存在过时验证和隔离缺口

**P2，隔离缺口已复现。** 本机全包便携单测在 `pkg/kone` 有 18 个顶层测试失败，代表错误为 `readlink /proc/1/ns/net: permission denied`。其他受测包通过。原因链为：带 fake network 的生命周期测试仍走 `verifyVolatileFakeIPPools → fakeLedgerHostDirectory → fakeLedgerNamespace`，访问主机固定持久目录与命名空间。该行为依赖开发机器已有状态，不是用例要验证的生命周期。

已有 `WithFakeIPDirectory` 足以提供隔离入口，部分新测试已使用。仅在临时 overlay 为共用 `lifecycleEngine` 注入一个尚不存在的临时 ledger 子目录后，原来失败的 DNS TCP 回滚、普通/并发关闭、CIDR 路由回滚三个用例全部通过。没有修改实际源码或跳过生产归属检查。隔离测试还应避免把现有宽权限临时目录直接充当要求 0700 的账本目录。

测试精简按下面的具体对象进行，不设删除数量目标：

| 对象 | 处理 |
| --- | --- |
| F6 的 15 个旧 Smart 行为测试 | 迁移仍有效的现役契约后删除旧实现专属测试；先拆出健康测试依赖的 fixture |
| `TestLayeredMigrationKeepsLegacyOrderUntilConfirmed` | 移到策略迁移测试，完整保留 |
| Readiness、Reset 等对 DirectOnlyConfirmed 的往返断言 | 随兼容收敛减少；保留无代理启用、旧 profile 不丢设置、配置冲突 |
| [cmd/covercheck/main_test.go](../../cmd/covercheck/main_test.go) 与 [integration/covercheck_test.go](../../test/integration/covercheck_test.go) | equal、increase、覆盖下降、坏报告有重复矩阵；完整解析矩阵留单测，进程层留真实构建、带空格路径及代表性的成功/失败退出码 |
| DNS 比较、健康、诊断在单测与集成中的相似场景 | 保留不同职责：单测验证决策，IPC 验证传输/失联，HTTP 集成验证认证/序列化/重启，原生验收验证系统副作用 |
| 配置示例字段完整性测试 | 保留，它防止新增配置字段漏写示例，不能按“只比较字段”删除 |

补足的测试应覆盖 F1–F5 的实际缺口：引用隔离、运行/暂停同一查询、持久化结构损坏、严格预算、样本与历史上限、一致分页及故障回退。删除旧用例时同步列出对应契约的新归属，避免从重复走向漏测。

现有 CI 要求全模块覆盖率不得下降，应继续按精确 base SHA 比较。删除大量已覆盖旧代码可能使分母和比例变化，不能据此推断质量改善，也不能为保比例补实现镜像测试；保留关键行为矩阵并处理真实覆盖缺口，不擅自放宽门禁。

## 6 包职责与状态所有权方案

### F11 包边界主要问题是变化原因混合

**P2。** 当前包依赖无循环；独立的 proxy、geoip、process、dnsconfig、logstore、locale 各有清楚职责。问题集中于 `pkg/kone` 同时承担运行编排、配置模型、解析平台、健康账本和查询投影，`pkg/control` 同时维护生命周期、配置事务、HTTP 和健康镜像状态。`Controller.route` 约 459 行，`connectionHealth.check` 约 286 行，且管理层的 `health` 字段实际上是“出站检查”，与引擎连接健康不是同一概念。

先让维护不变量的操作归同一所有者，再让包边界反映它；下表是建议职责，不要求一次迁移所有文件。

| 位置 | 建议责任与边界 |
| --- | --- |
| pkg/kone | 保留引擎门面、TUN/转发编排、运行快照及路由发布。配置先保留于此并统一 Clone，不立刻抽巨大 config 包 |
| 建议 pkg/connectionhealth | 健康记录、处理原因、版本化账本、状态转换和查询投影；不依赖 HTTP、desktop 或 One。引擎提供探测结果，控制层复用领域操作 |
| pkg/control | 管理生命周期、profile 事务、认证和任务；HTTP 按现有业务域分文件注册。暂停镜像与待重放命令由控制层持有，转换规则来自健康所有者 |
| pkg/desktop | 特权通道、身份、RPC、平台托盘。内部按 helper/transport 与 tray/菜单职责整理；暂不为“多平台”单独拆三个包 |
| proxy / geoip / process / dnsconfig / logstore / locale | 保留现有包；处理已证实的死成员、命名和边界问题。dnsconfig 的上游派生与许可证继续保留 |
| pkg/internal | 只放确有多个调用者且语义一致的内部机制；不建设通用 utils、models、validators 包 |

建议依赖方向为 `application → control / desktop → kone → connectionhealth / proxy / geoip`，`control` 和 `desktop` 可直接使用 `connectionhealth` 的领域契约；`connectionhealth` 不反向依赖这些调用者。迁移期可由 kone 暴露类型别名以收敛外部改动，避免制造两套 DTO。

健康领域先收回 `ledger.entries/mu` 的跨对象访问及暂停投影，调度器与引擎相耦合的探测逻辑仍可留在 kone。只有当网络采样、时间、探测等依赖能形成小而清楚的边界时再迁移调度，不设计覆盖所有引擎能力的巨大接口。

状态所有权需要明确四点：profile 修订及保存由 Controller 事务负责；运行策略与路由持有关系由 One 发布；持久健康异常及处理历史由健康领域负责；短期证据与临时出口由运行健康调度器负责。运行期与持久期不是同一寿命，不能为消除“重复状态”把它们塞进一张表。

同理，DNS TTL 缓存、Fake-IP 永久归属和活动流引用，以及 Traffic 独立累计和可淘汰明细，都有不同寿命，必须保持分离。`Rule.patterns` 仍被捕获路由计划使用，不能看见 `decisions` 就认定它重复无用。

## 7 Go 风格和其他债务

### F12 命名和文档没有完全跟上实现

**P3。** 对照本次提供的风格指南，gofmt 检查已通过；主要问题对应其 clarity、simplicity、concision、maintainability、MixedCaps 和 naming，而不是缺少格式化。

| 发现 | 改善方式 |
| --- | --- |
| `HTTP_PROXY/HTTPS_PROXY/SOCKS_PROXY` 采用下划线常量名，[config.go](../../pkg/kone/config.go) 24 行 | Go 标识符改为描述“环境变量键”的 MixedCaps，值仍是原环境变量名称；导出改名服从兼容决策 |
| `FromUrl`、`Proxy.Url`、`DnsDefaultTtl`、局部 `dailer` | 按 URL/DNS/TTL 及准确单词逐职责修正。缩写全大写是推荐的统一命名，提供的本地指南核心明确要求的是 MixedCaps，不能把所有缩写问题说成其逐条强制禁令 |
| `health` 同时指不同层次检查 | 管理层明确命名 outboundHealth，运行层明确 connectionHealth；同领域内复用状态与原因类型 |
| 很长的健康复核和 HTTP 分派函数 | 按解析证据、决定当前路径结果、决定候选、提交代次等业务步骤拆分；不按固定行数裁切 |
| `Smart is ... It never changes routing` | 注释仅描述一期协调器，容易与现役自动临时路由混淆；随 F6 删除或重写 |
| [pkg/proxy/README.md](../../pkg/proxy/README.md) 只列 HTTP/HTTPS/SOCKS5 | 同步已经支持的 Shadowsocks 及其边界；修复旧来源链接格式 |
| 产品文档前部仍保留旧导航/范围表述，后文追加新契约 | 整合现行四入口与 Smart 契约，历史基线保留但不让读者把早期描述当现状；本轮研究按后续明确替代条款核对 |

不以风格整改为由改写全部 testify 测试、统一全部 receiver 名、限制 80 列或增加通用接口。与提供指南相链接的其他 Google 文档不等于本轮已逐条引入的仓库规范。

### F13 系统 DNS 发现模块包含未使用的标准库解析器副本

**P2，实施回归期间补充确认，master 基线同样存在。** `pkg/dnsconfig` 的仓库调用者仅消费 `Servers/Search/UseTCP/Err`；`DnsConfig.nameList` 只在本包测试中调用，Ndots、Timeout、Attempts、Rotate、SingleRequest、TrustAD、NoReload、UnknownOpt、Lookup 和 Mtime 也没有应用调用者。它们来自复制的 Go resolver，实现了 KONE DNS 引擎并不使用的域名展开和 libc 选项行为；`parse.go` 的自写文件、分词、数字和 ASCII 匹配助手随之保留，甚至参与 Windows 构建而没有 Windows 调用者。

删除上述闲置能力和专属夹具；Unix 系统发现使用 bufio/strings，保留解析器地址、搜索后缀与 TCP 偏好，文件读取错误在边界报告；Windows 继续读活动适配器。保留来源许可证。现役解析范围、精确 DNS 查询与网络恢复逻辑继续由原所有者维护。此项是包职责与无调用代码的进一步偿还，不引入新的 DNS 查询算法。

其他已确认的维护成本包括健康存储无格式版本、全量镜像的重复复制和多处原子写文件实现（control.atomicWrite、HealthLedger.persistLocked、geoip.writeRepositoryFile）。可以先记录各自权限、覆盖语义及 Sync 要求；只有相同语义的部分适合复用。Fake-IP 账本有独占、链式记录和目录同步，不应机械换成通用 JSON 写文件工具。

本轮没有依据宣称存在新依赖漏洞、goroutine 泄漏或吞吐下降；这些不是已确认发现。实施涉及拨号、缓存或观察锁时，再按性能指南采样和分析，不以静态代码规模推算性能收益。

## 8 分批实施与验收

建议批准整体方向后，按以下八批交付，每批能独立评审和回退。前五批提供主要收益，后续结构调整以接口是否真正简化为依据。

| 批次 | 内容 | 依赖与风险 | 完成条件 |
| --- | --- | --- | --- |
| A 测试隔离 | 为生命周期与相关 fake 引擎统一注入临时持久目录，整理健康 fixture | 先做；不降低生产所有权校验 | 在普通用户及存在主机账本时便携测试不读取或写入主机账本；原生测试保留 |
| B 配置复制 | 修复 F1，统一配置 Clone；移除管理复制中的重新解析，逐类替代归档 JSON Clone | 依赖 A；保存格式保持兼容 | 所有引用字段隔离；修改输入/快照不影响引擎；CAS、凭据、热更新及 race 通过 |
| C 健康语义 | 收回状态转换和查询投影；修复暂停/活动差异；为账本和镜像建立格式边界及旧格式迁移 | 依赖 A；存储迁移须先备份 | 同一数据状态的查询一致；迟到结果不能撤销处理；损坏/未知格式不显示为空 |
| D 健康预算与容量 | 严格每分钟预算、样本和已处理历史保留；一致快照/镜像；补资源可见性 | 依赖 C 和备忘中的保留策略 | 时间边界与并发预算通过；未处理摘要不丢失；长时/高基数资源上限明确 |
| E 退役清理 | 删除旧 Smart 调度及专属测试，迁移共享函数与有效用例；清理 F8 | 依赖 D，以防删掉唯一预算测试；外部接口遵照兼容决策 | Web/HTTP/RPC/CLI 调用清单闭合，旧授权不转自动授权，必要兼容入口有明确测试 |
| F 兼容收敛 | 将 DirectOnlyConfirmed 等退役字段压到读写适配边界，精简旧字段往返测试 | 依赖兼容决策；旧配置修复仍可用 | 旧 profile/导入保留意图，纯直连无需确认，保存与撤销不丢凭据/规则 |
| G 职责整理 | 按第 6 节抽取健康领域；整理 HTTP 分派和 desktop 内部职责；将业务结果类型化 | 依赖 C–F；一次只迁一个责任 | 无循环依赖、无反向依赖；不新增重复 DTO；每个不变量有一个操作入口 |
| H 风格与文档 | 跟随职责统一命名、注释和现行规范；保留最小集成矩阵 | 随前批同步，余项单独交付 | 示例、PRD、技术参考与实现一致；所有删除测试均能说明契约归属 |

每批先从最新 master 建立 `codex/<topic>`，单一业务变化对应单独提交和 PR。行为、配置或接口变化同步用户文档与 CHANGELOG；纯内部整理不伪造用户可感知条目。提交前运行相关检查和 `just quality vet`，按开发指南创建 PR、修复 CI，不直接推送或合并 master。

关键验收包括：

- 配置：旧 profile、严格文件配置、缺失/false/空集合、凭据保留、并改冲突、保存/运行/确认版本和撤销。
- 健康：真实 HTTP CONNECT/加密 DNS 回归、手工规则优先、私有解析不泄漏、网络代次失效、部分端口可达、处理后迟到结果、暂停/重启及 helper 传输失败。
- 资源：活跃与未处理摘要保留；处理历史及样本容量；磁盘失败；分页修订一致；严格预算及取消；不让慢镜像阻塞业务路径。
- 网络：影响生命周期和路由时跑隔离 Linux/macOS/Windows 及 system/gvisor/mixed 原生验收，保留恢复所有权证据。
- Web：API 契约变化时跑核心测试和真实服务保存/刷新/重启；旧 URL、Status 结果语义和只读/管理权限保持可验。

性能比较先记录相同 SHA/工具链/硬件与输入规模；配置复制关注分配，健康账本关注目标数、样本数、读写耗时、锁等待和内存，观察变更再运行既有微基准与原生样本。多次采样后报告分布，不设未经校准的百分比承诺。

存储变更先写独立版本/备份并验证，再切换读取；没有迁移成功不得覆盖有效旧数据。回退按打包指南停用引擎、退出单写者、恢复兼容备份；不让新旧格式并发写入。安全归属、严格授权和未处理摘要不参与破坏性“自动清理”。

## 9 本轮验证与边界

环境为 Linux amd64、Go 1.27.4、just 1.59.0，构建标签为 with_gvisor。

| 检查 | 结果 |
| --- | --- |
| `just quality vet` | 通过，覆盖全模块 |
| gofmt 与两个 justfile 的格式检查 | 通过 |
| `go test -tags with_gvisor ./cmd/... ./pkg/... ./web/...` | 其他包通过；pkg/kone 的 18 个顶层测试因上述主机账本/命名空间依赖失败，全套不能记为通过 |
| 明确排除这 18 个名称后，单独重跑 pkg/kone | 剩余用例通过；仅用于定位，不构成完整门禁通过 |
| 临时 overlay 的生命周期隔离复核 | DNS TCP 回滚、普通/并发关闭、CIDR 路由回滚三项通过；未修改实际源码 |
| 4 项选定 HTTP/CLI 集成 | 健康暂停持久化、系统/KONE DNS 比较、裸目标端口与真实代理、covercheck CLI 通过 |
| 研究复现 | 配置切片别名、暂停查询差异、空对象归档、2,000 个历史目标和 1,000 个端口样本、50.282 秒 31 次预算均已确认 |
| race | 当前 CGO_ENABLED=0 且无 C 编译器，命令无法启动，须在实施 CI 补验 |

复现仅构造未运行的引擎、内存账本、临时 profile、回环 HTTP/DNS 和 Go overlay；预算计数未建立网络连接。没有启动真实 TUN、恢复现有资源或修改主机 DNS/路由。原生三平台、浏览器和性能比较留给相应实施批次；本轮只有 master 基线，没有可比较的实现候选。

## 10 批准后的执行

维护者已确认全部决策，参见[决策记录](go-technical-debt-memo-2026-12-06.md)。研究中“等待确认”“保留兼容”“未处理摘要无限保留”及多设备性能建议不再作为执行要求；实际进展与验证记录在[实施计划](../proposals/go-debt-repayment.md)。
