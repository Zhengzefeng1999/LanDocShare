# LanDocShare v1.3.9 双向共享可达性检测与单向异常修复方案

> 基线版本：`origin/master`（`3e1bc62`，LanDocShare v1.3.8 + Skill v3.5）  
> 目标：根治「本人以为已对外共享、中心显示在线、自己可查他人，但别人因防火墙/网络策略持续连不进本人资料库」的共享状态失真问题。

---

## 1. 核心业务原则（红线）

1. **不设共享贡献门槛**：
   - 没有建立资料库 → **允许**跨库检索；
   - 资料库全部设为「仅本机自用」 → **允许**跨库检索；
   - 主动关闭/暂停共享（`Paused = true`） → **允许**跨库检索；
   - 共享库内暂时无命中结果 → 正常情况，**不是**故障。
2. **只拦截「声明已对外共享，但持续不可被他人访问」的单向通信异常**：
   - 中心确认该节点声明对外共享且持续反向探测失败后，将其**移出其他同事的正常检索目标**（避免拖慢全院搜索），并**暂停该异常设备的跨库检索**以促使本人感知并修复。
3. **提供无障碍逃生出口**：
   - 若因无本机管理员权限或办公 Wi-Fi 客户端隔离等原因当下无法修复，允许一键 **「暂时关闭共享（立即恢复查他人库）」**，体面退出全院共享列表并即时恢复检索他人库。
4. **避免误判与连坐**：
   - 区分网络层不可达（超时/连接拒绝）与 `401/403` 鉴权异常、TLS 证书异常；
   - 中心自身重启或大面积网络抖动时自动熔断，绝不触发全院集体限制；
   - 限制粒度绑定到具体设备，不因某人另一台电脑异常或切换有线/Wi-Fi 残留旧 IP 而锁死当前正常设备。

---

## 2. v1.3.8 源码根因与架构缺口

| 问题 | v1.3.8 代码位置 | 影响 |
|---|---|---|
| 仅凭 300s 心跳判在线 | `RegistryHubService.cs` (`OnlineTtlSeconds = 300.0`) | 单向出站通即可一直显示「在线」，反向入站被拦截毫无察觉 |
| 0 库默认上报 `scope = Department` | `AppModels.cs:897` (`DefaultScope = Department`)、`SecurityServices.cs:1602-1607`、`DiscoveryAndFederation.cs:402-454` | 没建库的用户会被误判为“已开共享”，直接导致误杀 |
| 登记条目未保存 `DeviceId` | `RegistryHubService.cs` (`RegisteredLibraryEntry` 仅以 `ip:port` 为键) | 切换有线/Wi-Fi 时旧 IP 残留 5 分钟，反向探活必然超时导致自锁 |
| 桌面端直连 + 24h 缓存 + UDP 补录 | `DiscoveryAndFederation.cs:730-805` | 中心直接 `403` 拒掉 `/libraries` 会触发客户端回退 24h 缓存和 UDP 发现，拦不住跨库 |
| `/api/health` 每次外部探活写审计 | `LibraryServerBuilder.cs:253-286` | 周期性中心探活会刷爆节点访问审计表 |
| 防火墙修复缺“先删 Block 再加 Allow” | `packaging/installer/LanDocShare.iss:42`（普通用户权限安装） | Windows 弹窗点拒绝会生成显式 `Block` 规则，且优先级高于 `Allow` |

---

## 3. 详细技术设计

### 3.1 修复「实际对外共享」声明口径

1. **客户端心跳（`DiscoveryAndFederationService.SendHeartbeatOnceAsync`）**：
   - 只有当 `!cfg.Paused && !_isSessionMissing() && sharedLibs.Count > 0`（至少 1 座已启用且 `EffectiveScope == Department` 的库）时，才上报 `scope = "Department"` 与 `allow_cidrs = cfg.Fence.AllowedIntranetCidrs`。
   - 否则（0 库、全 `LocalOnly`、暂停共享、未登录）统一上报 `scope = "LocalOnly"`、`allow_cidrs = []`。
   - 心跳 JSON 额外携带 `device_id`（并与签名头 `X-LanDoc-Device` 对齐）。
2. **中心判定（`RegistryHubStore.IsEntryActivelySharing`）**：
   - 要求 `!e.BridgedFromPeer && e.Scope == "Department" && e.AllowCidrs is { Count: > 0 }`；
   - 若上报了 `SharedLibraries`（v1.3.7+）：要求 `e.SharedLibraries.Count > 0`；
   - 兼容老客户端（`SharedLibraries == null`）：要求 `!string.IsNullOrWhiteSpace(e.LibNames)` 或 `e.DocCount > 0`。

### 3.2 中心反向探活与状态机（`RegistryHubService.cs`）

#### 数据模型扩展（`RegisteredLibraryEntry`）
- `DeviceId` (`string`)：同一 `DeviceId` 从新 `ip:port` 登记时，立即清理旧 `ip:port` 残留条目，保留当前设备真实端点。
- `ReachabilityState` (`string`)：`unknown` | `reachable` | `degraded` | `unreachable` | `auth_issue` | `tls_issue`
- `ConsecutiveProbeFailures` (`int`)
- `FirstProbeFailureUnix` (`double`)
- `LastProbeUnix` (`double`)
- `LastProbeOkUnix` (`double`)
- `LastProbeError` (`string`)
- `LastProbeLatencyMs` (`int`)

#### 轻量探活协议与防刷审计
- 中心用自身设备签名（v2 签名）向活跃共享节点发 `GET /api/health?probe=1`（单次超时 2.5s）。
- 节点 `/api/health` 支持 `probe=1`：通过鉴权后正常返回 `200 OK { status: "online", service: "landoc", version, pid }`，**不写普通访问审计记录**；老版本节点忽略 `probe=1` 照常返回 `200`。
- 探测节奏：
  - 新登记或 IP/端口变化：立即异步探测 1 次；
  - `reachable` 节点：每 **180 秒** 复探 1 次；
  - `unknown` / `degraded` / `unreachable` 节点：每 **30 秒** 复探 1 次；
  - 节点停止对外共享（切为 `LocalOnly` / 暂停）时，立即重置其探测异常状态为 `unknown`、失败计数清零。

#### 分类规则与熔断
- `200 OK` 且 `service == "landoc"` → `reachable`，失败计数清零；
- `401` / `403` → `auth_issue`（网络已通，不累加网络失败，不暂停跨库）；
- TLS 证书校验异常 → `tls_issue`（不累加网络失败，不暂停跨库）；
- 网络层异常（超时、连接拒绝、套接字不可达）→ `ConsecutiveProbeFailures++`：
  - `1..2` 次或持续未满宽限期（默认 120s）→ `degraded`（仅提醒，不暂停跨库）；
  - 连续失败 **≥ 3 次** 且持续时长 **≥ 120 秒** → `unreachable`（移出他人检索目标，进入跨库暂停）。
- **中心自身故障全局熔断**：
  - 中心启动后 `90s` 预热期内不计失败；
  - 单轮批量探活中，若探测活跃共享节点总数 `≥ 3` 且网络层失败占比 `≥ 50%`，判定为中心侧网络抖动，**本轮失败全部忽略**，不累加任何节点计数。

### 3.3 共享健康状态评估与多通道收口

中心提供 `EvaluateCallerSharingHealth(callerIp, callerDeviceId, callerName, callerVersion)`：
- **优先匹配当前设备**（`DeviceId` 或 `Ip`）：
  - 当前设备 `unreachable`：
    - 新版客户端（`version >= 1.3.9` 或中心代理 Skill）：`status = "blocked"`，`crossLibraryPaused = true`，`reasonCode = "inbound_unreachable"`；
    - 旧版客户端（`version` 非空且 `< 1.3.9`）：`status = "degraded"`，`crossLibraryPaused = false`（灰度兼容：移出他人检索目标 + 管理员看板告警，不静默清空旧版界面）。
  - 当前设备 `degraded` / `auth_issue` / `tls_issue`：`status = "degraded"`，`crossLibraryPaused = false`。
- **同账号另一台设备异常**：
  - 当前设备未开共享或共享正常，但同用户名下其他活跃共享设备 `unreachable` → `status = "degraded"`，`crossLibraryPaused = false`，`reasonCode = "other_device_unreachable"`（仅提醒，不连坐锁定当前电脑）。
- **无活跃共享或全部正常**：`status = "ok"`，`crossLibraryPaused = false`。

#### 各通道执行方式
| 通道 | 实现方式 |
|---|---|
| 中心 `POST /register` | 响应附带 `sharing_health`，客户端心跳即可即时同步 |
| 中心 `GET /libraries` | 始终 `200 OK` 并附带 `sharing_health`；`crossLibraryPaused = true` 时不返回他人库；同时排除 `unreachable` 节点作为他人检索目标 |
| 中心 `POST /api/v2/hub/probe-self` | 触发中心对当前调用节点的即时反向探活并返回最新 `sharing_health` |
| 中心纯 Skill 代理 (`/api/v2/hub/skill/libs\|search\|tables`) | `libs` 透传 `sharing_health`；`search`（非仅自查）与 `tables`（非本人库）在 `crossLibraryPaused = true` 时返回 `403` + `sharing_health_blocked: true` + 中文修复提示；同时排除 `unreachable` 节点 |
| 桌面端 `DiscoveryAndFederationService` | 持有 `CurrentSharingHealth`；`crossLibraryPaused = true` 时禁用 24h 缓存回退和 UDP 补录，联合检索跳过远端库并在结果中标记 `crossLibraryPaused`（本机检索不受影响） |
| 本机接口 `/api/v2/federated/search\|tables` & `/mcp` | 明确只查他人（`scope=others` / 指定他人 `owners`/`libs`）或取他人表时返回 `403` + `sharing_health_blocked: true`；默认联合检索仅返回本机结果并附 `crossLibraryPaused: true` 与 `sharingHealth`；MCP 同步提示 |
| Skill 脚本 `query.py` (v3.6) | 识别本机回环和中心代理的 `sharing_health_blocked` / `crossLibraryPaused`，在 stderr 输出清晰故障说明与修复/暂停共享指引 |

### 3.4 本机防火墙诊断、一键修复与逃生出口

在 `LibraryServerBuilder.cs` 新增 4 个本机管理端点（严格仅限回环 + `X-LanDoc-Admin`）：
1. `GET /api/v2/admin/sharing-health/diagnose`：返回本机 IP、监听端口、当前程序路径、内网 CIDR、网卡 `NetworkCategory`（Public/Private/Domain）、是否存在针对本程序的防火墙 `Block`/`Allow` 规则，以及**可一键复制的 PowerShell 修复命令**。
2. `POST /api/v2/admin/sharing-health/probe-now`：立刻发心跳并调用中心 `/api/v2/hub/probe-self`，刷新本机 `CurrentSharingHealth`。
3. `POST /api/v2/admin/sharing-health/repair-firewall`：通过 UAC 提权执行修复：
   - 先删除当前 `LanDocShare.exe` 路径上已有的入站 `Block` 规则；
   - 再创建限定 `RemoteAddress = AllowedIntranetCidrs`、`Direction = Inbound`、`Action = Allow`、`Protocol = TCP`、`LocalPort = <port>`、`Profile = Domain,Private,Public` 的允许规则；
   - 完成后自动执行一次 `probe-now` 复检；若 UAC 被取消或非管理员，返回可复制命令。
4. `POST /api/v2/admin/sharing-health/pause-sharing`：一键设置 `Paused = true` 并保存配置，立即发送心跳向中心撤销共享声明，当场清除本机跨库暂停状态。

### 3.5 前端工作台界面提示

- 在 `App.tsx` 主内容顶部渲染统一横幅（`degraded` 为橙色预警、`blocked` 为红色阻断）：
  - 文案清晰说明单向通信异常原因、已暂停跨库但本机检索不受影响、异常设备与具体错误码；
  - 操作按钮：**`[修复共享连接]`**、**`[重新检测]`**、**`[暂时关闭共享（恢复查他人库）]`**、**`[查看详情]`**（弹窗展示本机诊断信息 + 可复制 PowerShell 命令）。
- 在 `SearchWorkspace.tsx` 联合检索结果区同步显示「因本机共享单向通信异常，跨库检索已暂停，当前仅展示本机结果」提示。
- 管理员侧 `/api/v2/admin/search-health` 补充 `reachabilityNodes` 明细，便于运维定位全院异常节点。

### 3.6 未共享用户的轻量预检（方案 1）

针对尚未建立共享库或全部设为「仅本机自用」的用户，保持绝不暂停跨库检索的原则，同时提供两处无干扰预检：
1. **本机入站就绪展示**：`FirewallDiagnosticService.DiagnoseAsync` 额外读取 `Get-NetFirewallProfile` 开关状态并计算 `inboundReady`（防火墙全关为 `true`；存在指向当前 exe 的 `Block` 规则或防火墙开启且无 `Allow` 规则为 `false`）；「共享与同事 → 我的共享设置」直接展示本机入站预检状态与快捷修复入口（零中心网络流量）。
2. **开启/恢复共享瞬间自动预检**：在 `POST /api/v2/admin/libraries/save`（新建或切换为「部门共享」）以及 `POST /api/v2/admin/settings`（从暂停恢复共享且存在部门共享库）时，限时（≤ 4s）执行「本机防火墙诊断 + 中心同步反向探活」，响应附带 `sharingPreflight`（不阻止保存）；一旦预检未通过，前端当场弹出诊断与一键修复弹窗。

---

## 4. 验收用例矩阵

1. **无库 / 全 `LocalOnly` / 已暂停用户**：心跳上报 `scope = LocalOnly`；即使本机入站不通，也不触发反向探测与跨库暂停，可正常查全院。
2. **徐小雪单向异常全流程**：开启部门共享 + 反向探测超时 3 次且超过宽限期 → 中心标 `unreachable` 并移出他人在线检索目标 → 本人 `sharing_health.crossLibraryPaused = true` → 桌面端禁用 24h 缓存与 UDP 补录 → 本机检索仍通，跨库/取他人表被拦 → 修复后 `probe-now` 一次通过即刻恢复。
3. **逃生出口验证**：在 `blocked` 状态下点击 `pause-sharing` → 配置置 `Paused = true`、立刻上报心跳撤销共享 → 中心清掉异常态 → 跨库检索立即恢复。
4. **防误判验证**：
   - 反向探活返回 `401/403` → 归类 `auth_issue`，不暂停跨库；
   - 反向探活遇 TLS 错 → 归类 `tls_issue`，不暂停跨库；
   - 3 台以上节点同时 ≥50% 失败 → 全局熔断，不累加失败计数、不限制任何人；
   - 同一 `DeviceId` 切换 IP 登记 → 旧 `ip:port` 条目被清理，不会因旧 IP 超时自锁；
   - 同用户 B 电脑查库而 A 电脑异常 → B 电脑仅 `degraded` 提示，不锁 B 电脑跨库；
   - 旧版客户端（`< 1.3.9`）异常 → 移出他人检索目标，但旧版自身 `crossLibraryPaused = false`（灰度兼容）。
5. **纯 Skill 与本机回环 Skill**：两种通道在 `blocked` 下均返回明确中文告警，本机 `--scope self` 仍正常可用。
6. **审计防刷屏**：`/api/health?probe=1` 返回 `200` 且不新增普通访问审计记录。

---

## 七、同步合入：超大库冷查询防超时与检索优化（2026-12-29 现网排查）

现网排查发现某万篇级共享库（2.8 万篇，网络与防火墙均正常，`/api/health` 38ms）在冷查 2 字中文词时因全表扫描 `documents.content` 耗时约 5.4s，而被客户端 `LatencyBook`（热缓存命中后压回 2s 下限，上限 4s、总预算 6s）反复掐断。v1.3.9 同步合入两层修复：

1. **客户端与中心超时预算分级**：
   - `LatencyBook` 新增 `LargeLibraryDocThreshold = 10_000` 与 `LargeLibraryFloorMs = 6000`：文档量 ≥ 1 万篇的共享库首次及健康下限均保持 `6000 ms`，热缓存命中不再将其压回 2s；离线/连接拒绝仍保留 `MinMs = 600 ms` 快速跳过。
   - 单库上限 `LatencyBook.MaxMs` 放宽至 `7500 ms`（3 次超时退避因子 `1.5` 可触达上限），联合检索与中心 Skill 代理总预算同步放宽至 `9 s`，传输层 `HttpClient` 超时放宽至 `12 s`。
   - 用户点击「仅补查超时库」（`isRetry == true`）时直接给满单库上限 `7500 ms`。
2. **库端 SQLite / 查询低风险优化（语义 100% 不变）**：
   - `OpenPrimaryConnection` 启用 `PRAGMA cache_size=-32768; PRAGMA temp_store=MEMORY;`（纯进程内堆内存，不引入 Windows `mmap` 文件句柄占用风险）。
   - 不含 ASCII 字母的纯中文/数字检索词跳过 `lower(col)`，直接使用 `instr(col, param) > 0`，避免对整篇正文拷贝转小写。
   - FTS5 `matchAnd` 主查询仅对 `<3` 字短词与排除词追加 SQL `WHERE`，避免对所有 FTS 候选重复扫描 `documents.content`。
   - 1~2 字短词全文 AND 检索改为两阶段「标题优先」扫描：先筛标题命中 `$t0` 的行（跳过未命中标题行的 `content` 溢出页读取），攒满 `scanCap` 即直接返回，不足时再补查正文/路径命中行，与原排序结果严格等价。
