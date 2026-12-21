export default {
  "resources.remoteScope": "所选节点的资源",
  "menu.resources": "IP 资源",
  "resources.title": "IP 资源",
  "resources.localOnly": "仅限本机节点",
  "resources.remoteWriteHint": "请先启用目标节点，并确认该节点已授权本机管理。",
  "resources.upgradeTarget": "此节点不支持当前管理接口。",
  "resources.inventoryHint":
    "请先确保源 IP 在所选节点上可用。登记不会配置网卡或路由，也不验证地址归属或连通性。",
  "resources.prefixes": "前缀",
  "resources.addresses": "地址",
  "resources.lookupTitle": "按 ID 查找地址",
  "resources.lookupId": "地址资源 ID",
  "resources.lookupSubmit": "查找地址",
  "resources.lookupOpen": "查看该地址",
  "resources.lookupBrowse": "查看地址列表",
  "resources.lookupReading": "正在读取该地址的目录记录…",
  "resources.lookupCancelled": "已取消读取，当前不显示地址记录。",
  "resources.lookupTargetFailed": "无法核实所选节点，尚未读取地址。",
  "resources.lookupNotFound": "所选节点未返回该 ID 的地址记录。",
  "resources.lookupFailed": "地址读取失败，请重新读取以确认当前记录。",
  "resources.lookupReadOnly":
    "地址目录记录，仅供查看；如需修改，请进入地址列表重新读取。",
  "resources.pools": "共享地址池",
  "resources.name": "名称",
  "resources.id": "资源 ID",
  "resources.addressId": "地址 ID",
  "resources.poolId": "池 ID",
  "resources.memberAddress": "成员地址",
  "resources.selection": "选择状态",
  "resources.cidr": "规范 CIDR",
  "resources.ip": "源 IP",
  "resources.prefixId": "前缀 ID（可选）",
  "resources.family": "地址族",
  "resources.members": "成员",
  "resources.memberCount": "已登记成员数",
  "resources.revision": "资源版本",
  "resources.globalRevision": "全局策略版本",
  "resources.health": "健康状况",
  "resources.healthHint":
    "资源清单不是健康快照，具体证据请查看健康观测；“启用”仅表示可参与选择，不代表网络可达。",
  "resources.register.addresses": "登记地址",
  "resources.register.pools": "创建地址池",
  "resources.register.prefixes": "登记前缀",
  "resources.filter.addresses": "筛选本页名称、IP 或 ID",
  "resources.filter.pools": "筛选本页池名、地址族或 ID",
  "resources.filter.prefixes": "筛选本页名称、CIDR 或 ID",
  "resources.noMatches": "本页没有匹配的资源",
  "resources.empty.addresses": "暂无地址，可直接登记单个源 IP。",
  "resources.empty.pools": "暂无共享地址池，创建后可在“成员”中添加地址。",
  "resources.empty.prefixes": "暂无前缀，登记单个地址时可省略前缀。",
  "resources.details": "详情",
  "resources.retire": "永久退役",
  "resources.drain": "排空",
  "resources.resume": "恢复选择",
  "resources.active": "启用",
  "resources.draining": "排空中",
  "resources.retired": "已退役",
  "resources.registered": "已登记",
  "resources.retireHint":
    "退役不可恢复并保留资源身份，只停止有限 exit / pool 的新选择，不中断现有流或修改主机路由；旧版 CIDR 路由仍可能派生到同一 IP。前缀中的地址必须全部先退役。",
  "resources.drainHint":
    "排空可逆，只停止有限 exit / pool 的新选择；不会修改主机 IP / 路由，也不会从旧版 CIDR 路由中排除同一 IP。现有流保留原出口，恢复选择不代表已验证健康。",
  "resources.prefixHint":
    "使用 192.0.2.0/24 或 2001:db8::/64 等规范网络；前缀仅记录资源，不会展开枚举所有地址。",
  "resources.addressHint":
    "登记单个源 IP。指定前缀时，服务器会检查 IP 是否在该网段内。",
  "resources.poolHint":
    "创建后在“成员”中添加同一地址族的地址。加入共享池不会修改用户授权或验证连通性。",
  "resources.cidrRule": "请输入带前缀长度的 IP 网络，规范格式由服务器核验。",
  "resources.ipRule": "请输入单个 IPv4 或 IPv6 地址，不含端口或作用域标识。",
  "resources.idRule": "请输入规范的 22 位资源 ID，不能使用原始 IP。",
  "resources.addMember": "添加地址",
  "resources.chooseAddress": "按 IP 或名称选择本页地址",
  "resources.enterId": "输入 ID",
  "resources.selectFromList": "从列表选择",
  "resources.noCandidates": "本页没有匹配的同族地址",
  "resources.emptyMembers": "本页暂无成员",
  "resources.directoryUnavailable":
    "无法读取对应版本的地址清单，成员仅显示 ID。",
  "resources.removeMember": "移除成员",
  "resources.memberHint":
    "仅列出同地址族、未退役且未出现在本页成员中的地址。池不会为新连接选择排空中的地址。",
  "resources.removeHint": "从共享池中移除此地址，对新流生效，不会断开现有流。",
  "resources.selector": "用户名选择器后缀",
  "resources.selectorHint":
    "在机器登录名后只追加一个 -exit-<token> 或 -pool-<token>；token 是稳定 ID 的 16 字节所对应的 32 位小写十六进制，不是原始 IP，也不能叠加 session 选择器。",
  "resources.saved":
    "已保存全局版本 {revision}。变更仅影响新流；保存不代表健康，也不保证代理正在运行。",
  "resources.permissionTitle": "路由授权 — {name}",
  "resources.permission": "路由授权",
  "resources.permissionHint":
    "仅授权所选节点明确登记的地址和池；读取失败或未知时不会自动开放路由。变更仅对新流生效，不更改现有连接。",
  "resources.legacyAllowed": "允许旧版 / 默认路由",
  "resources.legacyHint":
    "允许本机原有 CIDR、session、range 路由，即使有限资源已排空或退役，仍可能派生到同一 IP。需要严格限定显式资源的用户必须关闭此权限；它不会授权其他用户的显式资源。",
  "resources.exitsGrant": "允许的地址 ID",
  "resources.poolsGrant": "允许的池 ID",
  "resources.grantsHint":
    "每项最多 32 个不重复的规范 ID，可从 IP 资源复制；不能填写选择器 token 或原始 IP。",
  "resources.grantRule": "每项最多填写 32 个不重复的规范资源 ID。",
  "resources.denyAllHint":
    "当前已关闭旧版 / 默认路由，也未授权地址或地址池；这会拒绝该用户所有新的路由请求，现有流仍继续使用原出口。",
  "resources.permissionUnknown":
    "路由权限未知，请成功刷新后再编辑；不会默认授予兼容路由。",
  "resources.observations": "健康观测",
  "resources.showAll": "查看全部地址",
  "resources.noAddressObservation": "本页快照没有该地址的观测，连通性未知。",
  "resources.noObservations": "本页快照暂无观测，连通性未知。",
  "resources.observationHint":
    "结果仅适用于本次本地绑定或指定的 TCP 目标。观测缺失或过期时，连通性未知。读取不会触发探测或改变路由。",
  "resources.snapshotHint":
    "本地绑定不能证明公网、UDP、QUIC 或整个前缀可达。观测时长由节点在读取时报告，需重新读取才能确认是否过期。节点重启后不沿用旧观测。",
  "resources.readLatestSnapshot": "读取最新快照",
  "resources.guidanceTitle": "检查建议",
  "resources.guidance.bindSuccess":
    "本次只确认源 IP 能在本地绑定，未测试公网、UDP 或 QUIC 连通。",
  "resources.guidance.tcpSuccess":
    "本次只确认源 IP 能连到表中的 TCP 目标，未测试其他目标、UDP 或 QUIC。",
  "resources.guidance.unknown":
    "尚无有效结果。先读取最新快照，并查看观测器与目录提示；不要据此判定地址故障。",
  "resources.guidance.address_unavailable":
    "在所选节点核对源 IP 配置与绑定条件。",
  "resources.guidance.connection_refused":
    "核对源 IP 的网络条件；TCP 检查还需核对表中目标的端口、服务与访问规则。本次结果不能定位拒绝发生在哪一端。",
  "resources.guidance.timed_out":
    "核对源 IP 的网络路径与访问规则；TCP 检查还需核对表中目标。超时本身不能确定原因。",
  "resources.guidance.permission_denied":
    "在所选节点核对服务账号与相关网络权限；不要绕过安全校验。",
  "resources.guidance.network_unreachable":
    "在所选节点核对源 IP 与路由；TCP 检查还需核对通往表中目标的路径，不代表其他目标也不可达。",
  "resources.guidance.failed":
    "先读取最新快照；若持续失败，再检查所选节点的服务日志，目前不能确认具体原因。",
  "resources.guidance.family_mismatch":
    "核对源 IP 的地址族；TCP 检查的探测目标需与源 IP 同属 IPv4 或 IPv6。",
  "resources.guidance.cancelled": "取消不能说明地址故障，请读取最新快照。",
  "resources.healthUnavailable":
    "本机健康观测器不可用，不能据此判断网络可达性。",
  "resources.catalogError":
    "最近一次目录读取失败，新探测已暂停；目录时间与年龄仍指最后一次成功读取，不是失败尝试时间。",
  "resources.catalogNotLoaded": "观测器尚未加载资源目录，缺失的观测仍为未知。",
  "resources.restartHint":
    "节点观测进程已重启，快照属于新的启动 ID，不会沿用旧观测。",
  "resources.bootId": "观测器启动 ID",
  "resources.sequence": "观测事件序号",
  "resources.catalogLoaded": "目录已加载",
  "resources.catalogObserved": "最后成功读取目录时间",
  "resources.catalogAge": "读取时目录年龄（ms）",
  "resources.inFlight": "正在执行的检查",
  "resources.retrieved": "快照读取时间",
  "resources.snapshotTitle": "快照 — 读取于 {time}（非实时）",
  "resources.pageSize": "每页地址数",
  "resources.check": "检查类型",
  "resources.bind": "本地绑定",
  "resources.tcp": "TCP 建连",
  "resources.target": "数值目标地址",
  "resources.observed": "观测时间",
  "resources.age": "读取时样本年龄（ms）",
  "resources.latency": "耗时（ms）",
  "resources.unknown": "未知",
  "resources.success": "本次检查成功",
  "resources.address_unavailable": "源地址不可用",
  "resources.connection_refused": "目标拒绝建连",
  "resources.timed_out": "检查超时",
  "resources.permission_denied": "本地权限不足",
  "resources.network_unreachable": "网络不可达",
  "resources.failed": "检查失败",
  "resources.family_mismatch": "地址族不匹配",
  "resources.cancelled": "检查已取消",
};
