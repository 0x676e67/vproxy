export default {
  "maintenance.title": "代理维护",
  "maintenance.read": "读取当前维护状态",
  "maintenance.pause": "暂停新代理任务",
  "maintenance.resume": "恢复新代理任务",
  "maintenance.confirm": "确认本次更改",
  "maintenance.cancel": "取消",
  "maintenance.accepting": "接受新任务",
  "maintenance.paused": "已暂停新任务",
  "maintenance.saved": "已保存接入设置",
  "maintenance.runtime": "当前观测运行设置",
  "maintenance.active": "当前观测活动任务",
  "maintenance.zero": "未观测到活动任务",
  "maintenance.savedRevision": "已保存策略版本",
  "maintenance.runtimeRevision": "观测运行版本",
  "maintenance.durableRevision": "最近持久应用检查点",
  "maintenance.unknown": "未知",
  "maintenance.scope":
    "暂停只影响新认证的代理任务。已有任务继续运行，节点仍可管理。",
  "maintenance.shutdown":
    "暂停后可使用在线连接排空，停止监听并等待本机连接拥有者结束。租约计数即使为零，也不证明 HTTP、HTTP/2、TLS 或 QUIC 队列为空，不能据此强制结束进程。",
  "maintenance.confirmHint":
    "使用当前显示的节点、策略版本和归属代际，仅提交一次。已保存与运行时已应用是不同事实；收到回复后，请另行读取当前状态。",
  "maintenance.confirmRemote":
    "将直接请求所选节点。离线时不会排队，也不会自动重试。",
  "maintenance.historical":
    "这是先前观测，不代表当前状态。再次决定前请重新读取。",
  "maintenance.localControlled":
    "此节点归另一控制器管理，不能在本机修改维护设置。",
  "maintenance.remoteUnavailable":
    "请检查该节点是否启用、是否检测到回退，以及本机有无管理权限。",
  "maintenance.otherChange": "请先审阅尚未解决的节点更改，再开始新更改。",
  "maintenance.sequenceExhausted": "策略版本已达上限，无法继续修改。",
  "maintenance.expectedRevision": "原策略版本",
  "maintenance.expectedEpoch": "原归属代际",
  "maintenance.acknowledge": "已审阅当前状态，允许重新决定",
  "maintenance.acknowledgeHint":
    "此操作只清除浏览器提醒，不表示原更改成功，也不会重放。新的更改仍需重新读取并确认。",
} as const;
