# 叠应同步服务双桌面交接协议 2

> 绿联上用[单容器安装与迁移](INSTALL.md)，所有管理员操作均在局域网管理网页完成。

每台受信 Windows 桌面使用独立 writer 令牌，手机只用 editor。原思源 WebDAV 仍负责两台 Windows 间的插件副本同步，不挂载思源库。需配套实现协议 2 的桌面桥。旧版单 writer 和本仓库手工文件客户端可以在单机模式继续用，不能作为双机桥。初次切换先核对同一工作区、两个插件和原同步均已就绪，核对未传队列、归档、废纸篓及历史交易 ID。仅一台有完整资料的电脑可明确初始化空库。

## 旧卷迁移和交接

先停旧项目，备份原卷，选择部署助手中的只读迁移。新项目在单独的卷里校验并升级副本。单 writer 老版本新增预约和请求表，原设备、令牌摘要、游标代际、操作幂等和删除记录保留。首次读取公共基线时从已结案的旧 claims 恢复。若过去用 settle 跳过了实际写回，须人工检查相关批次和两个本地库。

先以原有 writer 核验。有未决写回时，由原设备先核对并完成。两台桌面桥升级后，在「同步 → 设备管理」将第二台调整为写回设备，沿用独立令牌和序号。不清楚归属时先撤销，再用新名称重新配对。多 writer 时不能再发起旧式 claim。退回单 writer 时先停两端、核对未决写回，在网页将另一台调整为编辑权限。

## 开发者验收

使用 Go 与 Node 24。运行 `go test -race .` 和 `node --test test.mjs`。完整迁移验收还需从固定 Git 历史导出旧服务端，设置 LEGACY_SERVER、PRIOR_SERVER 和 REAL_LEASE，详见[流水线](.github/workflows/publish.yml)。仅使用临时数据，旧代码不随容器发布。正式服务仅支持 HTTPS，服务端请求上限 36 MiB，须计入完整回读视图。

## HTTP 契约

除 GET /health 外均为 POST /v1/方法名，JSON 对象，Content-Type 为 application/json，Authorization 为 Bearer 加空格及本设备令牌。校验和状态变化都在 SQLite BEGIN IMMEDIATE 内完成。身份来自数据库，客户端传 role 不生效。能力查询和 init 对已认证设备开放，领取类接口仅 writer。角色和恢复管理仅限局域网管理网页。

|方法|请求|响应和约束|
|---|---|---|
|capabilities、init|{}|响应 writeback 含 protocol=2、role、multiple、leaseMs=30000、readback=afterPacket、confirmed、phases。缺失则不要启动双机流程|
|writeback|{known}，已核对版本，首次为 0|返回 protocol、rev、confirmed、busy、needsOrigin。若 confirmed 大于 0 且不同于 known，packet 为已确认的完整公开快照。busy 为 null、reserved 或 writing，分别可能有 expires 或 pending={rev,device,request,frozen}|
|reserve|{rev,after,request,beforePacket}|rev 是已拉取最新版本，after 是确认过的公共基线版本，request 为新 UUID。beforePacket 是本机当前桌面包，混合变更时必需。返回 state=reserved、expires 为服务端毫秒时间。重复预约不续期|
|begin|{rev,after,request}|重读本机并复核预览后才能调用。返回 granted 才可进入写入。相同领取重试返回 inspect，已完成返回 done，均禁止再写|
|guard|同 begin|每次插件写入前校验。仅 state=valid 代表服务端仍认可该写入。失败、超时、暂停或状态不明须停止操作|
|confirm|同 begin 加 afterPacket|原持有者回读两个插件的实际公开桌面包。与冻结的领取目标一致才返回 done 并推进公共基线。丢响应可重试。已完成 UUID 的迟到回执只返回 done，不能倒退进度|
|reconcile|{rev,request,afterPacket}|仅限人工核对的冻结批次，另一台 writer 也可用真实回读核销，不能凭此获得写权限|
|push|原协议加可选 after、afterPacket|新桌面桥非首批应传两者，首批用 seed 加 after=0。after 过期或正在交接时拒绝。若实际已落盘包与新视图一致则直接推进 confirmed。若仍有并发手机变更，记录已落盘的行和公司顺序，预约时检查 beforePacket 对这些 ID 的投影。普通 editor 的这两个字段不授予任何确认权限|

公开比较按八类业务集合与稳定 ID、行内 order、关联和 companyOrder，比照桥端补默认值，忽略集合遍历顺序和部分创建/更新时间戳。后续手机提交会取消尚未 begin 的过期预览，已经 begin 的目标保持不变，核对完成后再拉取新版本。交易按 ID、操作编号和版本去重，重复任务沿用 recurrenceSourceId 唯一约束，无法仅凭交易金额、日期判定不同 ID 是同一笔。

错误体含 error。401 unauthorized 表示凭据无效或撤销，403 forbidden 表示无权限，409 claim_taken 表示竞争、版本变化或错持有者，reservation_expired 表示预约过期或请求作废，checkpoint_changed 表示已确认版本或混合记录不符，upgrade_bridge 要求升级旧单机桥，readback_mismatch 要求核对回读，inspect_required 表示冻结状态不允许该动作。原 409 conflict、order_conflict、tombstone、recurrence_taken 和 410 reset_required、422 校验失败仍有效。冲突保留副本并重新拉取、核对，禁止盲目改基线或改交易 ID 重发。

## 崩溃、交接和歧义

- 正常流程由桥在拉取后先读 writeback，比对本地历史锚点、公共 packet 与最新快照，未追平的旧副本要等待原 WebDAV。不能因缺行直接删除或重建。含本地并发修改时保存差异，核对后合并。服务端看不到原始工作区，不能验证桥所报内容是否真实，也不能替代桥的预览、垃圾箱检查、写前重读、原同步互斥、稳定 ID 和插件版本条件。
- 仅预约后断线，可等 30 秒重新竞争。UUID 一次性，过期、撤销、替换或旧预览失效后不得复用。begin 后可能已经写入，不允许超时自动重发。重启后原设备看到 inspect 只做回读，不能重新调用插件写入。未确认会阻止其他写回，手机仍可提交。
- 持有者丢失、挂起或状态不明时先停止旧进程及原同步，确保不会有外部写操作继续。核对 writeback.pending 的 rev、request 后在「同步诊断」冻结该批次，丢失设备还需在「同步 → 设备管理」撤销令牌。若另一台已通过 WebDAV 收到完整目标，可在桥的恢复流程中按真实回读 reconcile。若部分落盘，先备份双端，逐个比较原持有者保留的目标、交易 ID、重复来源和废纸篓，人工修复到目标后核销。
- 只有确证没有任何外部写入且旧进程已彻底停止时，方可在冻结后通过「同步诊断」核实并解除，旧 UUID 永久失效。保留旧端队列和副本，重新核对后由另一台用全新 UUID 竞争。旧 settle 仅用于旧协议，不能跳过新协议的回读。无法确认就保持冻结。服务端无法撤销已送达外部的写指令，尤其是 guard 成功后插件已发起的操作；两插件与 WebDAV 没有跨库事务，不能保证物理意义上的恰好一次。
