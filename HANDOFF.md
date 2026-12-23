# 叠应同步服务双桌面交接协议 2

> 协议 2 同样适用于 Go 版。下文的服务端命令仅适用于历史镜像。Go 单容器请使用[绿联网页安装与迁移](INSTALL.md)。

每台受信 Windows 桌面使用独立 writer 令牌，手机只用 editor。原思源 WebDAV 仍负责两台 Windows 间的插件副本同步，不挂载思源库。需配套实现协议 2 的桌面桥。旧版单 writer 和本仓库手工文件客户端可以在单机模式继续用，不能作为双机桥。初次切换先核对同一工作区、两个插件和原同步均已就绪，核对未传队列、归档、废纸篓及历史交易 ID。仅一台有完整资料的电脑可明确初始化空库。

## 本地源码和隔离验收

Node 24，运行模块为 server.mjs、exchange.mjs、handoff.mjs，无 npm 依赖。仅用空临时目录，默认地址为 127.0.0.1:8787。目录内的 .token 文件只可私下转交，交付后清除副本。以下为 Linux shell 示例，切勿在正式数据目录执行测试。

~~~sh
export DATA_DIR="$(mktemp -d)"
node server.mjs register home writer
node server.mjs register laptop writer
node server.mjs register phone editor
node server.mjs serve
~~~

独立源码包解压后可用下面的命令测试。若从 Git 根运行，先用 git archive 272f2e91099f6a59e8c0a26ba9e6ef38bd711ab3 导出旧版 server.mjs 和 exchange.mjs 至 legacy 目录。省略 LEGACY_SERVER 和 REAL_LEASE 则跳过旧程序建库和真实等待测试。

~~~sh
LEGACY_SERVER="$PWD/legacy/server.mjs" REAL_LEASE=1 node --test test.mjs
docker compose -f compose.local.yaml build
LAYOLINK_IMAGE=layolink-server:handoff-local bash ci/check-image.sh
docker compose -f compose.local.yaml -p layolink-lab up -d --no-build --pull never
docker compose -f compose.local.yaml -p layolink-lab ps
~~~

compose.local.yaml 仅使用本地构建标签，不会尝试拉取旧服务镜像。ci/check-image.sh 针对隔离的临时项目建库、强杀重建并删除其临时卷，不接触正式项目。验收实例默认只绑定回环地址。正式桌面桥要求 HTTPS，使用可信证书和内网反向代理，转发 Authorization，不记录令牌或请求正文。服务端请求上限 36 MiB，附带完整回读视图时须计入总大小。数据库、备份和密钥目录须限制访问。

## 旧卷升级和回退

1. 两端暂停自动同步，等待原 WebDAV 完成。先处理旧未决写入并备份桌面数据。停旧容器，离线备份整个 /data，保留 WAL、旧镜像摘要、项目名、卷名及旧 Compose。绝不执行 down -v。参见 [升级操作](UPGRADE.md)。
2. 保持项目名和 sync_data 卷名不变，单实例启动。启动时迁移 SQLite，删除旧的单 writer 索引，增加单未决写回唯一索引、预约和请求记录。旧设备、令牌摘要、游标代际、操作幂等和删除记录保留。首次读公共基线时从已结案的旧 claims 恢复，若此前曾用 settle 跳过实际写回，必须人工检查该批次和两个本地库。旧库没有足够信息区分这种情况。
3. 先以单 writer 核验。旧版 claim 首次 granted，重试 inspect，旧 confirm 仍可使用。核对两台设备均已升级再给第二台授权。旧笔记本有独立 editor 时可在 NAS 管理端执行 node server.mjs role laptop writer，保留原令牌和序号。不清楚令牌归属时撤销并重新注册新设备名。不能共用手机或主机令牌。多 writer 时拒绝新旧式 claim，已有未决旧领取仍能由原持有者核实并结束。role 不允许变更未决持有者，revoke 会令其待核实写入冻结。
4. 退回单 writer 时先停两端并完成核对，在新服务上执行 node server.mjs role laptop editor，确认只有一台 writer，再切换客户端。若必须回到旧二进制，恢复升级前备份到新卷，不能将旧程序直接指向已升级的双 writer 库。保留升级后卷供差异核对，尤其是已落盘交易。恢复时需重新核对设备撤销清单，必要时先隔离网络并 recover 后重新注册。

## HTTP 契约

除 GET /health 外均为 POST /v1/方法名，JSON 对象，Content-Type 为 application/json，Authorization 为 Bearer 加空格及本设备令牌。校验和状态变化都在 SQLite BEGIN IMMEDIATE 内完成。身份来自数据库，客户端传 role 不生效。能力查询和 init 对已认证设备开放，领取类接口仅 writer。角色和恢复管理仅限本机 CLI。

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
- 持有者丢失、挂起或状态不明时先停止旧进程及原同步，确保不会有外部写操作继续。核对 writeback.pending 的 rev、request 后执行 node server.mjs freeze REV REQUEST，丢失设备还需 revoke 设备名。若另一台已通过 WebDAV 收到完整目标，可在桥的恢复流程中按真实回读 reconcile。若部分落盘，先备份双端，逐个比较原持有者保留的目标、交易 ID、重复来源和废纸篓，人工修复到目标后核销。
- 只有确证没有任何外部写入且旧进程已彻底停止时，方可在冻结后执行 node server.mjs abandon REV REQUEST，旧 UUID 永久失效。保留旧端队列和副本，重新核对后由另一台用全新 UUID 竞争。旧 settle 仅用于旧协议，不能跳过新协议的回读。无法确认就保持冻结。服务端无法撤销已送达外部的写指令，尤其是 guard 成功后插件已发起的操作；两插件与 WebDAV 没有跨库事务，不能保证物理意义上的恰好一次。
