# 同步客户端和恢复说明

> 本页记录历史部署，仅供旧版和回退参考。Go 单容器请使用[绿联网页安装与迁移](INSTALL.md)。

双机自动写回以 [HANDOFF.md](HANDOFF.md) 为准。下文手工 bridge/confirm 为旧版单 writer 路径，不能与双机模式混用。

## 设备、丢失和权限

没有默认密码或远程管理端点。仅能从 NAS 管理终端注册，使用每台设备独立的 256 位随机 bearer。以下每条注册只输出随机令牌文件的文件名，文件位于 /data，数据库仅存 SHA-256。

~~~sh
docker compose exec -T sync node server.mjs register home writer
docker compose exec -T sync node server.mjs register laptop writer
docker compose exec -T sync node server.mjs register phone editor
~~~

仅 writer 允许领取桌面写回任务，多个独立 writer 通过两阶段协议竞争。editor 可同步读写，reader 只读。设备名不可复用。通过私密通道交付每个文件，下面的 TOKEN_NAME 仅为上一步输出的文件名。请勿将内容粘贴到日志、聊天或命令参数中。

~~~sh
umask 077
docker compose cp "sync:/data/$TOKEN_NAME" ./device.token
chmod 600 ./device.token
# 安全转交并验证后清除容器内待领取的令牌副本
docker compose exec -T sync rm "/data/$TOKEN_NAME"
# 仅设备丢失时执行撤销，例如 docker compose exec -T sync node server.mjs revoke laptop
~~~

撤销立即阻断后续请求，已下载的本地副本无法远程抹除。丢失时同时停用对应的中转、移除云端授权并按需要更换配对密钥，使用新设备名重新注册、全量初始化。若 writer 丢失，先撤销，再人工核查未完成的写回，才可交接。原插件本身不受本服务的授权控制，不要在另一台 Windows 手工重复导入同一批。

## 客户端操作

使用 Node.js 24.22 或更新的 24.x。在私有工作目录保存每设备独立 STATE，一个文件只允许一个客户端进程操作。TOKEN_FILE 指向该设备令牌文件。CX_KEY_FILE 指向 29 版已有的 64 位十六进制配对密钥文件，仅文件转换需要。两种密钥分开保管。示例路径均需换成本机私有路径。

~~~sh
export SERVER=http://127.0.0.1:8787
export TOKEN_FILE=/private/device.token STATE=/private/client.json CX_KEY_FILE=/private/pair.key
node client.mjs init
# 仅空库首次执行，在指定 writer 上保留这份最初基线
node client.mjs seed /private/desktop.cx
node client.mjs flush
node client.mjs pull
node client.mjs export /private/for-phone.cx
~~~

其他设备在建库后各自 init。export 输出桌面方向 CX1，可在手机预览。手机导出后，在仍保存对应版本的客户端上先排队再拉取。需要保留发送时的基线，手机尚未回传期间不要覆盖该状态。

~~~sh
node client.mjs phone /private/phone.cx
node client.mjs flush
node client.mjs pull
node client.mjs export /private/receipt.cx
~~~

手机回读 receipt.cx 时 received 对应成功入库的 transfer，代表服务端已保存，桌面插件回读另行确认。沿用单个待确认手机批次机制，一次只允许一个旧版手机在途，避免后续手机回执覆盖前次。旧协议的 seq 与服务端 rev 不同，在同一 profile 内保持服务端单调递增。不要再让原桌面 WebDAV 交换和新服务并行给同一手机签发快照。

桌面修改可从已核对基线生成差分。新电脑先用 anchor 核对其独立导出与当前本地 view 一致。必须同 profile、同 ID 和顺序。电脑各有不同 profile 时不能强行混用，需先在测试环境重新配对或开发原生接入。两次导出之间保留旧 view。若基线不符，停止并人工合并。

~~~sh
node client.mjs anchor /private/before.cx
node client.mjs desktop /private/before.cx /private/after.cx
node client.mjs flush
node client.mjs pull
~~~

仅在旧式单 writer 模式下用已保留的基线生成手机方向回写包。首次用 seed 时的原文件，后续用最近一次核对的基线。不要把临时新导出直接冒充旧基线。

~~~sh
node client.mjs pull
node client.mjs bridge /private/desktop.cx /private/for-bridge.cx
# 在原插件预览，复核并确认，两个插件回读成功后才能执行下一行
node client.mjs confirm
# 再从插件导出新的桌面包，未 pull 前与刚写回的版本核对
node client.mjs anchor /private/readback.cx
~~~

若进程在领取后中断，不会自动再次签发。核查本地 STATE.claim、回写包、桌面废纸篓和交易 ID。已写入且核对成功再 confirm。若设备丢失或包未落盘，管理端核对后可执行 node server.mjs settle REV 封存该次授权，后续新版本再合并。旧授权不会重新打开。保留原 STATE 备查，另建状态 init、核对后再 anchor。两个插件之间没有共享事务，不能保证外部写入恰好一次。

## 接口与冲突处理

GET /health 返回 ok。其余均为 POST /v1/方法名，Content-Type 严格使用 application/json，Authorization 使用 Bearer 加空格及设备令牌。无请求日志，失败返回 error 代码。所有设备共享一个资料集，隔离不同用户请部署独立实例。

|方法|请求|响应或规则|
|---|---|---|
|init|空对象|view、rev、cursor、next、epoch、device。空库 view 为 null。view.packet 为桌面包，versions 按 JSON.stringify([kind,id]) 索引，包括墓碑|
|pull|cursor、可选 limit 1–100|events、more、rev、cursor、next。逐个用 exchange.mjs 的 replay 重放，数据和游标一起落盘。客户端持久化游标，服务端校验设备、代际和范围|
|push|id、n、epoch 和 seed 或 profile、changes、可选 orders、receipt|返回 rev、retry。首次 seed 必须是完整桌面包，id 等于 transfer。n 从 next 起连续递增。成功的整批只占一个 rev|
|claim|rev、唯一 request|旧式单 writer 可领取当前版本，首次 granted，同请求重试 inspect，已结案 done|
|confirm|同一 rev 和 request|外部回读后标记 done，可重试|

原生客户端可将如下虚构变更保存为本地文件，用 node client.mjs queue 文件名 排队，再 flush、pull。替换 profile、ID 和 base。客户端自动补 n 和 epoch。value 为完整行，编辑时须从原行复制并保留扩展，null 表示删除。创建 base=0，首版为 1，后续每次加一。数组顺序与行内 order 分开处理，原生新增默认追加，显式重排通过 orders 的集合名或 companyOrder 传 before、after 两个 ID 数组，旧顺序必须匹配。

~~~json
{"id":"demo-op-1","profile":"sandbox","changes":[{"kind":"tasks","id":"demo-1","base":0,"value":{"id":"demo-1","title":"虚构任务","status":"todo","order":1}}]}
~~~

- 401 检查令牌，403 检查角色。410 表示游标或服务器代际失效，保留队列并用新状态 init，逐项核对后换新操作 ID 重新提交。不要将旧队列直接改代际。
- 409 sequence 先补缺失的 n。网络中断保留原请求完整重试，包括字段次序。相同设备、id 和相同 JSON 序列化内容返回历史 rev，内容变化或另一设备复用返回 id_reused。独立交易必须有稳定唯一 ID，不用金额日期判断重复。
- 409 conflict 或 order_conflict 保留队首，pull 最新 view，逐项人工比较原始行、待提交行及当前行。合并后以最新 base 和新 id 准备替换文件，执行 node client.mjs resolve 合并文件 原操作ID，再 flush。若选用服务器版本，可提交带新 id、profile、空 changes 和 discard 为 true 的批次占用原序号，不改手机回执。旧队列后续操作也需重新核对。422 关联或格式错误同样整批回滚。
- 删除后同 ID 不得重建，恢复业务内容使用新 ID 并同时修复关联。重复任务由客户端生成，完成原任务与添加下一期应同批提交。recurrenceSourceId 永久唯一，即使子项后来删除也拒绝再次生成。服务端不会自动安排日历或推算下一期。
- 事务使用 SQLite WAL、FULL 同步，保存当前全量视图和追加事件。暂不清理历史，定期检查磁盘。小型个人资料库适用，单请求上限 36 MiB，快照及每个 CX1 明文上限 32 MiB。旧版手机包包括两份快照，需留余量。

## 外出中转，默认关闭

不设置 RELAY_DIR、不运行中转命令时完全走局域网。为每台设备建立专用空目录，远端和 NAS 各自设置 RELAY_DIR，NAS 为该设备配置同一份 TOKEN_FILE，指向本地服务。只在专用目录存放随机文件名的 up.cx 与 down.cx。每个设备令牌经 HKDF 派生独立中转密钥，复用 CX1 的 AES-256-GCM、12 字节 nonce 和方向认证，方向为 layolink-request-v1 / layolink-response-v1，不能当旧手机文件打开。

1. 外出端先在局域网 init，离线登记后 queue 或 phone，再运行 node client.mjs relay。拉取则用 relay-pull，每次一批。
2. 目录可经独立的 Google Drive 同步文件夹传送，或使用可选 drive.mjs。后者调用预装、预授权的 rclone Google Drive remote。两端设置 DRIVE_REMOTE 为专用路径，例如 gdrive:LayoLink/deviceA。外出端运行 node drive.mjs send，NAS 运行 node drive.mjs inbox。只增量复制匹配方向的文件，不删除远端文件。
3. NAS 运行 node client.mjs pump，使用相同 API 写入，随后 node drive.mjs reply。外出端 node drive.mjs fetch，再 node client.mjs receive。若提示 more，继续 relay-pull 流程。使用同步文件夹时略过 drive.mjs。可将 NAS 步骤放在独立定时任务，NAS 上需有 Node 24 或独立容器执行，基础服务镜像不带 rclone。
4. 离线或缺前序时保留原文件重试 pump。发生冲突按上节处理。若响应丢失，核对 STATE.pending 后用 node client.mjs forget-request 请求ID 清除本地等待并重发原批次，操作 ID 不变。相同变更也能同时走 LAN flush。只在确认后人工清理两端对应文件。令牌撤销后历史密文仍可用旧令牌解密。

已验证目录模拟和 rclone 命令构造。未连接 Google，未测试 OAuth、真实文件延迟或云端限额。无内置 Google 登录或后台常驻任务。

## 备份、恢复与升级

使用在线 SQLite VACUUM INTO 创建一致副本。每次使用新文件名，单独加密保存到另一块受控磁盘，不复制活动数据库主文件替代备份。备份不含客户端令牌文件、配对密钥和未提交队列。

~~~sh
umask 077
docker compose exec -T sync node server.mjs backup /data/checkpoint.db
docker compose cp sync:/data/checkpoint.db ./checkpoint.db
chmod 600 checkpoint.db
sha256sum checkpoint.db > checkpoint.sha256
sha256sum -c checkpoint.sha256
docker compose exec -T sync rm /data/checkpoint.db
~~~

恢复时停旧服务、保留旧卷。使用新的、从未启动过的项目名和空卷，以下 restore01 仅为示例。recover 检查完整性、轮换游标代际并撤销所有旧设备。离线比较备份时间以后未覆盖的修改，特别是已在桌面落地的交易，再重新注册、init。不能从已丢失的磁盘恢复未备份的数据。

~~~sh
docker compose stop
sha256sum -c checkpoint.sha256
docker compose -p restore01 pull
docker compose -p restore01 run --rm -T sync sh -ec 'umask 077; test ! -e /data/sync.db; cat > /data/sync.db; node server.mjs recover' < checkpoint.db
docker compose -p restore01 up -d
~~~

恢复后所有命令沿用 -p restore01。常规升级先备份，再在原目录执行 docker compose pull 和 docker compose up -d；失败保留卷，用旧镜像或新项目恢复。健康检查只表明 SQLite 可读，定期演练恢复。

## 29 版兼容范围

Things 2.0.0 为 tasks、projects、areas、tags，清单使用 parentId，分组保留 headings、headingId、groupOrder，标签保留平级数组。投资手记 0.1.162 为 stocks、plans、entries、articles，保留 stockId、交易字段和 companyOrder。使用公开交换视图，不读取原始插件库。手机提醒、账户、插件配置、行情刷新、私人笔记和 AI 不在同步范围内。

适配器校验格式、版本、基本关联、父链、公司顺序和部分业务约束。保留原始整包扩展，差分只更新八类公开行和顺序，其他附加内容沿用初始化包。未知行字段在类型化客户端省略时尽量沿用，嵌套数组按 id 匹配；同名已知字段、无 ID 的嵌套结构和超出 JS 安全整数的数值不保证无损。原 Bridge 和 Swift 的白名单可能忽略或拒绝扩展。不要发送插件原始对象、账号或凭据。手机和桌面差分沿用历史标的限制，不能用它删除或编辑隐藏标的。未实现 Swift 全套持仓、日期、行情及草稿校验。真实插件会规范时间戳、默认字段和部分排序，anchor 只忽略已知默认值与部分时间戳，核对失败须人工复核。服务端不会替原应用处理外部插件事务。
