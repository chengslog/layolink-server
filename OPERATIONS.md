# 同步协议与可选的文件客户端

管理与部署请看[绿联单容器说明](INSTALL.md)。下方的 Node 24 命令仅供可选的本地文件客户端，在受信的电脑上使用。绿联 Docker 项目只需 Go 单容器。

## 设备、丢失和权限

在「同步 → 设备管理」中为两台支持协议 2 的桌面桥分别建立独立 writer，为手机建立 editor。只读设备使用 reader。令牌仅显示一次，数据库保留摘要。私下交付，勿截图、写日志或放入命令参数中。设备名不能复用。

撤销立即阻断后续请求，已下载的本地副本无法远程抹除。丢失时同时停用对应的中转、移除云端授权并按需要更换配对密钥，使用新设备名重新注册、全量初始化。若 writer 丢失，先撤销，再人工核查未完成的写回，才可交接。原插件本身不受本服务的授权控制，不要在另一台 Windows 手工重复导入同一批。

## 客户端操作

使用 Node.js 24.22 或更新的 24.x。在私有工作目录保存每设备独立 STATE，一个文件只允许一个客户端进程操作。TOKEN_FILE 指向该设备令牌文件。CX_KEY_FILE 指向 29 版已有的 64 位十六进制配对密钥文件，仅文件转换需要。两种密钥分开保管。示例路径均需换成本机私有路径。

~~~sh
export SERVER=https://sync.layolink.com:18443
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

若进程在领取后中断，不会自动再次签发。核查本地 STATE.claim、回写包、桌面废纸篓和交易 ID。已写入且核对成功再 confirm。设备丢失请在网页撤销并冻结未决写回，核实原设备落盘结果后，按[双桌面交接](HANDOFF.md)处理。旧授权不会重新打开。保留原 STATE 备查，另建状态 init、核对后再 anchor。两个插件之间没有共享事务，不能保证外部写入恰好一次。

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

## 备份、恢复与升级

使用管理后台「系统 → 加密备份」导出带独立口令的加密快照，或为原服务追加 `./backups:/backups` 后启用每日备份。定时任务只复制并校验同步数据库。保留运行中的两个命名卷，另行安全保存口令和配置。正常迁移保留设备令牌和写回进度，灾难恢复会更换代际并撤销所有设备，详见[升级与回退](INSTALL.md)。

## 29 版兼容范围

Things 2.0.0 为 tasks、projects、areas、tags，清单使用 parentId，分组保留 headings、headingId、groupOrder，标签保留平级数组。投资手记 0.1.162 为 stocks、plans、entries、articles，保留 stockId、交易字段和 companyOrder。使用公开交换视图，不读取原始插件库。手机提醒、账户、插件配置、行情刷新、私人笔记和 AI 不在同步范围内。

适配器校验格式、版本、基本关联、父链、公司顺序和部分业务约束。保留原始整包扩展，差分只更新八类公开行和顺序，其他附加内容沿用初始化包。未知行字段在类型化客户端省略时尽量沿用，嵌套数组按 id 匹配；同名已知字段、无 ID 的嵌套结构和超出 JS 安全整数的数值不保证无损。原 Bridge 和 Swift 的白名单可能忽略或拒绝扩展。不要发送插件原始对象、账号或凭据。手机和桌面差分沿用历史标的限制，不能用它删除或编辑隐藏标的。未实现 Swift 全套持仓、日期、行情及草稿校验。真实插件会规范时间戳、默认字段和部分排序，anchor 只忽略已知默认值与部分时间戳，核对失败须人工复核。服务端不会替原应用处理外部插件事务。
