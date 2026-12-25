# 三端同步 v1（iOS editor、Windows writer）

沿用配对库的 HTTPS 地址，POST，Content-Type 精确为 `application/json`，Authorization 为 `Bearer <本机令牌>`。一库一个 store，设备 ID 取自认证。reader 保持原只读能力，无下列两个接口权限。editor 无桌面写回权限。

1. 首次 `/v1/init` 发 `{}`，保存已有响应中的 device、epoch、rev、cursor 和 view。重连或回前台先用已落盘 cursor 发 `/v1/pull` 如 `{"cursor":"C"}`，按序应用 events，原子保存数据和新 cursor、rev，直到 more=false。保留未发队列，沿用已有 push 去重和冲突处理。
2. `/v1/watch` 发 `{"epoch":"E","rev":12}`，返回 `{"rev":13}`。落后立即返回，相等最长等待 18 秒，超时返回相同 rev。前台单路循环，客户端超时建议 30 秒。变化后从本地 cursor 拉取，不能直接推进进度。进入后台取消等待。
3. `/v1/receipts` 发 `{"epoch":"E"}` 只查摘要。写入只发 `{"epoch":"E","verified":13,"cursor":"C13"}`，不传设备 ID。仅在本机持久化且读回核对成功后报告当前正整数库头，使用同版本本机 init/pull 游标，重复提交幂等。writer 还须满足原桌面写回检查点。editor 确认仅代表手机本地副本。两种请求均返回如下结构。

```json
{"rev":13,"devices":[{"id":"PC1","role":"writer","presence":"online","verified":13},{"id":"PC2","role":"writer","presence":"offline","verified":null},{"id":"Phone","role":"editor","presence":"online","verified":12}]}
```

仅同库未撤销设备（可能含 reader）。presence 为 online（90 秒内有成功请求）、offline 或 unseen（服务启动后未见）。verified 是本机自报的最后确认版本，null 为未确认，小于 rev 为滞后，等于正数 rev 才已确认当前版本。在线、全局写回、拉取均不能代替确认。回执变化不推进 rev，长轮询超时或打开状态页时也刷新摘要。

错误体如 `{"error":"checkpoint_changed"}`。409 checkpoint_changed 重新拉取核对，410 reset_required（含 watch 版本领先）保留离线修改并重新初始化核对库身份，401 停止同步检查配对。旧服 editor 返回 403 或接口 404 时停用对应扩展，定时 pull，摘要不可用显示未知，不提权。400/422 invalid 检查参数，watch、receipts 超过 2048 字节返回 413。503、超时或断网指数退避加抖动，恢复后先 pull。E、C 等均为占位符。

## 投资手记文章与待办备注图片

沿用设备 Bearer 和 JSON POST。先同步文章或待办，再传图。只认当前库文章 `body`、`note` 或待办 `notes` 中的 Markdown 图片引用，普通链接、代码、HTML 和单独的 `localImages` 列表均不授权。请求 `path` 必须为 `assets/` 下的规范相对路径（支持 `assets/siyuan-things/...` 及合法思源 `assets/...` 相对路径），不能含空段、点段、反斜杠、空格、百分号、查询或片段；正文/笔记/备注里以 `/assets/` 开头的 Markdown 图片目标在核对引用时会规范为 `assets/...`。

- `/v1/article-asset` 接收 `{"epoch":"E","articleId":"a","path":"assets/a.png"}`；`/v1/task-asset` 接收 `{"epoch":"E","taskId":"t","path":"assets/siyuan-things/a.png"}`。reader、editor、writer 均可下载，200 直接返回原图与对应 `Content-Type`（附 `Cache-Control: private, no-store`、`X-Content-Type-Options: nosniff`）。记录、引用或图片缺失返回 404。
- `/v1/article-asset/upload` 与 `/v1/task-asset/upload` 在上面三个字段之外增加 `dataBase64`，使用标准带填充 Base64，无前缀、无换行。仅 editor、writer 可写。JPEG、PNG、GIF、WebP 的扩展名与容器魔数须一致，每张原图最多 8 MiB。成功返回 200 `{"ok":true}`，超限返回 413，参数错误返回 422。

同记录同路径换图时，上传可带 `previousSha256`，值为本机上次确认的原图字节的 SHA-256（64 位小写十六进制）。无旧图时可直接写入，内容相同时重试仍返回 200。内容不同时，仅当该值与库内旧图匹配才原子替换。缺少该值或不匹配返回 409 `asset_conflict`，客户端应保留冲突并核对图片，不能自动拿最新摘要覆盖。

图片分别按 `(article, path)` 与 `(task, path)` 存入同步库（`article_assets`、`task_assets`），随加密快照备份，计入现有 4 GiB 快照限制。编辑移除引用或删除记录会同步删除对应图片。恢复不含部分或全部图片表的旧快照时清空缺失表并兼容恢复，缺失图片需重新上传。图片操作不改正文、rev 或设备序号，不唤醒 watch。

## 隔离联调

在本目录执行 `go test -c -o adapter.exe .`（macOS 可改名 adapter）。仅测试进程设 `GO_PROTOCOL_ADAPTER=yes` 和 `DATA_DIR` 指向新建空临时目录，分别运行 `adapter.exe register PC1 writer`、`adapter.exe register PC2 writer`、`adapter.exe register Phone editor`。stdout 仅为目录内令牌文件名，客户端从文件安全读取，不打印或提交。无参数启动同一 adapter，按 ready 行端口仅访问 http://127.0.0.1（同主机模拟器，禁止用于生产）。先用桌面测试夹具初始化空库。可直接运行 `node --test --test-name-pattern="mobile receipts|authenticated wake|per-device reports" test.mjs` 自动创建、填充并清理独立临时库。手动测试结束停止 adapter 并清理测试目录。
