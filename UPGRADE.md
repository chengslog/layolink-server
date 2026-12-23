# 绿联 NAS 升级与回退

> 本页记录历史部署，仅供旧版和回退参考。Go 单容器请使用[绿联网页安装与迁移](INSTALL.md)。

适用于 Linux amd64、Docker Compose v2。历史代理部署使用 compose.legacy.yaml 中的私有镜像，固定版本可把附件 compose.pinned.yaml 另存为 compose.yaml，二选一。首次运行前在 NAS 上执行 docker login ghcr.io -u 你的GitHub用户名，按提示输入有私有包读取权限的经典 PAT，仅需 read:packages。勿将凭据放到 Compose 或聊天中。绿联 GUI 和 SSH 的登录可能独立，请用同一方式拉取和启动。

## 已有服务先离线备份

暂停两台桌面和手机同步，完成未决写回并等原 WebDAV 追平。确认旧项目的实际名称、compose.yaml 所在目录及卷，以下命令均在原项目目录执行，沿用原项目名和 .env。GUI 创建的项目应显式指定原项目名，例如先设置 COMPOSE_PROJECT_NAME。若旧服务的 /data 使用绑定挂载或自定义卷，请保留原配置，不要用附件覆盖挂载。确认没有其他容器仍在写同一卷。

~~~sh
umask 077
backup="backup-$(date +%Y%m%d-%H%M%S)"
mkdir -m 700 "$backup" "$backup/data"
cp compose.yaml "$backup/"
docker inspect "$(docker compose ps -q sync)" --format '{{range .Mounts}}{{if eq .Destination "/data"}}{{.Name}} {{.Source}}{{end}}{{end}}' > "$backup/volume.txt"
docker image inspect "$(docker compose images -q sync)" --format '{{json .RepoDigests}}' > "$backup/images.txt"
docker compose stop
docker compose cp sync:/data/. "$backup/data/"
test -s "$backup/data/sync.db"
(cd "$backup/data" && sha256sum sync.db* > ../SHA256SUMS)
~~~

检查每步成功并保留加密离线副本。备份含用户资料，令牌文件转交后应清除，另行安全保管设备配置。禁止删除旧卷或执行 down -v。如备份失败，先用旧配置启动服务查明原因。

## 原项目内更新

保留原卷和端口，只替换镜像地址。若原项目通过 LAYOLINK_IMAGE 固定了旧摘要，先修改该变量，否则仍会启动旧版。首次安装也可直接在独立目录执行以下命令。

~~~sh
docker compose config --images
docker compose pull
docker compose up -d
docker compose ps
curl -f http://127.0.0.1:8787/health
docker inspect "$(docker compose ps -q sync)" --format '{{range .Mounts}}{{if eq .Destination "/data"}}{{.Name}} {{.Source}}{{end}}{{end}}'
~~~

比对更新前后的卷名和路径。若意外出现空库，请立即暂停，勿发起首批或覆盖桌面数据。默认监听 NAS 回环 8787，修改过地址或端口时相应调整。桌面桥需可信 HTTPS 反向代理，保留 Authorization，仅允许可信局域网，关闭请求正文和授权头日志。不要直接暴露到公网。

## 授权与初次接入

旧单 writer 模式可继续使用。先用原令牌检查客户端连接和卷内数据。两台 Windows 均须使用支持协议 2 的桥，服务端 /v1/capabilities 返回 writeback.protocol 为 2 后，再授权第二台。若旧笔记本已使用独立 editor，核对设备名后仅执行 docker compose exec -T sync node server.mjs role laptop writer，沿用其令牌。不要把手机升级为 writer。

全新安装才执行以下注册命令，每台一枚独立令牌。命令输出 /data 内的文件名，安全转交对应 .token，确认后清除容器内领取副本。不要共享、打印或上传密钥。

~~~sh
docker compose exec -T sync node server.mjs register home writer
docker compose exec -T sync node server.mjs register laptop writer
docker compose exec -T sync node server.mjs register phone editor
~~~

仅空库由一台资料完整的桌面初始化，其他设备等 WebDAV 就绪后逐台启用。若有未决写回，先查原设备的目标、实际交易 ID 和两插件回读，禁止直接重放。桌面离线但写入可能已开始时，先停旧进程，再按 [交接与恢复](HANDOFF.md) 处理。实体 NAS、TLS、手机和思源仍需实机验收。

## 回退

优先在新服务中将第二台角色改回 editor，恢复单 writer。若需回退旧二进制，保留新卷并单独备份新变更，停新服务。在新的隔离目录中使用备份的旧 Compose 和旧镜像摘要、新项目名及新空卷恢复，切勿直接把旧程序指向已升级的多 writer 数据库。以下仅适用于 Compose 默认命名卷。先检查旧 Compose 没有固定外部卷或绑定挂载。

~~~sh
(cd "$backup/data" && sha256sum -c ../SHA256SUMS)
docker compose stop
# 先为恢复项目指定备份记录中的旧 LAYOLINK_IMAGE，核对输出和独立卷名
docker compose -p layolink-restore -f "$backup/compose.yaml" config
docker compose -p layolink-restore -f "$backup/compose.yaml" create sync
docker compose -p layolink-restore -f "$backup/compose.yaml" cp -a "$backup/data/." sync:/data/
~~~

恢复前确认文件属主为容器 UID 1000。若备份在主机上变更了属主，由管理员将恢复副本的属主改回 1000:1000 并设置目录 0700、数据库 0600 后再 cp -a。检查备份时点之后的设备撤权，必要时先离线执行 recover 并重新注册。核对后在隔离环境中以相同恢复项目名和文件启动，人工合并备份时点后的修改，避免重复登记交易。
