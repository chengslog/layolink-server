# 叠应 LayoLink Server

**绿联直连 HTTPS**　使用 [DNS-01 自动申请、续签与回滚说明](HTTPS.md) 和独立的 [compose.https.yaml](compose.https.yaml)。下方原部署方式仍适用于已有反向代理。

**已有卷升级** 请先看[绿联升级及回退](UPGRADE.md)和[双桌面交接](HANDOFF.md)。协议 2 需配套桌面桥，旧版 272f2e9 只允许一个 writer。

面向绿联 DXP4800 的单户同步服务，使用 Linux amd64 和独立 SQLite 卷。NAS 在线时无需保持电脑开机。原思源仓库、WebDAV 和插件目录均无需挂载。

**接入范围**　支持协议 2 的桌面桥可自动竞争写回，两台 Windows 使用独立的 writer，手机只用 editor。旧版应用可继续在单 writer 配置下手工交换 CX1 文件。设备令牌、CX1 配对密钥和 GitHub 拉取凭据各自独立。

## 在绿联启动

1. 在绿联 Docker 的项目中创建固定名称的项目，粘贴 [compose.yaml](compose.yaml) 全文。也可将这一个文件保存为独立目录下的 compose.yaml，在同目录通过 SSH 运行以下命令。无需克隆仓库或构建镜像。
2. 在 NAS 的镜像仓库设置中登录 ghcr.io，使用有权读取该私有包的 GitHub 用户名和仅需 `read:packages` 的经典 PAT。也可用下列命令交互登录，在密码提示处输入 PAT。不要将凭据写进 Compose、命令行参数、截图或日志。若 GUI 与 SSH 不共享登录状态，请用同一种方式完成拉取和启动。参见 [GitHub 容器仓库认证](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry)。

~~~sh
docker login ghcr.io -u 你的GitHub用户名
docker compose pull
docker compose up -d
docker compose ps
curl -f http://127.0.0.1:8787/health
~~~

启用 NAS 上 Docker 的开机启动。容器使用 UID 1000，根文件系统只读，重启策略 unless-stopped，数据保留在项目卷 sync_data 的 /data。不要执行 down -v、删除卷或随意更改项目名。默认仅 NAS 回环端口 8787，建议通过 NAS 的 HTTPS 反向代理开放给可信局域网，保留 Authorization，限制请求体为 36 MiB，关闭授权头和正文日志。需要直连时把 BIND_IP 设为 NAS 内网 IPv4，HOST_PORT 可改端口。HTTP 会明文传输数据与令牌，禁止公网转发。

## 首次配对

没有默认密码。在 NAS 为两台可信桌面分别注册 writer，为手机注册 editor。每条命令输出一个文件名，不会输出令牌。

~~~sh
docker compose exec -T sync node server.mjs register home writer
docker compose exec -T sync node server.mjs register laptop writer
docker compose exec -T sync node server.mjs register phone editor
~~~

通过安全通道逐一取出容器 /data 下对应的 .token，交付后清除容器内该副本。数据库只保存摘要。客户端使用 Node 24、独立状态文件和自己的 TOKEN_FILE。新建 CX1 配对时在原桌面插件生成配对密钥，由用户通过安全通道配给手机和本地适配器。已配对则沿用原密钥，勿上传到服务器。仅空库首次由一台 writer 初始化已核对的资料，其他设备随后初始化。详见[客户端操作、设备撤销和恢复](OPERATIONS.md)。

## 离线备份、更新和回滚

在同一项目目录执行。离线备份先停止容器，冷拷贝整个数据目录以保留 SQLite 日志。放在受保护的加密磁盘上，勿上传到仓库。备份前清理已交付的令牌文件。另行保管客户端状态和配对密钥。

~~~sh
umask 077
backup="backup-$(date +%Y%m%d-%H%M%S)"
mkdir -m 700 "$backup"
docker image inspect "$(docker compose images -q sync)" --format '{{json .RepoDigests}}' > "$backup/images.txt"
docker compose stop
docker compose cp sync:/data/. "$backup/"
docker compose start
~~~

更新时先备份，再运行 docker compose pull 和 docker compose up -d，检查健康状态。要固定版本或回滚，在项目环境中将 LAYOLINK_IMAGE 设为上一次记录的完整 ghcr.io/chengslog/layolink-server@sha256:… 地址，再拉取并启动。保留原卷，跨库格式升级时先在独立空卷恢复匹配的备份，切勿覆盖运行中的数据库。在线备份和恢复命令见 [OPERATIONS.md](OPERATIONS.md)。

## 自动发布

main 推送或手动运行 [Private server image](.github/workflows/publish.yml) 后执行独立测试、构建和临时卷重建验收。发布私有 sha-完整提交号 标签，再按摘要拉取复测，成功后更新 latest。需要离线包可在手动触发时选 offline，三天内下载私有制品，解压并运行 sha256sum -c SHA256SUMS 和 docker load -i layolink-server.tar.gz，再用 docker compose up -d --pull never 启动。请妥善保管离线包。

源码自测使用 node --test test.mjs。仅依赖 Node 24 内置模块。容器只复制 server.mjs、exchange.mjs 和 handoff.mjs，测试客户端与可选中转在容器外运行。
