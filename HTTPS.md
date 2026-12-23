# 绿联 DXP4800 · LayoLink 直连 HTTPS

> 本页记录历史部署，仅供旧版和回退参考。Go 单容器请使用[绿联网页安装与迁移](INSTALL.md)。

GitHub Actions 的 layolink-https-提交号 附件适用于 Linux amd64、Docker Compose v2。解压后只有一个 compose.yaml，sync 和 issuer 均按私有 GHCR 镜像摘要固定，无需本地构建。REVISION 记录提交号。无需 Lucky、Cloudflare 或额外定时任务。仓库源码中的 compose.https.yaml 仅用于自行构建，compose.legacy.yaml 和 compose.local.yaml 继续供旧代理使用，不能与 HTTPS 配置合并。

## 首次配置

1. 保留绿联 DDNS 对 sync.layolink.com 的 AAAA 更新，核实指向 NAS 当前可路由 IPv6。示例要求 layolink.com 的权威解析在阿里云公共云，_acme-challenge.sync 没有 CNAME 或 NS 委派。检查时间同步和 CAA。放行出站 DNS、HTTPS。入站只按需放行到 NAS 的 IPv6 TCP 18443，尽量限制来源。不开放 80、443、8787 或容器网络。签发不依赖入站连通性。
2. 新建专用 RAM 用户，只启用 API 访问。用主账号数字 ID 替换 ACCOUNT_ID，把域名改成实际托管区，绑定以下自定义策略。无需查询、更新记录或全局管理权限。阿里云授权最细到托管域，密钥泄露仍可能影响该域其他记录。参阅[操作资源表](https://help.aliyun.com/zh/dns/api-alidns-2015-01-09-ram)及[域级授权](https://help.aliyun.com/zh/dns/alibaba-cloud-dns-custom-permission-policy-reference-dns)。

~~~json
{
  "Version": "1",
  "Statement": [{
    "Effect": "Allow",
    "Action": ["alidns:AddDomainRecord", "alidns:DeleteDomainRecord"],
    "Resource": "acs:alidns:*:ACCOUNT_ID:domain/layolink.com"
  }]
}
~~~

3. 将 ZIP 完整解压至 NAS 私有、非共享目录，先执行 sha256sum -c SHA256SUMS 核对内容。通过 SSH 进入该目录。已有项目先读下文升级步骤。新项目可按以下命令操作，后续固定项目名。用可信编辑器建立 secrets/alidns，两行纯文本，第一行 AccessKey ID，第二行 AccessKey Secret，无字段名、引号或 BOM。不要粘贴到命令、环境变量、日志或聊天。只允许管理员及受信任的 UID 1000 访问，核查绿联 ACL。Compose 文件型 secret 在 Linux 上沿用宿主权限。

~~~sh
umask 077
mkdir -m 700 secrets
vi secrets/alidns
chmod 400 secrets/alidns
sudo chown 1000:1000 secrets/alidns
vi .env
~~~

.env 示例。阅读并接受 [Let's Encrypt 当前协议](https://letsencrypt.org/repository/) 后才设置 yes，启动即会请求正式证书，域名会公开到证书透明度日志。填写小写域名，不含协议、端口和末尾点。

~~~ini
COMPOSE_PROJECT_NAME=layolink
TLS_DOMAIN=sync.layolink.com
ALIDNS_ZONE=layolink.com
ACCEPT_LE_TOS=yes
HTTPS_IPV6=::
HTTPS_PORT=18443
DNS_WAIT=180
~~~

4. 在附件目录通过 SSH 登录 ghcr.io，使用有该私有包读取权限的 GitHub 用户名及仅授予 read:packages 的经典 PAT，在密码提示中输入。避免将 PAT 放在命令行、.env、Compose 或截图里。保护 NAS 的 Docker 凭据文件，优先使用凭据管理器。绿联 GUI 与 SSH 登录状态可能独立，请固定使用同一种方式操作。使用 GUI 时选择解压目录创建单个项目，确保支持 secrets、.env 和 IPv6 映射。

~~~sh
docker compose config --quiet
docker login ghcr.io -u 你的GitHub用户名
docker compose pull
docker compose up -d
docker compose ps
docker compose logs --tail 30 issuer sync
docker compose exec -T sync node tls.mjs probe
curl -6 -fsS https://sync.layolink.com:18443/health
~~~

默认在所有 IPv6 地址发布 TCP 18443。可将 HTTPS_IPV6 改为 NAS 固定 IPv6（不带方括号），或改 HTTPS_PORT。依赖 Docker 支持 IPv6 主机到 IPv4 bridge 的端口转发，检查 userland-proxy、NAS 和路由器防火墙。若不支持先修复 Docker 网络。禁止改为公开 HTTP 或关闭证书校验。首次等待 TXT 传播及签发，看到 HTTPS ready 后探针应返回 0，外部 IPv6 客户端应得到 {"ok":true}。检查 docker compose ps 无 8787 发布。curl 不加 -k。开启 Docker 随 NAS 启动。

5. 没有默认密码。新库在 NAS 上执行以下命令。命令仅返回文件名。通过安全通道将 /data 中对应 .token 分别交给设备，再移除容器内已交付的副本。客户端地址统一使用 https://sync.layolink.com:18443 。仅由一台可信桌面先初始化空库。已有库沿用原设备和凭据。详见 OPERATIONS.md 和 HANDOFF.md。

~~~sh
docker compose exec -T sync node server.mjs register home writer
docker compose exec -T sync node server.mjs register laptop writer
docker compose exec -T sync node server.mjs register phone editor
~~~

## 自动续签和排障

Certbot 项目的 acme 库通过 DNS-01 申请单域名证书，阿里云官方 SDK 只添加 _acme-challenge.sync 的 TXT（TTL 600），仅按本次新增返回的 RecordId 删除。不列举、覆盖或批量清理同名记录。若传播慢，延长 DNS_WAIT（30–1800 秒）。每约 12 小时检查，剩余有效期不超过总寿命三分之一时换新私钥并续签。失败从 15 分钟开始加倍退避，上限 6 小时。不要反复重启消耗签发限额。检查系统时间、密钥文件两行及权限、RAM 授权、出口网络、权威 DNS 和 CAA。更换密钥文件后执行 docker compose up -d --force-recreate issuer，确认后撤销旧密钥。

acme_state 保存账户私钥及待删除的记录 ID，tls_bundle 保存当前和前一版证书与私钥，目录 0700、文件 0600。sync 仅读取证书卷，issuer 无权挂载业务卷。卷为明文存储，请加密磁盘与离线备份，限制 Docker 管理权限。删除失败下一轮重试。若添加已生效但响应丢失或进程在写入 ID 前被强杀，可能残留 TXT，需通过阿里云审计核对后只清理本次记录。无法确认归属时保留。若删除已生效但响应丢失，核对后可停 issuer 并仅移除对应的过期 .challenge 标记。

签发器校验证书链、域名、时间和密钥后原子替换。sync 每 5 秒检查，通过本机 TLS 握手再切换，新连接使用新证书。失败保留有效旧证书，重启可回读上一版。无有效凭据时停止监听，绝不改用 HTTP。关注健康状态、TLS valid until 和重试日志，提前监控到期时间。日志不输出密钥、令牌或服务商异常原文。

## 已有卷升级与回滚

1. 在旧项目目录按 UPGRADE.md 的离线备份章节暂停所有设备并完成写回，记录项目名、旧镜像 ID、配置及 /data 的实际卷名，冷备份并确认 sync.db 存在。旧服务保持停止，禁止两个实例写同一库。不要执行 down -v。保留旧代理配置和镜像。
2. 解压到另一目录，.env 的 COMPOSE_PROJECT_NAME 必须使用原项目名。默认卷沿用原项目的 sync_data。建议将底部 sync_data: {} 替换为如下外部卷配置，防止输错后误建空库。绑定挂载则将 sync 的 /data 挂载改回原绝对路径，并去掉未用的 sync_data 声明。

~~~yaml
  sync_data:
    external: true
    name: 原实际卷名
~~~

3. 完成上述配置、登录和拉取，执行 docker compose create，再检查下列输出与备份记录完全一致后才执行 docker compose start。确认 HTTPS 健康并用原凭据回读，最后切换客户端并恢复写入。后续更新保留两个证书卷和配置，保留上一版附件和镜像，备份后换用新附件并沿用项目名、原挂载、.env 和密钥，执行 docker compose pull 再按上述流程核对。若仅回退 HTTPS 版本，停止当前项目后使用上版附件及原配置运行 docker compose up -d --no-build，核对数据卷和健康探针。

~~~sh
docker inspect "$(docker compose ps -aq sync)" --format '{{range .Mounts}}{{if eq .Destination "/data"}}{{.Name}} {{.Source}}{{end}}{{end}}'
~~~

4. 回滚先暂停客户端并备份当前数据，在新目录执行 docker compose stop 和 docker compose rm -f issuer sync，关闭 18443 入站。在原目录用原项目名、原卷和原镜像执行 docker compose up -d --no-build --pull never，恢复原 HTTPS 代理及客户端地址。相同 580b8cf 业务版本无需回退数据库。若跨版本降级，按 UPGRADE.md 处理旧库恢复与新增写入对账，不直接用旧程序打开升级库。停用自动签发后撤销专用 RAM 密钥。

## 开发验证

源码目录在 Node 24、Python 3.12 虚拟环境下安装 python -m pip install -r issuer/requirements.txt 后运行 python issuer/test_https.py 和 node --test test.mjs。前者运行本地 ACME HTTP 服务、临时 CA 和真实 Node HTTPS 服务，在 SDK 请求边界模拟 AliDNS，无需真实账户。CI 还会用内部 Docker 网络运行两镜像，按摘要拉回后再测。没有覆盖生产签发、真实 DNS 传播、NAS ACL 或公网 IPv6，部署后请按上文验证。
