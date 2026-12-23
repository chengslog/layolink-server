# 叠应同步 · LayoLink Server

面向绿联 DXP4800 的 Linux amd64 单容器服务。Go 程序内置中文管理网页、SQLite、证书自动申请与续签、待办与投资同步。支持两台 Windows 桌面桥和 iPhone，保留既有设备、游标及未决写回。

## 绿联部署

**正式版镜像为 `ghcr.io/chengslog/layolink-server:latest`**。`go` 为兼容别名，`go-sha-完整提交号` 和安装包的 `IMAGE` 摘要用于固定版本。默认 Compose 只有一个服务。未提供独立证书容器。

1. 登录本私库，在 [Actions](https://github.com/chengslog/layolink-server/actions/workflows/publish.yml) 最近一次成功的 main 运行中下载 `layolink-go-提交号`。解压并用浏览器打开 **install.html**，填写 NAS 内网 IPv4，复制生成的配置。也可直接复制 [compose.yaml](compose.yaml)，替换两处示例 IP。
2. 在绿联 Docker 镜像仓库登录 ghcr.io，手动拉取上述完整镜像地址，刷新本机旧的 latest 缓存。**旧版 Node 项目请先暂停客户端、停旧项目并备份原卷，用新项目名只读迁移，不能在旧项目里直接替换镜像。** 已经是 Go 的项目保留原项目名与两个命名卷，在原项目重新部署并重建容器。
3. 在绿联 Docker 容器日志核对管理证书指纹，首次安装用一次性认领码建立管理员。参见[中文安装、最小权限、迁移、更新和固定版本回退](INSTALL.md)。

管理页面只供内网 IPv4 HTTPS 18444 访问，同步默认通过独立的 IPv6 HTTPS 18443。保留绿联 DDNS，用户同意协议后服务才通过 AliDNS 添加本次 DNS-01 挑战 TXT。无可用证书时同步端拒绝握手，管理端仍能排障。不要公开管理端或将令牌、RAM 密钥写进 Compose。

## 维护与验收

[私库流水线](.github/workflows/publish.yml) 在 main 推送或手动运行时，依次通过 Go 竞态检查、原协议测试、跨版本读写、浏览器及隔离单容器验收。先发布提交专属版本，核对包的私有性并按摘要鉴权拉回，重新验收通过才更新 `go` 与 `latest`。另一台干净运行机再次确认匿名拉取被拒、鉴权拉取 `latest` 成功，启动一个实际容器并在 Chrome 操作管理页面。

常规发布不会删除历史镜像。兼容测试从固定 Git 提交提取 272f2e9 和 bc8dcb7 的源码临时建库，完全不依赖已退役的镜像。容器不含 Node.js、Python 或单独的数据库服务。协议和客户端说明见 [双桌面交接](HANDOFF.md)、[同步接口](OPERATIONS.md)，界面规范见 [品牌与主题](BRAND.md)。
