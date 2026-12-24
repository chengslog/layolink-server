# 叠应同步 · LayoLink Server

面向绿联 DXP4800 的 Linux amd64 单容器服务。Go 程序内置中文管理网页、SQLite、证书自动申请与续签、待办与投资同步。支持两台 Windows 桌面桥和 iPhone，保留既有设备、游标及未决写回。

## 源码与许可

本项目自有代码和文档按 [GNU AGPL 第 3 版](LICENSE)（`AGPL-3.0-only`）授权，不提供担保。第三方组件保留原许可，详见 [第三方声明](NOTICE.md)。叠应、LayoLink 的名称和标志不授予商标权或官方背书，参见 [品牌说明](BRAND.md)。修改后通过网络提供服务时，请向所有远程用户显著提供对应版本的完整源码。

源码公开，官方 GHCR 镜像仍为私有。可在源码根目录执行 `docker build --platform linux/amd64 --build-arg REVISION="$(git rev-parse HEAD)" -t layolink:local .`，将 [compose.yaml](compose.yaml) 的服务镜像改为 `layolink:local` 后使用。开发构建默认版本为 development。

## 绿联部署

**推荐固定到本包版本**。安装包的 `VERSION` 给出本包正式版本号。`ghcr.io/chengslog/layolink-server:latest` 和兼容别名 `go` 跟随最新通过验收的正式版。已启动的容器不会随标签自行更新。安装助手还可选择按 `IMAGE` 指定的完整镜像摘要部署。

1. 登录 GitHub，在 [Actions](https://github.com/chengslog/layolink-server/actions/workflows/publish.yml) 最近一次成功发布镜像的 main 运行中下载 `layolink-go-版本号-提交号`。解压并用浏览器打开 **install.html**，填写 NAS 内网 IPv4，复制生成的配置。安装包的 `compose.yaml` 固定到该包的正式版本，仓库中的[基础配置](compose.yaml)固定在当前版本系列起点。手动复制时请替换两处示例 IP。
2. 在绿联 Docker 镜像仓库登录 ghcr.io，手动拉取助手给出的镜像地址。使用 latest 时即便本地已有同名缓存，也需重新拉取。**旧版 Node 项目请先暂停客户端、停旧项目并备份原卷，用新项目名只读迁移，不能在旧项目里直接替换镜像。** 已经是 Go 的项目保留原项目名与两个命名卷，在原项目重新部署并重建容器。
3. 在绿联 Docker 容器日志核对管理证书指纹，首次安装用一次性认领码建立管理员。参见[中文安装、最小权限、迁移、更新和固定版本回退](INSTALL.md)。

管理页面只供内网 IPv4 HTTPS 18444 访问，同步和启用的转发域名共用 IPv6 HTTPS 18443。保留绿联 DDNS，用户同意协议后服务才通过 AliDNS 添加本次 DNS-01 挑战 TXT。无可用证书时同步端拒绝握手，管理端仍能排障。不要公开管理端或将令牌、RAM 密钥写进 Compose。

## 叠应私有更新源

先在 Compose 项目内、原备份目录旁创建 `Apps` 并允许 UID 1000 读写。使用 `./Apps:/apps`，原同步卷和备份路径保持不变。后台「系统 → 应用管理」提供上传、历史记录、私有源二维码和发布令牌管理。见[绿联升级及添加源](INSTALL.md#在绿联更新叠应应用)。

- 设备使用现有配对 Bearer 调用 `GET /api/apps/layolink/latest`，无版本返回 204，有版本返回 `{version:string, build:number, notes:string, sourceURL:string, downloadURL:string}`。获取只读地址后无需再附带任何认证头，禁止将同步令牌交给侧载工具。
- 构建服务用独立发布 Bearer 调用 `POST /api/apps/layolink/releases`，发送 multipart 文件 `ipa` 和文本 `notes`。成功返回 201，错误认证 401，非法包 422，重复或过旧构建 409。版本来自包内 Info.plist。令牌只显示一次，存入构建系统的密钥管理器。
- 隔离联调在新检出目录执行 `go test -count=1 -run '^TestAppCatalog$' -v .`，只用临时目录和模拟请求，覆盖发布、重载、下载、撤销及同步。若有可信的 iOS 第 39 版检出目录（提交 `5484e14`），将 `LAYOLINK_IOS_39` 设为该目录的绝对路径后运行 `go test -count=1 -run ^TestAppPublisher39$ -v .`。它在回环 HTTPS 上调用该版真实上传脚本，使用模拟 arm64 元数据，核对配对认证、源、下载字节、两个深链地址和重启持久化。安装 Playwright 后执行 `python ci/browser.py`，可用 `CHROME_BIN` 指定浏览器。此测试使用回环 HTTPS、模拟证书和临时数据。Linux CI 的 `ci/container.py` 使用独立内部网络和临时项目验证真实镜像重建，禁止指向已有项目。真机需使用独立测试域名、受信证书、全新测试项目及真实测试 IPA，分别验证两个工具的首次安装、构建升级、覆盖安装数据保留、后台续签及撤销后重新添加源。勿复用生产卷、设备令牌或苹果凭据。

## 同步数据定时备份

在绿联项目里添加可选挂载 `./backups:/backups`，保留 `go_data` 和 `go_private`。部署后到「系统 → 加密备份」设置每日时间、保留份数和独立口令。首次启用立即写入并验证，后续无需浏览器保持打开。仅备份同步数据库，配置卷和客户端密钥须另行保管。详见[安装说明第六节](INSTALL.md)。

## 可选的 NAS 端口管理

「外网访问 → 防火墙」可在 AX9000 已有的 IPv6 同步规则基础上，逐条放行或撤销其他 NAS 服务。每次临时输入 SSH 密码，首次连接须提供可信主机指纹。安装和自动刷新不会操作路由器。停用容器前先关闭不再需要的额外规则。适用固件、保留端口和操作步骤见[安装说明第七节](INSTALL.md)。

## v1.3.0 共享 HTTPS 入口与管理后台

从 v1.2.1 起，登录后日常操作复用管理会话。只有修改管理密码时需要验证原密码。恢复备份仍需备份口令，远程操作 AX9000 仍需临时 SSH 密码。

手机网页从「概览、同步、外网访问、系统」四个底部入口进入。电脑使用分组侧栏。已有 DDNS 的 `sync.layolink.com:18443` 保持不变。在「外网访问 → 添加服务」选择绿联 WebDAV 或通用 Web 服务，绑定其他子域名与内网 IPv4 目标。默认不开放附加服务，每个域名单独申请证书并校验 TLS 和 HTTP 主机名。启用前先核对目标、解析和登录保护。

已有 v1.2.1 独立 WebDAV 映射时可先保留旧端口并行验证。新服务共用现有同步端口，配置与迁移步骤见[安装说明第八节](INSTALL.md)。叠应同步仍使用原协议，WebDAV 文件账号由绿联管理。

## 维护与验收

[发布流水线](.github/workflows/publish.yml) 在 main 推送或手动运行时，依次通过 Go 竞态检查、原协议测试、跨版本读写、浏览器及隔离单容器验收。先发布提交专属版本 `go-sha-完整提交号`，核对包的私有性并按摘要鉴权拉回。重新验收通过才发布固定版本号并更新 `go` 与 `latest`。另一台干净运行机再次确认匿名拉取被拒、鉴权拉取 `latest` 和固定版本成功，核对四个标签的摘要一致，启动一个实际容器并在 Chrome 操作管理页面。

仅复核运行 51515509969 已发布的 v1.3.5 时，在 main 手动运行并勾选 `verify_135`。该模式只读，检查四个标签、原摘要和原提交并完成干净拉取与浏览器验收。若通道已更新，检查会失败，不会移动标签。公开仓库禁用离线镜像归档。

版本号从 [VERSION_BASE](VERSION_BASE) 开始，按 main 第一父链中该文件最后一次变更后的提交数自动增加修订号。重跑同一提交不改版本号，跳过或失败的提交可能产生空号。升级主版本或次版本时，同步修改该文件和仓库 `compose.yaml` 的固定标签。发布流程拒绝把已经使用的版本号指向不同摘要。可运行 `python3 ci/version.py` 在完整 Git 检出中查看当前版本。

常规发布不会删除历史镜像。兼容测试从固定 Git 提交提取 272f2e9 和 bc8dcb7 的源码临时建库，完全不依赖已退役的镜像。容器不含 Node.js、Python 或单独的数据库服务。协议和客户端说明见 [双桌面交接](HANDOFF.md)、[同步接口](OPERATIONS.md)，界面规范见 [品牌与主题](BRAND.md)。
