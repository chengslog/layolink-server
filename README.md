# 叠应同步 · LayoLink Server

绿联 DXP4800 单容器同步服务。Go 程序内置中文管理网页、SQLite、设备同步、证书申请与续签。支持协议 2 的两台独立 Windows 桌面桥和 iPhone，兼容既有待办、投资记录、游标与未决写回。

## 安装

登录本私库，打开 [Actions](https://github.com/chengslog/layolink-server/actions/workflows/publish.yml) 最近一次成功的 main 运行，下载 `layolink-go-提交号` 附件。解压并用浏览器离线打开 **install.html**，填写 NAS 内网 IP，粘贴到绿联 Docker 新项目。附件的两份 Compose 均固定到同一单容器镜像摘要，二选一。

- **已有双容器**　先停止两个旧容器，在助手选择「从双容器版本只读迁移」，填写实际业务卷和证书卷名，使用独立新项目。旧库和 WAL 只读复制，设备无需重新配对。
- **新用户**　选择「全新安装」。启动后从绿联 Docker 日志核实管理证书指纹，并使用一次性认领码建立管理员。
- 详见 [中文安装、RAM 策略、故障排查和回退](INSTALL.md)，[桌面写回协议说明](HANDOFF.md) 及 [品牌与主题规范](BRAND.md)。

## 运行边界

管理页面仅通过指定的内网 IPv4 和 HTTPS 18444 访问。同步使用独立的 IPv6 HTTPS 18443，只有通过验证的证书可以完成同步握手。服务不会开放公网管理接口或明文同步。保留绿联 DDNS，用户在后台同意服务协议后才会通过 AliDNS 添加 DNS-01 挑战 TXT。不要将令牌或密钥写入 Compose，不要允许公网访问管理端口。

## 发布与回归

[私有镜像流水线](.github/workflows/publish.yml) 在本私库 main 推送或手动运行时执行。先检验 Go、双向兼容、真实浏览器和隔离单容器，再发布私有候选标签 `go-sha-完整提交号`。拒绝匿名拉取、鉴权按摘要拉取并重复隔离测试后才更新 `go`。保留旧版 `latest` 和 `issuer`，不自动把旧部署切到新架构。源码 [compose.yaml](compose.yaml) 使用 `go`，实际部署优先选用附件中的摘要。

容器内只有 Linux amd64 的 Go 二进制、根证书和命名卷目录。Node 24 和 Python 只用于回归、打包与历史代码。Go 测试直接运行 `go test -race .`，历史协议适配器、浏览器与容器验收入口见流水线。所有测试使用临时数据和模拟签发，不访问真实 NAS 或 DNS。

## 历史部署

旧反向代理安装见 [LEGACY.md](LEGACY.md) 和 [compose.legacy.yaml](compose.legacy.yaml)，双容器部署见 [HTTPS.md](HTTPS.md)。[原有客户端与运维](OPERATIONS.md) 和 [旧版升级说明](UPGRADE.md) 保留供回退使用。旧服务的 Node 命令不可用于 Go 镜像。
