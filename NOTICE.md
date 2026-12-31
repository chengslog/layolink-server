# LayoLink Server · 叠应同步

项目自有代码和文档采用 AGPL-3.0-only，完整条款见 [LICENSE](LICENSE)。商标和品牌标识的权利归原权利人，见 [BRAND.md](BRAND.md)。

## 第三方组件

Go 工具链与标准库沿用 [Go 许可](https://go.dev/LICENSE)。[go.mod](go.mod) 列出直接和间接依赖及版本，[go.sum](go.sum) 记录校验值。各组件由原作者按各自条款授权，包含 BSD、MIT、Apache-2.0 等许可。构建的容器将项目许可、Go 许可及模块许可分别保存在 `/licenses/LICENSE`、`/licenses/Go` 和 `/licenses/<模块>@<版本>/LICENSE`。镜像中的系统根证书取自 Dockerfile 指定的 Alpine 构建环境，证书权利归各自权利人。

Node.js、Python、Playwright、Chrome、Docker 和 GitHub Actions 用于开发、测试或构建，沿用各自许可。它们不随服务程序打包。

官方版本可在 [源码仓库](https://github.com/chengslog/layolink-server) 按安装包中 `REVISION` 或镜像的 `org.opencontainers.image.revision` 标签查找对应提交。修改版部署者应把源码入口指向该版本实际使用的完整源码。

## LayoDS Web

管理端以 [LayoDS Web v1.5.0](https://github.com/chengslog/layolink-design-system/tree/a0950fe0ec02dbb0f515b584155a83f4cdf8a75e/web) 的 `web/tokens.css`、`web/controls.js`、`web/controls.css`、`web/theme.js` 与 `web/theme.css` 为基础，合并了派生色板及配套组件样式，Select 已适配原生对话框。主题选择器和服务详情操作区参考 LayoDS Web v1.6.0，沿用管理端按钮类名和外观存储键。

MIT License

Copyright (c) 2026 chengslog (LayoDS — Personal Design System)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
