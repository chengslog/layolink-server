# 叠应同步前端设计系统规范与改版交付文档（LayoDS v1.2）

- **项目**：`layolink-server` 管理后台（覆盖全站 27 个页面入口：3 个认证页 + 24 个控制台路由）
- **隔离分支**：`chengslog/ui-design-system-v1`（基于 v1 基线 `064668b` → v1.1 `5a20ed4` 演进至 v1.2）
- **同源设计系统仓库**：[`chengslog/layolink-design-system`](https://github.com/chengslog/layolink-design-system)（`LayoDS v1.2`），`web/tokens.css` 与独立仓库 `tokens/tokens.css` 逐字节完全同源。
- **品牌锚点**：严格沿用 `BRAND.md` 锁定之纯黑白几何网络 `L` 矢量标识（`web/logo-horizontal.svg`、`web/logo-vertical.svg`，SHA-256 校验与 `TestApprovedArtwork` 完全保持不变），零外部 CDN、零 `localStorage`/`sessionStorage` 写入。
- **核心目标**：在 v1.1 悬浮 Bento 壳层、全有框按钮、3 档尺寸、单行上限与居中弹层规范基础上，同步升级至 **LayoDS v1.2 全套 8 主题 × 浅/深（16 组语义主题）**。

---

## 一、v1 → v1.1 修订记录（6 项核心升级）

| 序号 | 升级模块 | v1 基线状态 | LayoDS v1.1 定稿规范 |
|---|---|---|---|
| **1** | **桌面壳层骨架** | 紧贴视口左/顶边缘的通栏侧栏（224px）与通栏顶栏（64px） | **悬浮卡片式 Bento 壳层**：画布四周 `16px` 呼吸留白，左侧栏（`232px`）与右侧顶栏均为 `12px` 圆角实体卡片（同源表面/描边/轻阴影），整体在宽屏居中；顶栏外层采用不透明 `--ds-bg-canvas` 吸顶遮罩容器，彻底杜绝滚动时上方 `16px` 缝隙漏字；导航激活态升级为柔和底 + 克制内描边（`inset 0 0 0 1px var(--ds-accent-border)`） |
| **2** | **双主题色轴** | 单一工程蓝浅/深主题；顶栏模式按钮图标静态不变 | **正交双轴主题**：`data-theme="light" \| "dark"` × `data-accent="mono" \| "cobalt"`；默认启用 **极简墨黑（Obsidian Mono Light）**，支持纯内存会话级切换 **经典工程蓝（Classic Cobalt）** 与深色模式；修复顶栏浅/深按钮动态图标联动（浅色显示月亮、深色显示太阳）；系统设置新增「外观与主题」双轴切换卡 |
| **3** | **弹层形态架构** | 三元混用：独立页 + 右侧贴边抽屉（`dialog.drawer`）+ 居中弹窗 | **二元收敛**：彻底移除右侧抽屉，全站统一为 **独立二级页 + 居中弹出式卡片**；桌面按内容分 3 档标准宽度（S `440px` / M `520px` / L `600px`），统一固定顶栏（带边界关闭 `✕`）→ 独立滚动正文（`max-height: 72vh`）→ 固定底栏（最多 2 按钮）三段结构 |
| **4** | **按钮视觉体系** | 将编辑、删除、管理、忘记密码等降级为无底无框 `.control.text` 纯文字按钮 | **4 级全实感有框按钮体系**：彻底取消无框裸文字按钮，全部升级为带清晰圆角边界的 **Primary（主） / Secondary（次） / Subtle（轻量有框） / Danger（浅红有框 & 不可逆实心红）** |
| **5** | **单行操作密度** | 应用管理 GitHub 来源行横排 3–4 个按钮，定时备份卡片横排 3 个按钮 | **单行显性文字按钮严格 `≤ 2` 个**：低频与破坏性操作（编辑、删除、停用定时备份等）统一收进右侧带框方形 **`···` 更多按钮**，点击弹出 `10px` 圆角实体浮层菜单（危险项放底部并分隔线标红、视口边界防裁切、完整 ARIA/键盘/Esc 支持、手机菜单项 `≥ 44px`） |
| **6** | **按钮尺寸纪律** | 存在 36px/40px/44px 及局部补丁高度，手机弹窗底栏 33/66 不等宽 | **严格 3 档尺寸（零杂散高度）**：桌面端 `lg: 44px` / `md: 36px` / `sm: 30px`（方形图标 `md: 36×36` / `sm: 30×30`），移动端全量 `≥ 44px`；同组强制同档同高、间距 `8px`、单行不换行；弹窗/表单底栏按钮 `min-width: 88px`（手机端双按钮严格 50/50 等宽） |

---

## 二、基础视觉变量与 8 套主题体系（`web/tokens.css` · 与 LayoDS v1.2 同源）

`web/tokens.css` 与独立仓库 `chengslog/layolink-design-system/tokens/tokens.css` 保持 100% 逐字节同步，采用 **Primitive（原语层）→ Semantic（语义层）→ Component（组件层）** 三层解耦架构，完整支持 `data-theme="light" | "dark" | "auto"` × **8 套主题色** 共 **16 组语义主题**（默认 `<html data-theme="light" data-accent="mono">`）：

| 标识 | 中文名 | 英文名 | 浅色（画布 / 卡片 / 主强调） | 深色（画布 / 卡片 / 主强调） | 16 项最低对比度 |
|---|---|---|---|---|---:|
| **`mono`**（默认） | 极简墨黑 | Obsidian Mono | `#f6f6f7` / `#ffffff` / `#111827` | `#09090b` / `#121215` / `#f4f4f5` | **4.83 : 1** |
| **`cobalt`** | 经典工程蓝 | Classic Cobalt | `#f5f7fa` / `#ffffff` / `#2563eb` | `#0b1120` / `#111827` / `#2563eb` | **4.83 : 1** |
| **`nordic`** | 北欧钢蓝 | Nordic Steel | `#f3f5f8` / `#ffffff` / `#1e3a5f` | `#0b1018` / `#121926` / `#2b5c94` | **4.83 : 1** |
| **`forest`** | 森系墨绿 | Forest Sage | `#f4f6f4` / `#ffffff` / `#165b33` | `#0a100d` / `#111a15` / `#1d7042` | **4.83 : 1** |
| **`plum`** | 暮紫黑曜 | Nocturne Plum | `#f6f5fa` / `#ffffff` / `#5b21b6` | `#0d0b14` / `#151221` / `#6d28d9` | **4.83 : 1** |
| **`editorial`** | 复古纸墨 | Editorial Sepia | `#f4f1ea` / `#fdfcf9` / `#292524` | `#141210` / `#1d1a17` / `#ede7dc` | **4.83 : 1** |
| **`crimson`** | 深绯暗红 | Crimson Ink | `#f7f5f6` / `#ffffff` / `#9f1239` | `#120c0f` / `#1b1216` / `#be123c` | **5.21 : 1** |
| **`titanium`** | 钛金香槟 | Titanium Sand | `#f5f4f0` / `#ffffff` / `#714f14` | `#0f0e0c` / `#181612` / `#e8d5a8` | **4.83 : 1** |

- **Crimson 危险态隔离**：在 `crimson` 主题下，危险按钮与危险实底特意偏转至暖朱红橙（`#c92a00` / `#b32400` / `#ff9f76`），与深酒红主强调（`#9f1239` / `#be123c`）在色相与风险图标语义上清晰区分。
- **黑白几何 `L` Logo 深色反白**：所有深色组合自动应用 `--ds-logo-filter: invert(1) brightness(0.95)`，零改 SVG 源码。
- **纯内存会话级切换**：严禁写入 `localStorage` / `sessionStorage`；桌面顶栏右侧提供紧凑「8 色主题色点浮层菜单（`#menu-accent`）」+「月亮/太阳外观切换（浅色显月亮、深色显太阳）」快捷入口；**系统设置 -> 外观与主题** 卡片整齐展示全部 8 套主题色（桌面 4×2 / 移动 2×4，触控 `≥ 44px`）及浅/深外观切换。
- **全部 16 组主题 × 16 语义对（256 / 256）WCAG 2.1 AA 对比度全部达标**，详见独立仓库 `docs/SPEC.md` 与 `scripts/audit.py`。

---

## 三、悬浮卡片式壳层与二元弹层规范

### 3.1 悬浮卡片式桌面骨架（`>= 761px`）
- **整体栅格**：外层 `.layout` 最大宽度 `calc(232px + 16px + 1160px + 32px) = 1440px` 并水平居中，四周留白 `16px`；左列悬浮侧栏卡 `232px` + `16px` 间距 + 右列主内容区（上限 `1160px`）。
- **左侧栏卡片（`aside`）**：`position: sticky; top: 16px; height: calc(100dvh - 32px); margin: 16px 0;`；与业务卡片完全共享 `--ds-bg-surface`、`12px` 圆角、`1px solid var(--ds-border-subtle)` 与 `--ds-shadow-card`；顶部品牌区底线分隔，中间 `<nav>` 独立平滑滚动，底部身份与退出区稳固贴底；激活项采用 `background: var(--ds-accent-soft); box-shadow: inset 0 0 0 1px var(--ds-accent-border);`。
- **顶栏卡片吸顶与防漏字机制**：`<header>` 设为 `position: sticky; top: 0; z-index: 20; padding: 16px 0 4px; background: var(--ds-bg-canvas);`，内部放置圆角实体卡片 `.headerInner`（`min-height: 60px`，`12px` 圆角，同源边框与轻阴影）。页面向下滚动时，顶部 `0–16px` 缝隙及顶栏圆角外侧均被 `<header>` 的不透明 `--ds-bg-canvas` 严密遮挡，经 Chrome `elementFromPoint` 多点实测 100% 零漏字。
- **移动端骨架（`<= 760px`）**：保持清爽不透明实体顶栏（`56px` + 安全区）与 100% 不透明 4 项底部导航栏（概览 / 同步 / 外网访问 / 系统，激活胶囊带边框与柔和填充，底部留白 `calc(104px + var(--bottom))`），320/390px 零溢出。

### 3.2 二元弹层规范（全面移除右侧抽屉）
全站二级操作收敛为 **独立二级页** 与 **居中弹出式卡片** 两种形态（已彻底移除 `dialog.drawer`）：

| 档位 | 类名与宽度 | 内部结构 | 适用场景 |
|---|---|---|---|
| **S 确认卡** | `.modal-s`（`440px`） | 固定顶栏（标题 + 可选风险图标 + 带框 `✕`）→ 独立可滚动正文（`max-height: 72vh`）→ 固定底栏（顶分隔线 + 最多 2 按钮） | 常规确认、危险删除/撤销/停用确认、一次性令牌/恢复码与二维码展示 |
| **M 表单卡** | `.modal-m`（`520px`） | 同上三段固定结构 | 添加/编辑 GitHub 来源、放行服务端口、验证/核对路由器、高风险「核对并批准」、绿联证书核对 |
| **L 说明卡** | `.modal-l`（`600px`） | 同上三段固定结构 | 打包与发布帮助等较长说明内容 |

- 移动端（`<= 760px`）自动适配为带顶部指示条的流畅底部弹出卡片，底栏双按钮严格 50/50 等宽铺满。

---

## 四、按钮层级、密度上限、`···` 菜单与 3 档尺寸规范

### 4.1 4 级全实感有框按钮体系（废除无框裸文字按钮）
1. **Primary 主按钮（`.control.primary`）**：当前主题主色实底 + 高对比文字（`mono-light` `#111827/#fff`、`mono-dark` `#f4f4f5/#09090b`、`cobalt` `#2563eb/#fff`），每组操作最多 1 个。
2. **Secondary 标准次按钮（`.control` / `.control.ghost`）**：实体表面 `--ds-bg-surface` + `1px solid var(--ds-border-control)` + `--ds-shadow-xs`。
3. **Subtle 轻量有框按钮（`.control.subtle`）**：柔和灰底 `--ds-bg-subtle` + `1px solid var(--ds-border-subtle)` + `--ds-ink-body`（全面替代原 `.control.text`，包括「忘记密码」「管理」「全部日志」「加密备份」「复制」「修改配置」以及弹窗 `✕`、顶栏图标按钮与 `···` 按钮）。
4. **Danger 危险按钮**：常规危险操作（`.control.danger`：删除、撤销旧链接、冻结写回、停用等）使用浅红底 + 淡红描边 + 深红字；最终不可逆破坏确认（`.primary.destructive` 与数据库恢复提交）使用实心红 `#dc2626` + 白字。

### 4.2 单行显性文字按钮 `≤ 2` 与 `···` 更多菜单
- **全站 27 页审计结论**：任何操作行、卡片头、弹窗/表单底栏显性文字按钮均严格 `≤ 2` 个（最多 `1 主 + 1 次` 或 `1 次 + 1 轻量/危险`）。
  - **GitHub Actions 来源行**：待批准来源保留 `[核对并批准]` + `[立即检查]`，普通启用来源保留 `[立即检查]`；「编辑」与「删除」统一收进右侧带框方形 `···` 按钮菜单（`编辑` → 分隔线 → 红色 `删除`）。
  - **加密备份定时计划卡**：已启用态保留 `[修改计划]` + `[立即备份]`，「停用定时备份」收进右侧 `···` 按钮菜单。
- **`···` 浮层菜单实现标准**：`10px` 圆角（`--ds-radius-menu`）、实体背景、`1px solid var(--ds-border-subtle)` 与 `--ds-shadow-menu` 阴影；`position: fixed` 智能视口防裁切（底部空间不足时自动上翻）；支持点击外部关闭、`Escape` 关闭并恢复焦点、上下键/Home/End 键盘导航、完整 ARIA（`aria-haspopup="menu"` / `aria-expanded` / `role="menu"` / `role="menuitem"`）；移动端菜单项高度 `≥ 44px`。

### 4.3 严格 3 档按钮尺寸矩阵（零杂散高度）

| 档位 | CSS 类 | 桌面高度 | 移动高度 | 左右内边距 | 字号 / 字重 | 图标 / 间距 | 圆角 | 方形图标尺寸（桌面 / 移动） | 典型场景 |
|---|---|---|---|---|---|---|---|---|---|
| **大号 `lg`** | `.btn-lg` | `44px` | `44px` | `20px` | `14px` / `600` | `16px` / `8px` | `8px` | — | 认证页主提交、独立大表单主提交、引导卡主按钮 |
| **标准 `md`** | `.btn-md`（默认） | `36px` | `44px` | `14px` | `13.5px` / `500`（主 `600`） | `15px` / `6px` | `8px` | `36×36px` / `44×44px` | 卡片头主/次动作、弹窗底栏、常规卡片操作、顶栏工具、备份 `···` 按钮 |
| **紧凑 `sm`** | `.btn-sm` | `30px` | `44px` | `10px` | `12.5px` / `500` | `14px` / `6px` | `6px` | `30×30px` / `44×44px` | 列表行内操作、GitHub 来源行与 `···` 按钮、卡片右上角「管理」「全部日志」、弹窗关闭 `✕`、侧栏退出图标 |

- **对齐纪律**：同组强制同档同高、固定间距 `8px`、`white-space: nowrap`；弹窗与表单底栏 `min-width: 88px`（移动端双按钮 50/50 等宽）；桌面普通按钮不随意拉通栏。

---

## 五、改动清单、CI 测试脚本适配与全量验证结果

### 5.1 本次改动文件清单（仅隔离分支 `chengslog/ui-design-system-v1`）
- `web/tokens.css`：与独立仓库 `chengslog/layolink-design-system/tokens/tokens.css`（LayoDS v1.2）逐字节同步，完整内置 8 套主题 × 浅/深（16 组语义主题）+ `auto` 系统暗黑适配。
- `web/index.html`：默认 `<html lang="zh-CN" data-theme="light" data-accent="mono">`（极简墨黑浅色）。
- `web/app.css`：悬浮卡片式 Bento 桌面壳层、顶栏防漏字遮罩、4 级全有框按钮、3 档零杂散按钮尺寸、`···` 溢出菜单、居中 S/M/L 三段式弹窗、桌面顶栏 8 色紧凑选择浮层及系统设置 8 套主题色响应式网格（桌面 4×2 / 移动 2×4）。
- `web/app.js`、`web/ports.js`、`web/services.js`、`web/webdav.js`、`web/backups.js`：实现 8 套主题纯内存会话级切换（顶栏色点浮层 + 系统设置 8 色卡）、动态月亮/太阳图标联动、`moreMenu()` 与居中三档弹窗。
- `docs/ui-design-system-v1.md`：更新为与 LayoDS v1.2（8 主题 / 16 组语义主题）同步的规范文档。

### 5.2 自动化测试脚本适配明细
- `ci/browser.py`：更新默认断言以匹配 v1.1 规范（侧栏卡片宽 `232px` 与 `12px` 圆角、顶栏卡片 `12px` 圆角、默认 `mono-light` 画布 `rgb(246, 246, 247)` 与主按钮 `rgb(17, 24, 39)`）；适配应用管理来源行「编辑」「删除」及定时备份「停用定时备份」改为先点击 `···` 按钮展开 `[role="menu"]` 再点选对应菜单项。
- `ci/controls_browser.py`：新增 v1.1 强约束自动化断言（每行显性文字按钮 `≤ 2`、全站零无框按钮、桌面按钮高度严格属于 `{30, 36, 44}`、零 `dialog.drawer` 残留）；新增 `···` 菜单展开/ARIA/`Escape` 焦点还原、浅/深月亮太阳图标联动与双主题切换测试；弹窗底部滚屏检测适配 `.dialog-body`。
- `ci/apps_dashboard.py`：适配通过 `[data-menu-toggle="feed-p"]` / `[data-menu-toggle="feed-s"]` 展开 `···` 菜单后触发「编辑」与「删除」交互。

### 5.3 全量回归验收结果
| 验证项 | 覆盖范围 | 实测结论 |
|---|---|---|
| `go vet ./...` & `go build` | 全仓库 Go 静态检查与二进制构建 | **PASS（0 警告 / 0 错误）** |
| `go test -count=1 ./...` | 全量 Go 单元测试（含 `TestApprovedArtwork` SVG SHA-256、`TestConsoleSecurity` 等） | **PASS（100% 通过）** |
| `ci/controls_browser.py` | 276 组页面/状态/弹窗 × 1366/390/320 + 按钮高度/有框/上限/菜单/双主题断言 | **PASS（276/276，0 问题，0 报错）** |
| `ci/apps_dashboard.py` | 双源、待批准、冲突、长文本、离线刷新不丢草稿、`···` 菜单编辑/删除 | **PASS** |
| `ci/browser.py` | 端到端全业务流程（认领、证书、3 设备、写回、WebDAV、转发、防火墙、备份恢复、登录重置、零存储） | **PASS** |
| **27 页 × 4 视口 × 4 主题 Chrome 实测** | 27 页 × `1440/1366/390/320` × `mono-light/mono-dark/cobalt-light/cobalt-dark`（共 **432** 项实测）+ 64 组 WCAG 2.1 AA 对比度 + 悬浮顶栏滚动防漏字实测 | **PASS（432/432 零失败、64/64 AA 达标、0 溢出、0 控制台错误、0 外部请求、0 本地存储写入）** |
