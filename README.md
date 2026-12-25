# macOS Local MCP

面向 **Gemini App 自定义连接器** 与远程 MCP 客户端的 **macOS 全栈本地 MCP 服务**（Python + FastMCP + Stateless Streamable HTTP + OAuth 2.0 + Cloudflare Tunnel 一键脚本）。

让网页端或手机端的 Gemini / Claude / ChatGPT 安全地操作你的 Mac：读写检索代码、执行长耗时终端任务、智能截屏、运行 AppleScript，以及直接复用你已登录的 Chrome 浏览器标签页。

## 核心特性

- **开箱即用的远程 OAuth 2.0 + 配对锁**：内置 OAuth 2.0（Authorization Code + PKCE + RFC 7591 动态客户端注册）。**默认锁死公网新注册与授权入口**，仅在 `./run.sh --pair` 配对时生成终端一次性随机配对码（PIN），单次配对成功后自动重新上锁，并带双层防爆破熔断与 `redirect_uri` 域名白名单。
- **长命令防超时自动转后台**：`run_command` 前台最多等待 15 秒，超时不粗暴杀进程，而是无缝转入内置后台任务池并返回 `task_id`，支持 `manage_task` 轮询输出、向 `stdin` 发送交互输入或整棵进程树干净终止。
- **Retina 智能截屏与隐私护栏**：`screenshot` 自动识别主副屏与 Retina 缩放，支持 `smart` / `active_window` / `full_screen` 取景；检测到锁屏、密码库（1Password / Bitwarden 等）、网银或无痕浏览窗口时自动拦截或降级裁剪，并统一压缩为高信噪比 WebP 多模态返回。
- **复用已登录 Chrome 的浏览器桥接**：按需懒启动微软 `@playwright/mcp`（支持 `--extension` 扩展模式免重新登录，自动拦截支付收银台与密码管理页面）。
- **macOS 原生控制与一键自检**：内置 `osascript`（AppleScript / JXA）、原生 `pbpaste` / `pbcopy` 剪贴板，以及 `system_status`（可直接触发 macOS 原生辅助功能授权弹窗）。

## 工具清单（共 18 个）

| 分类 | 工具名 | 说明 |
| --- | --- | --- |
| 文件与检索 | `list_dir`, `glob`, `grep`, `read_file`, `write_file`, `edit_file`, `delete_path` | 支持 `~` 与绝对路径、目录树输出、行号分页读取、精确文本替换及根/主目录防误删护栏 |
| 终端与后台任务 | `run_command`, `manage_task` | 支持 `zsh` / `bash` / `sh`、防毁机命令黑名单、15s 超时自动转后台、`list` / `status` / `send_input` / `kill` |
| macOS 原生能力 | `clipboard`, `screenshot`, `osascript`, `system_status` | 系统剪贴板读写、隐私感知 WebP 截屏、AppleScript/JXA 执行、系统权限与状态自检 |
| 浏览器自动化 | `browser_status`, `browser_snapshot`, `browser_navigate`, `browser_interact`, `browser_eval` | 基于 `@playwright/mcp` 的无障碍树快照、点击/输入/填表/滚动/切标签页/网页截图与 JS 求值 |

## 环境要求

- **操作系统**：macOS 13+（Apple Silicon / Intel）
- **Python**：3.11+（推荐使用 [uv](https://docs.astral.sh/uv/) 管理依赖）
- **可选依赖**：
  - `cloudflared`（用于暴露 HTTPS 公网端点接入 Gemini App，`setup_mac.sh` 可通过 Homebrew 自动安装）
  - Node.js 18+ / `npx` + Chrome「Playwright MCP Bridge」扩展（仅在使用 `browser_*` 工具时需要）
  - Xcode Command Line Tools（`xcode-select --install`，用于编译轻量窗口坐标采样器，未安装时自动回退 `osascript`）

## 3 分钟快速启动

### 1. 安装依赖

```zsh
git clone https://github.com/lingr25/macos-local-mcp.git
cd macos-local-mcp
uv sync
cp .env.example .env
chmod +x run.sh setup_mac.sh
```

*(如果不使用 `uv`，也可以执行 `python3 -m venv .venv && .venv/bin/pip install -e .`。)*

### 2. 配置 Cloudflare Tunnel（接入 Gemini Web / 手机 App）

如果你在 Cloudflare 托管了域名，一条命令即可自动完成登录、建隧道、绑 DNS 和写 `.env`：

```zsh
./setup_mac.sh mcp.yourdomain.com
```

然后在一个终端窗口启动隧道：

```zsh
cloudflared tunnel --config cloudflared.yml run
```

### 3. 首次配对客户端（`--pair`）

在另一个终端启动配对模式：

```zsh
./run.sh --pair
```

终端会打印一个 10 分钟内有效的**一次性配对码（PIN）**（例如 `A1B2-C3D4-E5F6-7890`）：
1. 打开 [Gemini 自定义连接器](https://gemini.google.com/customize/connectors) -> 点击 **+ Custom**。
2. **MCP Server URL** 填入 `https://mcp.yourdomain.com/mcp`（Client ID / Secret 留空即可，支持自动动态注册）。
3. 在弹出的授权网页中输入终端打印的一次性配对码并确认。
4. 配对成功后，服务端会**自动重新锁定新授权入口**（已签发的 Token 长期有效并支持自动刷新）。

日常重启服务只需运行锁定模式：

```zsh
./run.sh
```

## macOS 权限说明

- **辅助功能（Accessibility）**：用于读取焦点窗口标题及 `osascript` 控制界面。首次连接后可让 AI 调用 `system_status(prompt_accessibility=True)` 直接弹出系统授权框，或在 **系统设置 -> 隐私与安全性 -> 辅助功能** 中勾选你的终端应用。
- **屏幕录制（Screen Recording）**：仅 `screenshot` 工具需要，在 **系统设置 -> 隐私与安全性 -> 屏幕录制** 中勾选你的终端应用。

## 安全说明

> **重要提示**：本服务并非沙盒环境，工具将以当前 macOS 登录用户的权限在宿主机执行真实文件读写与终端命令。

- **默认关闭公网授权入口**：`ALLOW_NEW_OAUTH=0` 时，公网 `/register`、`/authorize`、`/oauth/login` 全部拒绝访问，消除密码爆破面。
- **防爆破与回调白名单**：配对窗口期间单次请求输错 3 次即作废，单 IP 连续输错 5 次触发 15 分钟 `429` 锁定；`redirect_uri` 仅允许内置可信 AI 客户端域名（可通过 `OAUTH_ALLOWED_REDIRECT_HOSTS` 追加）。
- **纵深防御建议**：如果长期开启公网隧道，推荐在 Cloudflare Zero Trust 中为该子域名额外配置一层网关或 WAF 规则，并避免用高权限 root 账户运行本服务。

## License

[MIT](LICENSE)
