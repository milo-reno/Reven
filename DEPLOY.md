# 部署与依赖

本仓库是 **ctfa 编排层源码**。运行时依赖三块外部资产（按本机绝对路径引用，见 `config.yaml`）：

| 依赖 | 默认位置 | 说明 |
|---|---|---|
| CTF 一把梭 bundle | `D:\AI\dsh\dsh-ctf-mode\` | 工具脚本（bin/55 个）、题型卡（prompts/13 篇）、角色卡（roles/）、知识库（kb/）、参考（refs/）、字典（dicts/）。**不随本仓库分发**（含第三方 WP 收录，版权归原作者，仅限本机离线使用） |
| 平台宿主脚本 | `D:\AI\dsh\ctf.mjs`（+ cdpctl.mjs、liveview.mjs） | CDP 浏览器驱动的平台适配器（nssctf/ctfd/gzctf/generic）。需支持 `CTF_CDP` 环境变量覆盖端口 |
| 全量 Python venv | `D:\AI\dsh\ctf-venv\` | pwntools / z3 / pycryptodome / gmpy2 / sympy / capstone / ropper / PIL / numpy / PyMuPDF / volatility3 / sqlmap |

## 部署步骤

1. **Python 3.10+ / Node.js ≥ 18 / Edge 或 Chrome**
2. 编排层依赖：`pip install -r requirements.txt`
3. 密钥：`copy .env.example .env`，填写所用 provider 的 key（如 `DEEPSEEK_API_KEY=`）
4. 修改 `config.yaml` 中 `mode_root` / `ctf_mjs` / `venv_python` 三个路径指向你的实际位置
5. 启动：`python -m ctfa.cli serve` → http://127.0.0.1:8600

## 首次使用（平台登录）

ctfa 的受控浏览器使用独立 profile（`~/.dsh/mcp-chrome`），与你的日常浏览器登录态**不互通**：

1. 控制台填平台 URL → 点「🌐 浏览器」→ 在弹出的窗口登录平台
2. 点「✓ 检查登录」确认（会显示受控浏览器实时截图与登录判定）
3. 点「▶ 开始」

## 常见问题

- **拉不到题**：先点「✚ 自检」——检查受控浏览器（CDP 端口）/ 页面 target / cookie 备份 / ctf.mjs 是否就绪；未登录时 race 会逐题磨登录页，控制台会报错提示
- **9222 端口被占用**：默认改用 9335（`config.yaml: cdp_port`），通过 `CTF_CDP` 环境变量传给 ctf.mjs
- **浏览器后台无响应**：启动参数已禁用 Edge 标签睡眠；若仍异常，重启受控浏览器

## provider（任意 Anthropic 兼容模型）

`config.yaml` 的 `providers` 注册表：`base_url` + `key_env` + `model`，注入 `ANTHROPIC_BASE_URL/AUTH_TOKEN` 到 solver 进程。GLM / Kimi / DeepSeek / OpenRouter 等提供 Anthropic 兼容端点的厂商均可接入。

## 许可与合规

- 仅用于你**有权参加且允许自动化**的 CTF 比赛/训练平台
- 模式 bundle 的 `kb/ctf-wp` 内容版权归原作者，仅限本机离线查阅，不得再分发或用于训练
