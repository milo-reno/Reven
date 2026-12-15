# 部署与依赖

本仓库 = **Reven 编排层源码 + CTF 一把梭 bundle + 平台宿主脚本**。

| 仓库内目录 | 内容 |
|---|---|
| `reven/` `static/` `tools/` | 编排层（Python + 单文件 Web 控制台） |
| `dsh-ctf-mode/` | 模式 bundle：工具脚本（`bin/` 55 个零依赖 node）、题型卡（`prompts/` 13 篇）、角色卡（`roles/`）、知识库（`kb/`）、参考（`refs/`）、字典（`dicts/` 17 个） |
| `host/` | 平台宿主脚本 `ctf.mjs`（nssctf/ctfd/gzctf/generic 适配器）+ `cdpctl.mjs` + `liveview.mjs` |

**运行环境**：Python 3.10+、Node.js ≥ 18、Edge 或 Chrome；以及一个全量解题用 Python venv（pwntools / z3 / pycryptodome / gmpy2 / sympy / capstone / ropper / PIL / numpy / PyMuPDF / volatility3 / sqlmap），不随仓库分发，自行创建。

## 部署步骤（方式 A：路径兼容，推荐）

`config.yaml` 与 bundle 内脚本按 `D:\AI\dsh\...` 绝对路径引用。保持该路径即可零修改：

```bash
# 1. 克隆
git clone https://github.com/milo-reno/dsh-renoctf.git
# 2. 归位（按原路径）
#    - dsh-ctf-mode/  →  D:\AI\dsh\dsh-ctf-mode\
#    - host/*.mjs     →  D:\AI\dsh\
#    - 其余（reven/、config.yaml 等）→ D:\ctf\ctfagent\
# 3. venv（二选一）
python -m venv D:\AI\dsh\ctf-venv
D:\AI\dsh\ctf-venv\Scripts\pip install pwntools z3-solver pycryptodome gmpy2 sympy capstone ropper pillow numpy pymupdf py7zr sqlmap volatility3 zstandard
# 或改 config.yaml: venv_python 指向你自己的 python
# 4. 编排层依赖 + 密钥
cd D:\ctf\ctfagent && pip install -r requirements.txt
copy .env.example .env        # 填 provider key（如 DEEPSEEK_API_KEY=）
# 5. 启动
python -m reven.cli serve      # http://127.0.0.1:8600
```

## 方式 B：自定义路径

改 `config.yaml` 的 `mode_root` / `ctf_mjs` / `venv_python` 三个字段，并**全局替换 bundle 内硬编码路径**（`prompts/`、`roles/`、`bin/` 里写死了 `D:\AI\dsh\dsh-ctf-mode`）：

```bash
# Git Bash
grep -rl "D:\\\\AI\\\\dsh\\\\dsh-ctf-mode" dsh-ctf-mode | xargs sed -i 's|D:\\\\AI\\\\dsh\\\\dsh-ctf-mode|<你的新路径>|g'
```

## 首次使用（平台登录）

Reven 的受控浏览器使用独立 profile（`~/.dsh/mcp-chrome`），与日常浏览器登录态**不互通**：

1. 控制台填平台 URL → 点「🌐 浏览器」→ 在弹出的窗口登录平台
2. 点「✓ 检查登录」确认（显示受控浏览器实时截图与登录判定）
3. 点「▶ 开始」

## 常见问题

- **拉不到题**：先点「✚ 自检」——检查受控浏览器（CDP 端口 / 页面 target）/ cookie 备份 / ctf.mjs 就绪状态；未登录时 race 会逐题磨登录页，控制台会报错提示
- **9222 端口被占用**：默认改用 9335（`config.yaml: cdp_port`），通过 `CTF_CDP` 环境变量传给 ctf.mjs
- **浏览器后台无响应**：启动参数已禁用 Edge 标签睡眠；若仍异常，重启受控浏览器

## provider（任意 Anthropic 兼容模型）

`config.yaml` 的 `providers` 注册表：`base_url` + `key_env` + `model`，注入 `ANTHROPIC_BASE_URL/AUTH_TOKEN` 到 solver 进程。GLM / Kimi / DeepSeek / OpenRouter 等提供 Anthropic 兼容端点的厂商均可接入。

## 许可与合规

- 仅用于你**有权参加且允许自动化**的 CTF 比赛/训练平台
- `kb/ctf-wp`（337 篇公开 WP 收录）：版权归原作者，仅限本机离线查阅，不得再分发或用于训练
- `kb/own`（本队历史 WP 与手法沉淀）：外发前自行评估
- `refs/`：MIT，可自由分发

