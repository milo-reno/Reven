# Web 访问技能（CDP 直连，零依赖，多平台）

三个脚本：`ctf.mjs`（CTF 流程，含适配层）、`cdpctl.mjs`（浏览器原语）、`liveview.mjs`（看板）。

## ctf.mjs

| 命令 | 作用 |
|---|---|
| `ctf probe <url>` | **看页面**：按钮/输入框/链接 → 直接给出适配器 JSON 建议 |
| `ctf open <id\|url>` | 进题：标题/已解/地址（缺环境自动开） |
| `ctf pull --ids 1,2` / `--url U` | 批量拉题面 |
| `ctf attach <ids>` | 开环境 + 下载附件 |
| `ctf race --url U \| --ids a,b` | 批量分类 → 附件全下 → 派发清单 |
| `ctf submit <id\|url> <flag>` | 提交 → 轮询判定（返回 solved 布尔） |
| `ctf clean --hours 24` | 清已解题的老附件 |

参数：`--adapter nssctf|ctfd|gzctf|generic`、`--adapter-file <json>`、`--brief <dir>`、`--root <dir>`、`--dest <dir>`。

## 新平台适配（比赛现场 2 分钟）

1. 打开任意一道题或列表页：`node ctf.mjs probe <url>`
2. 看输出里的 `buttons / inputs / links` + `suggestedAdapter`
3. 写个 json（只填差异字段），然后：

```bash
node ctf.mjs race --url <列表页> --adapter-file my.json --brief exp --root <工作区>
```

适配器字段：`match`(域名正则) `pad`(题号→URL) `list`(列表选择器) `env`(开环境按钮文本数组) `attach`(附件文本数组) `flag`(输入框选择器数组) `submit`(提交按钮文本数组) `solved`(已解标记文本数组)。

内置：nssctf / ctfd / gzctf / generic（generic 用通用文本匹配，大多数平台能跑）。

## 平台四个坑

1. 附件要**开环境后**才有「附件下载」按钮，点它 → 用 `Browser.setDownloadBehavior` 接管
2. 提交框同理，不开环境不渲染
3. 「已解决」标记只在环境开着时出现 → 判定必须轮询
4. 容器一次只能开一个 → 附件题并行、靶机题串行

## 登录态

`~/.dsh/mcp-chrome`。掉登录（cookie 归零）就在那个 Chrome 窗口登一次。

## 看板

`http://127.0.0.1:9333/team`：30fps 画面 + 题目表 + 动作日志，开机自启。

## 比赛现实（实测经验）

- **容器数**：多数平台 3 个、封顶 5 个 → 靶机题按波次开，开满一波就派，解完关环境再开下一波
- **题量构成**：附件题（MISC/RE/CRYPTO）占大多数 → 它们不占容器，**全部并行**（并发上限 6）
- **调度原则**：附件题先并行铺开；靶机题穿插在等环境启动的空档里分析
- **提交判定**：`POST /api/problem/submit/<qid>/` 返回 `{"code":200}` 为成功、`204` 为错误；`ctf submit` 已按 code 判定并自动落账
