<!-- kb-excluded: 2026-10-14 操作者裁决 —— 这类题（基础 eval 绕过 / 改配置）属于「我自己就能做出来」，
     留在知识库里只稀释检索信噪比。文件归档在 WPs/_easy/，kb 索引按目录名跳过。-->
# 奶蛙的服务器（奶蛙的博客）— 解题 Writeup

> 类型：**Web / 运维修复（服务恢复 + 状态取证）**。不是打洞题：目标站 502，要用题面给的 SSH 身份
> 把一个「AI 运维改坏了」的配置修回 production 门禁要求，再把博客跑起来、从后台页读走 flag。

## 题目与已知条件

- **题目名称**：奶蛙的服务器 / 奶蛙的博客（平台标识 `nrk-web`，类型：web + 运维）
- **授权目标**：`nc1.ctfplus.cn:18882`（SSH），站内自访问 `http://127.0.0.1/`
- **凭据**：`repair / repair123`（由题面给出；留档里只回显了主机指纹行 `Permanently added '[nc1.ctfplus.cn]:18882' (ED25519)`，密码本身未在留档中出现）
- **题面**：黑板 `g001` 原文 —— 「修复奶蛙服务器配置，恢复博客502，找出隐藏flag」。
  盒内值班提示（`work/nrk-web/recon5.txt` 的 grep 结果）：
  `grep secret/naiwa → /home/repair/.profile:2: echo "naiwa ops box - blog is down, you are on duty."`
  更长的题面文本**记录缺失**（留档只有上面这两处）。
- **附件**：无附件（纯在线环境）。
- **站点结构**（`work/nrk-web/recon4.txt` 的 `ls -l /var/www/html`）：
  ```
  -rwxr-xr-x www-data www-data   752 admin.php
  -rwxr-xr-x www-data www-data  1014 index.php
  -rwxr-xr-x www-data www-data 24002 lib.php
  -rwxr-xr-x www-data www-data  1173 login.php
  -rwxr-xr-x www-data www-data  1309 post.php
  drwxr-xr-x www-data www-data   api/     → api/status.php (505)
  drwxr-xr-x www-data www-data   assets/  → naiwa01..17 + style.css
  ```
  页面关系：`index.php`（文章列表）→ `post.php?id=N`（正文）→ `login.php`（后台登录）→ `admin.php`（秘密抽屉，读 `/srv/naiwa/flag`）；`api/status.php` 返回 JSON 运行态。
- **Flag 格式**：`0xGame{...}`，本次为 UUID 形。

## 关键事实（初始盘点）

| 观察 | 值 | 出处 |
|---|---|---|
| SSH 身份 | `uid=1000(repair) gid=1000(repair) groups=1000(repair)`；主机 `Linux dep-... 5.15.0-117-generic x86_64` | recon1.txt |
| sudo 白名单 | `(root) NOPASSWD: /usr/local/sbin/service, /usr/local/sbin/php-fpm-service` | recon1.txt |
| 对外服务 | nginx master `nginx -g daemon off`（pid 1，128 个 worker）；`LISTEN 0.0.0.0:80`、`0.0.0.0:22`；**没有** php-fpm / 9000 | recon3.txt、recon4.txt(ports) |
| PHP 接入方式 | `fastcgi_pass unix:/run/php/php-fpm.sock`（生效的 server 块在 `/etc/nginx/nginx.conf` 内联） | recon6.txt |
| php-fpm 期望监听 | `/usr/local/etc/php-fpm.d/www.conf`：`listen = /run/php/php-fpm.sock`，`listen.mode = 0660` | recon5.txt |
| 运行态文件 | `/run/naiwa-blog/state` 内容 = `broken`（7 字节） | recon5.txt |
| 事故配置 | `service.ini`：`mode = recovery` / `maintenance = on` / `listen = 127.0.0.1:8088` / `secret_backend = disabled` | recon3.txt |
| flag 文件 | `/srv/naiwa/flag`：`-rw-r----- 1 root www-data 44 Oct 12 05:38 flag` | recon3.txt |
| 日志 | `/srv/naiwa/logs/{access.log,error.log}` 均 0 字节；`/var/log/php-fpm-service.log` 不存在 | recon3.txt、recon4.txt |
| 页面自身也有一份门禁 | `lib.php: service_ready()` 要求 state=ready **且** ini 四项达标，否则 `render_bad_gateway()` | src_lib.txt |
| 后台口令（硬编码） | `login.php`: `$adminPassword = 'chocolate9';`，用户名 `admin` | src_small.txt |

`/srv/naiwa/config/service.ini` 原文（recon3.txt）：

```ini
[service]
mode = recovery
maintenance = on
listen = 127.0.0.1:8088
secret_backend = disabled

[notes]
owner = naiwa
last_incident = archive worker lost its public route after a sleepy restart
```

生效 nginx 配置关键段（recon6.txt 全文中的 php location；`/etc/nginx/conf.d/` 为空、`nginx.conf` 里**没有** `include .../sites-enabled/*`，所以 `sites-enabled/default` 那份 Debian 样板（其 php location 是注释掉的）不生效）：

```nginx
http {
    ...
    access_log /srv/naiwa/logs/access.log;
    error_log  /srv/naiwa/logs/error.log warn;

    server {
        listen 80;
        server_name _;
        root /var/www/html;
        index index.php;

        location /assets/ { try_files $uri =404; }
        location / { try_files $uri $uri/ /index.php?$query_string; }

        location ~ \.php$ {
            include /etc/nginx/fastcgi_params;
            fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
            fastcgi_param SCRIPT_NAME $fastcgi_script_name;
            fastcgi_pass unix:/run/php/php-fpm.sock;
            fastcgi_read_timeout 10s;
        }
    }
}
```

门禁脚本 `php-fpm-service`（`work/nrk-web/recon2.txt` 的 `=== php-fpm-service ===`，节选关键函数）：

```sh
CONFIG="/srv/naiwa/config/service.ini"
STATE_DIR="/run/naiwa-blog"; STATE_FILE="$STATE_DIR/state"

config_ready() {
    [ "$(read_value mode)"           = "production" ] &&
    [ "$(read_value maintenance)"    = "off"        ] &&
    [ "$(read_value listen)"         = "0.0.0.0:80" ] &&
    [ "$(read_value secret_backend)" = "enabled"    ]
}

write_state() {
    mkdir -p "$STATE_DIR"
    if is_running && config_ready; then printf "ready\n"  > "$STATE_FILE"
    else                                printf "broken\n" > "$STATE_FILE"; fi
}

start_fpm() {
    mkdir -p /run/php "$STATE_DIR"; chown www-data:www-data /run/php
    if ! config_ready; then
        printf "broken\n" > "$STATE_FILE"
        { echo "php-fpm refused to start: /srv/naiwa/config/service.ini is not production-ready"
          echo "current:"; echo "  mode=$(read_value mode)"; ... } | tee -a "$LOG_FILE" >&2
        exit 1
    fi
    stop_fpm >/dev/null 2>&1 || true
    php-fpm -D; sleep 1; write_state; echo "php-fpm started"
}
```

`/usr/local/sbin/service` 只是分发 wrapper：`php-fpm` → `exec /usr/local/sbin/php-fpm-service "$action"`；`nginx` 只支持 `status|reload|restart`，且 `restart` 实际执行的也是 `nginx -s reload`（recon2.txt）。

## 关键假设（可证伪）

1. **502 是 php-fpm 崩了/资源不够** —— **证伪**。站里根本没有 php-fpm 进程（`ports` 只有 22/80；`ps` 只有 nginx），nginx 配的是 `unix:/run/php/php-fpm.sock`，而该 socket 也不存在（recon5.txt 的 `run state` 里 `/run/naiwa-blog/` 只有 `state`，`/run/php/` 下无 socket 记录）→ 502 是「后端进程从未启动」。
2. **直接 `cat /srv/naiwa/flag` 拿旗** —— **证伪**。文件是 `root:www-data 0640`，`repair` 既不是 root 也不在 www-data 组；sudo 白名单只有两个 service 脚本，不含 `cat`（recon3.txt + recon1.txt）→ flag 必须由 www-data 身份的 PHP 进程读出。
3. **根因就是 ini 四项值 + 进程未起** —— **证实**。`config_ready()` 逐项等值比较这四项；改回四项后 `start` 一次成功（fix1.txt：`php-fpm started` / `runtime=ready`）。
4. **页面靠 nginx 自己判断 502** —— **证伪**。`lib.php` 有一份与脚本等价的独立判定，未达标时由 PHP 自己 `render_bad_gateway()` 吐 502 页面（详见「复盘要点」的陷阱 2）。
5. **`0xGame{test_flag}` 是真 flag** —— **证伪**。它是 `admin.php` 读不到文件时的兜底占位符，见下节源码与排除依据。

## 故障定位与修复（实际步骤与命令）

### 1. 先读 sudo 面：两个脚本就是全部攻击面

```bash
ssh repair@nc1.ctfplus.cn -p 18882 'id; sudo -l; sudo cat /etc/sudoers'
```

```text
uid=1000(repair) gid=1000(repair) groups=1000(repair)
Matching Defaults entries for repair on dep-...:
    env_reset, mail_badpass, secure_path=..., use_pty
User repair may run the following commands on dep-...:
    (root) NOPASSWD: /usr/local/sbin/service, /usr/local/sbin/php-fpm-service
===
sudo: a password is required
```

→ 白名单只有两个脚本，所以「怎么才算修好」必须**读脚本**而不是猜（见上文 `config_ready()`）。

### 2. 定位 502 的三段链

```bash
# 事故配置 + flag 权限
cat /srv/naiwa/config/service.ini; ls -l /srv/naiwa /srv/naiwa/config
# 后端到底在不在
ps -ef | head; ss -lntp
# 运行态 + socket 定义
cat /run/naiwa-blog/state; grep -n listen /usr/local/etc/php-fpm.d/www.conf
```

```text
[service]
mode = recovery
maintenance = on
listen = 127.0.0.1:8088
secret_backend = disabled
...
-rw-r----- 1 root     www-data   44 Oct 12 05:38 flag

LISTEN 0 128 0.0.0.0:22 0.0.0.0:*        # 只有 sshd 与 nginx:80
LISTEN 0 511 0.0.0.0:80 0.0.0.0:*

broken
listen = /run/php/php-fpm.sock
```

链子：`service.ini` 四项都不是 production 值 → 门禁不允许 `/usr/local/sbin/php-fpm-service` 启动 php-fpm（且当时它也没在跑） → `/run/php/php-fpm.sock` 不存在 → nginx `fastcgi_pass unix:...` 连不上 → **502**；同时状态文件被写成 `broken`。

### 3. 改回四项（写入命令原文记录缺失）

```bash
# 目标内容（fix1.txt 的 "--- new ini ---"）
cat > /srv/naiwa/config/service.ini <<'EOF'
[service]
mode = production
maintenance = off
listen = 0.0.0.0:80
secret_backend = enabled

[notes]
owner = naiwa
last_incident = archive worker lost its public route after a sleepy restart
EOF
```

> **记录缺失**：留档 `fix1.txt` 只保存了改后的 `--- new ini ---` 内容与后续输出，**没有**保存当时的写入命令本身（上面代码块是按留档内容重建的等价写法，非当时原命令）。`/srv/naiwa/config/` 目录属主是 `repair`（`drwxr-xr-x repair repair`），所以 repair 有权直接改。

### 4. 走白名单脚本启动，并看它自己回显的判定结果

```bash
sudo /usr/local/sbin/service php-fpm start
sudo /usr/local/sbin/service php-fpm status
cat /run/naiwa-blog/state
```

```text
[12-Oct-2026 05:41:04] NOTICE: fpm is running, pid 308
[12-Oct-2026 05:41:04] NOTICE: ready to handle connections
php-fpm started
--- status ---
php-fpm is running
config: /srv/naiwa/config/service.ini
mode=production
maintenance=off
listen=0.0.0.0:80
secret_backend=enabled
runtime=ready
--- state ---
ready
```

### 5. 拿 flag：登录 → admin.php

```bash
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1/                      # 200
curl -s -c c.txt -d 'username=admin&password=chocolate9' http://127.0.0.1/login.php
curl -s -b c.txt http://127.0.0.1/admin.php
curl -s http://127.0.0.1/api/status.php
```

```text
index:200
login:302 redirect:http://127.0.0.1/admin.php
0xGame{1c50f4c6-fede-47bc-999c-ea76a7b02af8}
--- status api ---
{
    "runtime": "ready",
    "ready": true,
    "gateway": "alive",
    "archive_backend": "online",
    "operator_note": "archive route restored"
}
```

（登录用的 curl 形态取自黑板 `f001.meta.repro`：`curl -c c.txt -d "username=admin&password=chocolate9" http://127.0.0.1/login.php` → `curl -b c.txt http://127.0.0.1/admin.php`，与 `fix2.txt` 输出 `login:302 redirect:http://127.0.0.1/admin.php` 一致。）

## 利用过程（最终有效路线）

1. `sudo -l` → 白名单只有 `/usr/local/sbin/service`、`/usr/local/sbin/php-fpm-service`；读脚本拿到 `config_ready()` 的四项门禁。
2. 确认 502 是「后端未起」而不是 nginx 故障：`ss -lntp` 只有 22/80，无 php-fpm 进程；nginx 走 `unix:/run/php/php-fpm.sock`；`/run/naiwa-blog/state` = `broken`。
3. 把 `/srv/naiwa/config/service.ini` 四项改成 `production / off / 0.0.0.0:80 / enabled`。
4. `sudo /usr/local/sbin/service php-fpm start` → `php-fpm started`，`runtime=ready`，`state=ready`。
5. 硬编码凭据 `admin / chocolate9` 登录 → 302 到 `/admin.php` → `<pre>` 内输出 flag。
6. 逐字节取证：`od -c /srv/naiwa/flag` 与页面输出对齐。

> 本地自检（先自检后取旗）：`api/status.php` 是最便宜的自检点 —— `ready=false` 时它返回 HTTP 502 且 `archive_backend:"unavailable"`，`ready=true` 时 200 + `"online"`（源码见 `src_small.txt` 的 `api/status.php`）。本次 `fix2.txt` 记录的是修后一次 200 + `online`。

## 失败与调整

| 尝试 | 结果 | 原因（判据） |
|---|---|---|
| `cat /srv/naiwa/flag` | 读不到 | `-rw-r----- 1 root www-data 44`；repair 无权限，且 sudo 白名单里没有 `cat`（recon3.txt + recon1.txt） |
| `sudo cat /etc/sudoers` 验白名单 | `sudo: a password is required` | 只允许那两个脚本，不允许多余命令（recon2.txt） |
| `nginx -T` 自测配置 | `nginx: the configuration file /etc/nginx/nginx.conf syntax is ok` 但 `[emerg] open() "/run/nginx.pid" failed (13: Permission denied)` | `/run/nginx.pid` 属 root，repair 无权；nginx master 由 pid 1 以 `-g daemon off` 持有 —— 这同时**排除**了「nginx 配置坏了」这条路，根因在后端（recon6.txt + recon3.txt） |
| 改配置前先 `service php-fpm restart` | **记录缺失** | 留档里没有改配置之前的 start/restart 输出。按脚本源码**推断**：此时 `config_ready` 不成立 → `exit 1`，只在 state 里写 `broken`（`recon2.txt` 的 `start_fpm()`） |
| 改完 ini 但不起进程 / 只起进程不改 ini | **记录缺失**（未单独回放） | **推断**：两种半修状态都仍然 502 —— 前者 socket 不存在（nginx 层 502），后者 PHP 侧 `service_ready()` 不成立走 `render_bad_gateway()`（app 层假 502） |

> 死路候选（机器可抽）：**「nginx 侧问题」路线** → 判据 `nginx -T` 的 `open() "/run/nginx.pid" failed (13: Permission denied)`（recon6.txt）+ `nginx: configuration file ... syntax is ok`；反向证据 `ss -lntp` 显示 80 在听、无 php-fpm（recon3/4）。

## 复盘要点

### 叙事线：这是一次「AI 运维改配置」事故

题面把事故写死在配置的 `[notes]` 里：

```
last_incident = archive worker lost its public route after a sleepy restart
```

对应博客正文（`lib.php` 的 posts 数据）里那几篇碎碎念：第 2 篇「之前有人临时改过几项配置，改的时候说得很轻松，收尾没人管。模式还是临时的，维护开关没翻回去，入口地址写得像只给屋里人看」、第 4 篇「站点内部差不多已经能用了，外面却还挂着『维护中』」、第 7 篇「不是重启按钮坏了，是前面的条件没改完……服务启动前会检查这些东西，有一项不对就直接拒绝」。**散文和配置逐项对得上**（recovery ↔ 临时模式、maintenance=on ↔ 维护牌、127.0.0.1:8088 ↔ 只有本机可见的入口、secret_backend=disabled ↔ 后台抽屉没接上），所以即使不看脚本也能猜到要改哪几项；但**能改对**靠的是脚本里的等值判定，不是文案。

### 四门检查表（`config_ready()` 逐项等值比较）

| # | 键 | 期望值 | 事故值 | 事故时的后果 |
|---|---|---|---|---|
| 1 | `mode` | `production` | `recovery` | 门禁不过 → 拒绝启动 php-fpm |
| 2 | `maintenance` | `off` | `on` | 同上；语义上等于把「维护中」牌子挂着 |
| 3 | `listen` | `0.0.0.0:80` | `127.0.0.1:8088` | 同上；等于只把门开在屋里 |
| 4 | `secret_backend` | `enabled` | `disabled` | 同上；后端「抽屉」链路关闭 |

外加第 0 条隐式门：状态文件 `/run/naiwa-blog/state` 必须为 `ready`。**注意页面上还有一份同样的四门判定**（`lib.php: service_ready()` = state==ready 且四项全等），所以「配置达标」与「网页不 502」是两套条件、同一套值。

### 两个 fallback 陷阱

1. **`admin.php` 的假 flag 兜底**（`src_small.txt`）：
   ```php
   $secret = trim((string)@file_get_contents('/srv/naiwa/flag'));
   if ($secret === '') {
       $secret = '0xGame{test_flag}';   // ← 读不到就静默输出这个占位符
   }
   ```
   它是完整 `0xGame{...}` 形状，**误报成本极高**。排除办法：
   - 串形与长度：真串是 UUID 形，`0xGame{`(7) + UUID(36) + `}`(1) = **44 字符**，与 `ls -l` 报的 44 字节、`od -c` 的 `0000055`（45，含结尾 `\n`）一致；
   - 直接读原文件字节流做 anchor（见下节取证），不看网页二次渲染。
2. **app 层「假 502」**（`src_lib.txt` 的 `render_bad_gateway()`）：`index.php` / `login.php` / `admin.php` / `post.php` / `api/status.php` 在 `!service_ready()` 时自己返回 502，且页面里硬编码了 `nginx/1.26.3` 字样 —— 和 nginx 真 502（连不上 fastcgi socket）**外观几乎一样**，只有页脚/来源不同。判据：nginx 层 502 在 `/srv/naiwa/logs/error.log` 里有 `connect() to unix:/run/php/php-fpm.sock failed` 一类记录、且 `state` 文件与「php-fpm 进程是否在跑」相反；app 层 502 是「php-fpm 在跑但四项不达标」。本次观察到的日志文件在事故时是 0 字节（recon3.txt）—— 记录缺失，这条判据没有实测记录，属于从源码得出的**推断**。
   > 附带一个同源的真陷阱：脚本自己的 `write_state()` 把 `broken` 当默认值，`stop_fpm` 与门禁不过都会写 `broken` —— 所以 `state=broken` **不能**只当作「进程没跑」的证据，它同时表示「四项没全过」。只重启不修配置会反复回到 `broken`。

## 证据与产物路径

- `work/nrk-web/recon1.txt` — SSH 身份 + sudo 白名单原始输出
- `work/nrk-web/recon2.txt` — `/usr/local/sbin/{service,php-fpm-service}` 源码（**门禁来源**）+ `ls sbin` + sudoers 拒绝
- `work/nrk-web/recon3.txt` — `/srv/naiwa` 目录与权限（flag 44 字节 0640）、`service.ini` 事故原文、nginx 进程表
- `work/nrk-web/recon4.txt` — `/var/www/html` 站点清单、`ss -lntp` 端口、php-fpm 配置目录
- `work/nrk-web/recon5.txt` — `www.conf` 的 `listen`、`/run/naiwa-blog/state`=`broken`、`grep secret/naiwa` 命中 `.profile` 值班提示
- `work/nrk-web/recon6.txt` — 生效 `nginx.conf`（`fastcgi_pass unix:/run/php/php-fpm.sock`）、`nginx -T` 权限失败
- `work/nrk-web/src_small.txt` — `index/login/admin/post/api-status` 源码（**硬编码 `chocolate9` 与 `0xGame{test_flag}` 兜底**）
- `work/nrk-web/src_lib.txt` — `lib.php`（`service_ready()` 四门 + `render_bad_gateway()`）
- `work/nrk-web/fix1.txt` — 改后 ini + `php-fpm started` + `status`/`state`
- `work/nrk-web/fix2.txt` — 进程表、`index:200`、`login:302` + **flag**、status API JSON
- `work/nrk-web/verify_bytes.txt` — `od -c` 字节级 flag + 页面 `<pre>` 上下文
- `board/projects/nrk-web/` — 黑板：`g001`（目标）、`f001`（unverified）、`f002`（verified）+ `f002 --satisfies--> g001`，`confirmed` 记于 `log.jsonl`

## 结果与验证方法

1. **本地自检**：`sudo /usr/local/sbin/service php-fpm status` → `php-fpm is running` / `runtime=ready`（fix1.txt）；`curl -s http://127.0.0.1/api/status.php` → `"ready": true, "archive_backend": "online"`（fix2.txt）。
2. **远端取旗**：`curl -c c.txt -d 'username=admin&password=chocolate9' http://127.0.0.1/login.php` → 302；`curl -b c.txt http://127.0.0.1/admin.php` → `<pre>` 内 flag（fix2.txt）。
3. **取证（逐字节）**：`verify_bytes.txt`
   ```text
   0000000   0   x   G   a   m   e   {   1   c   5   0   f   4   c   6   -
   0000020   f   e   d   e   -   4   7   b   c   -   9   9   9   c   -   e
   0000040   a   7   6   a   7   b   0   2   a   f   8   }  \n
   0000055
   ---- context ----
   <pre>0xGame{1c50f4c6-fede-47bc-999c-ea76a7b02af8}</pre>
   ```
   两条记录（`fix2.txt` 的页面输出、`verify_bytes.txt` 的字节流）互为独立来源且一致；黑板 `f002` 的 `verified_by: verbatim` 即基于此。**注意一处实测差异**：`ls -l` 报 44 字节而 `od -c` 报 45（`0000055`）—— 差在结尾的 `\n`，`admin.php` 用 `trim()` 后再输出，所以网页上得到的是 44 字符的 flag（这点差异不影响结果，如实记录）。
4. **回执口径**：黑板 `confirmed` 由 operator 写下（`note`: 「operator 明确要求写 WP → 视为已确认」），留档中**没有**平台计数式回执（`fgs confirm` 输出未落盘）。因此本文口径为：**已解出、经 operator 在黑板确认为本题 flag**；是否已被平台判分系统接受，**记录缺失**。

## exp

```bash
#!/usr/bin/env bash
# 保存路径：work/nrk-web/exp.sh（★ 记录缺失：解题当时未落盘独立 exp 脚本，此为按留档重建的等价复现）
# 一句话：修 service.ini 四门 + 白名单脚本启动 php-fpm + 登录读 admin.php 并字节级取证
set -e
HOST=nc1.ctfplus.cn; PORT=18882; USER=repair

ssh -p "$PORT" "$USER@$HOST" 'bash -s' <<'REMOTE'
set -e
# 0) 事故现场（只读取证）
echo "== before =="
sudo /usr/local/sbin/service php-fpm status
cat /run/naiwa-blog/state; ls -l /srv/naiwa/flag; ss -lntp

# 1) 四门达标
cat > /srv/naiwa/config/service.ini <<'EOF'
[service]
mode = production
maintenance = off
listen = 0.0.0.0:80
secret_backend = enabled

[notes]
owner = naiwa
last_incident = archive worker lost its public route after a sleepy restart
EOF

# 2) 白名单脚本启动（它会写 /run/naiwa-blog/state=ready）
sudo /usr/local/sbin/service php-fpm start
sudo /usr/local/sbin/service php-fpm status
cat /run/naiwa-blog/state

# 3) 自检 + 取旗
curl -s http://127.0.0.1/api/status.php
curl -s -o /dev/null -w 'index:%{http_code}\n' http://127.0.0.1/
curl -s -c /tmp/c.txt -d 'username=admin&password=chocolate9' \
     -o /dev/null -w 'login:%{http_code} %{redirect_url}\n' http://127.0.0.1/login.php
curl -s -b /tmp/c.txt http://127.0.0.1/admin.php

# 4) 字节级取证（对照 flag 串长度 44 与 \n）
od -c /srv/naiwa/flag
REMOTE
```

## 最终 Flag

```
0xGame{1c50f4c6-fede-47bc-999c-ea76a7b02af8}
```

**验证方法**：修复后以 `admin / chocolate9` 登录 `login.php` 得 302 → `/admin.php`（`admin.php` 以 www-data 身份读 `root:www-data 0640` 的 `/srv/naiwa/flag`，`trim()` 后填进 `<pre>`），输出落在 `work/nrk-web/fix2.txt`；字节级独立取证落在 `work/nrk-web/verify_bytes.txt`（`od -c` 全文 + `<pre>` 上下文一致）。黑板 `f002` 标注 `confidence: verified`、`verified_by: verbatim`，来源文件 `work/nrk-web/fix2.txt`。**回执口径**：operator 在黑板写下 `confirmed`（视为已确认），平台判分回执在留档中缺失。

当前：对象=`nrk-web` 事故机（service.ini 四项 + php-fpm 未启动） / 结果=博客恢复、flag=`0xGame{1c50f4c6-fede-47bc-999c-ea76a7b02af8}` 已取并字节级核验 / 下一步=归档 WP（本题闭环，重放可用 `exp` 段脚本）
