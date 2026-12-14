# 流量分析：`tshark` 过滤器速查（Wireshark 过滤器同语法）

> **来源**：`CTF-skills` 合集 `wireshark-analysis/SKILL.md`（社区供稿，**无 LICENSE 声明** → 只取事实性内容，
> 按本机实况重写）。
> ⚠ **适配**：上游是 **Wireshark GUI** 工作流（File → Export Objects、Statistics 菜单、快捷键）。
> **本机没有 GUI Wireshark**，只有 `tshark`（命令行）与 `pcapmap`。**显示过滤器的语法完全一样**，
> 所以本篇把"点菜单"全换成 `-Y` / `-z` 命令——这样做题还更快、更可复现。

---

## 〇 ★ 第一件事：跑 `pcapmap`

```bash
pcapmap cap.pcap                # 一条命令给七块面板
pcapmap cap.pcap --export out/  # 顺带把对象（HTTP 传输的文件）导出
```

它直接给：基本画像 / 协议分层 / TCP 会话（内外网标注）/ **明文凭据**（FTP USER·PASS 与 230·530 配对）/
**文件传输**（声明大小 vs 实际 / 中断 / REST 断点续传）/ 异常与隧道迹象（DNS 长名·ICMP 载荷·TLS 体积）/ 自动下一步提示。

> **2026-10-10 实测**：一道 FTP 题的活儿，手敲十几条 `tshark` 才能凑齐，`pcapmap` 一条命令给全。
> **所以：先 `pcapmap`，再决定要不要手敲 `tshark`。**

---

## 一、基本用法

```bash
capinfos cap.pcap                                    # 文件画像（时长/包数/字节数/时间范围）
tshark -r cap.pcap -q -z io,phs                      # 协议分层统计
tshark -r cap.pcap -Y "<显示过滤器>"                  # ★ -Y = 显示过滤器（和 Wireshark GUI 完全一样）
tshark -r cap.pcap -Y "<filter>" -T fields -e <字段>  # 只出字段（适合喂脚本）
tshark -r cap.pcap -z follow,tcp,ascii,<stream>      # 跟随流（= GUI 的 Follow Stream）
tshark -r cap.pcap --export-objects http,out/        # 导出 HTTP 对象（= GUI 的 Export Objects）
```

**记住一个映射**：

| GUI 操作 | 命令行等价 |
|---|---|
| 显示过滤器栏 | `-Y "..."` |
| Follow → TCP/HTTP Stream | `-z follow,tcp,ascii,N` |
| File → Export Objects → HTTP | `--export-objects http,out/` |
| Statistics → Protocol Hierarchy | `-z io,phs` |
| Statistics → Conversations | `-z conv,tcp` |
| Statistics → HTTP → Requests | `-z http,tree` |
| Expert Information | `-z expert` |

---

## 二、显示过滤器速查（★ 直接抄）

### 地址与端口

```
ip.addr == 192.168.1.1              # 双向
ip.src == 192.168.1.1               # 只源
ip.dst == 192.168.1.1               # 只目的
tcp.port == 80                      # TCP 端口
udp.port == 53
tcp.dstport == 443
tcp.srcport == 22
```

### 协议

```
http                                https || ssl || tls
dns                                 ftp
ssh                                 icmp
arp                                 dhcp
smb || smb2                         kerberos || ldap
smtp || pop || imap
```

### TCP 标志位（连会话状态都能筛）

```
tcp.flags.syn == 1                          # 有 SYN
tcp.flags.syn == 1 && tcp.flags.ack == 0    # ★ 纯 SYN = 连接尝试（扫描探测）
tcp.flags.reset == 1                        # RST（被拒/重置）
tcp.flags.fin == 1                          # FIN（正常关闭）
```

### 内容（★ 找 flag/凭据的主力）

```
frame contains "password"            # 任意帧里含字符串
frame contains "flag"                # ★ 先干这个
http.request.uri contains "login"
tcp contains "GET"
http.request.method == "POST"
```

### 分析与异常

```
tcp.analysis.retransmission          # 重传
tcp.analysis.duplicate_ack           # 重复 ACK
tcp.analysis.zero_window             # 零窗口（流控/被卡住）
tcp.analysis.flags                   # 所有带 `[TCP Analysis Flags]` 的包
dns.flags.rcode != 0                 # DNS 错误（★ DNS 隧道/域名生成算法常见）
```

### 逻辑组合

```
ip.addr == 10.0.0.5 && tcp.port == 80
dns || http
!(arp || icmp)
(ip.src == 10.0.0.1 || ip.src == 10.0.0.2) && tcp.port == 443
```

---

## 三、典型场景（照着抄）

### 1 · 找明文凭据

```bash
pcapmap cap.pcap                                  # ★ FTP 凭据它直接给配对结果
tshark -r cap.pcap -Y 'ftp || http.authorization || http.cookie'
tshark -r cap.pcap -Y 'frame contains "password"' -T fields -e frame.number -e http.file_data
# HTTP Basic 认证可以直接解
tshark -r cap.pcap -Y 'http.authorization' -T fields -e http.authorization
```

### 2 · 提取传输的文件

```bash
tshark -r cap.pcap --export-objects http,out/     # HTTP
tshark -r cap.pcap --export-objects smb,out/      # SMB
tshark -r cap.pcap --export-objects tftp,out/     # TFTP
ls -l out/ ; file out/*
```

### 3 · 跟随一条流看全对话

```bash
tshark -r cap.pcap -q -z conv,tcp                 # 先列出会话，拿到 stream 号
tshark -r cap.pcap -q -z follow,tcp,ascii,3       # 跟随 3 号流（ascii 或 raw）
```

### 4 · 找 C2 / 隧道迹象（★ 这节最像"题眼"）

```bash
# DNS 隧道：超长/高频的子域名
tshark -r cap.pcap -Y 'dns' -T fields -e dns.qry.name | awk '{print length($0), $0}' | sort -rn | head -20

# ICMP 载荷（正常 ping 的载荷是固定模式；隧道会带数据）
tshark -r cap.pcap -Y 'icmp' -T fields -e data.data | head

# 固定间隔的"心跳"（beacon）
tshark -r cap.pcap -T fields -e frame.time_relative -e ip.src -e ip.dst -e tcp.dstport \
  | awk 'NR>1{print $2,$3,$4}'
# 用 pcapmap 的"异常与隧道迹象"面板更快

# 只有一条流、体积异常大 / 时间规律 → 疑似 C2
tshark -r cap.pcap -q -z conv,tcp | head -20
```

### 5 · TLS 解密（有密钥日志时）

```bash
# 若题目给了 SSLKEYLOGFILE 或服务器私钥
tshark -r cap.pcap -o tls.keylog_file:sslkeylog.txt -Y http
tshark -r cap.pcap -o tls.keys_list:"10.0.0.1,443,http,server.key" -Y http
```
> 没有密钥就**别指望解密**：改走"体积/时序/SNI"这类元数据路线（见 `network-advanced.md` 的包间隔时序编码）。

### 6 · USB / 外设流量（CTF 高频）

```bash
tshark -r usb.pcap -Y 'usb.capdata' -T fields -e usb.capdata | head    # HID 原始数据
tshark -r usb.pcap -z io,phs                                            # 先看有没有 usb 层
```
> 详见 `peripheral-capture.md`（鼠标/键盘/画笔的重建）。

---

## 四、导出选项对照

```bash
tshark -r cap.pcap -Y "<filter>" -w out.pcap              # 导出筛选后的子集（= Export Specified Packets）
tshark -r cap.pcap --export-objects http,out/             # 导出对象（= Export Objects → HTTP）
tshark -r cap.pcap -T fields -e frame.number -e ip.src > f.tsv   # 导出为表格（= Export Dissections → CSV）
tshark -r cap.pcap -T json > cap.json                     # JSON（喂脚本）
tshark -r cap.pcap -V > cap.txt                           # 完整 dissection 文本（很大，先筛再导）
```

---

## 五、坑

- **一上来就 `-V` 看全文** → 几百 MB 文本淹死自己。**先 `capinfos` + `-z io,phs` + `-Y` 收窄**。
- **忘了 `-Y`（显示过滤器）和 `-f`（捕获过滤器）的区别**：`-f` 只在抓包时生效，**对已有 pcap 无效**。
  对已有文件只想筛 → 一律 `-Y`。这是最常见的"过滤为什么不生效"。
- **`frame contains "flag"` 大小写敏感**：试 `"FLAG"`、`"Flag"`，或者用 `matches` 配正则。
- **`--export-objects` 不导出"重组后的流"**：分片/有缺损的文件导出来是坏的 → 用 `-z follow` 手工拿。
- **下载/上传的是加密的 lot** → 别硬解，先看有没有明文协议混在里面（多数 CTF 题有）。
- **本机没有 GUI Wireshark** → 不要写"打开 Wireshark 点开…"的步骤，全部转成 `tshark -Y`。

## 相关

- 一键画像：`pcapmap`（★ 第一件事）
- 基础/进阶流量：`network.md`、`network-advanced.md`（包间隔时序编码、TLS keylog）
- 外设：`peripheral-capture.md`、`signals-and-hardware.md`
- 工控协议：`ics-protocols.md`
- 研判方法论（告警→时间线→是否落地）：`traffic-triage.md`
