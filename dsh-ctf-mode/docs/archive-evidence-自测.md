# archive-evidence.mjs 自测报告

- 生成时间：2026-10-19T08:10:45.889Z
- node：v24.20.0（win32/x64）
- 工具版本：archive-evidence v1
- 临时工作区：`C:\LMSTemp\archive-selftest-swDUSZ\ws`（模拟真实工作区 `D:\AI\deepseek harness\dsh666`）
- 归档根：`C:\LMSTemp\archive-selftest-swDUSZ\archive-out`（**在工作区之外** —— 这正是本工具存在的理由）
- 独立交叉验证：python zipfile（`C:\Users\幺零零\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe`）

## 1 造一份「题目证据」

```text
exp/seusus-ctf/389/raw/answer.txt
exp/seusus-ctf/389/raw/notes.md
exp/seusus-ctf/389/raw/sub/blob.bin     (4096 B 随机字节，模拟二进制证据 ⇒ store)
exp/seusus-ctf/389/raw/sub/trace.log    (14 KB 重复文本，模拟日志/回显 ⇒ deflate)
exp/seusus-ctf/389/STATUS.md             (第二份 --src)
```

| 文件 | size | sha256（前 16） |
|---|---|---|
| exp/seusus-ctf/389/raw/answer.txt | 31 | 9520a31d54f1a324… |
| exp/seusus-ctf/389/raw/notes.md | 90 | f204d47ca928032c… |
| exp/seusus-ctf/389/raw/sub/blob.bin | 4096 | 4794399e8fefa888… |
| exp/seusus-ctf/389/raw/sub/trace.log | 15600 | c34367dcb5d52f54… |
| exp/seusus-ctf/389/STATUS.md | 30 | 94319b1a725067c3… |

## 2 首次归档

```powershell
node bin/archive-evidence.mjs --qid 389 --src exp\seusus-ctf\389\raw --src exp\seusus-ctf\389\STATUS.md --root "C:\LMSTemp\archive-selftest-swDUSZ\ws" --out "C:\LMSTemp\archive-selftest-swDUSZ\archive-out"
```

```text
[✓] 已归档 5 个文件（19847 B）→ C:\LMSTemp\archive-selftest-swDUSZ\archive-out\389\389_evidence_20261019-1610.zip
    zip sha256：3c3dfdf1f3618f595d46d3e637d9ab33ae83ff25fc8b69fe769daea88c66d2f4
    核对索引：C:\LMSTemp\archive-selftest-swDUSZ\archive-out\389\index.json
    （归档根在工作区之外 ✅ —— 工作区被清也不影响这份证据）
```

- 文件名符合 `<qid>_evidence_<yyyymmdd-HHMM>.zip` ⇒ ✅（389_evidence_20261019-1610.zip）
- 落在 `<out>/<qid>/` 下 ⇒ ✅
- 打印了 zip sha256 ⇒ ✅（3c3dfdf1f3618f595d46d3e637d9ab33…）

→ PASS · 首次归档 + 命名 + sha256 · → 389_evidence_20261019-1610.zip

## 3 zip 里有什么（包含 ARCHIVE.json 与全部源文件）

| zip 内路径 | 方法 | 压缩后 | 原始 | CRC |
|---|---|---|---|---|
| ARCHIVE.json | deflate | 655 | 1691 | ✓ |
| files/exp/seusus-ctf/389/STATUS.md | store | 30 | 30 | ✓ |
| files/exp/seusus-ctf/389/raw/answer.txt | store | 31 | 31 | ✓ |
| files/exp/seusus-ctf/389/raw/notes.md | store | 90 | 90 | ✓ |
| files/exp/seusus-ctf/389/raw/sub/blob.bin | store | 4096 | 4096 | ✓ |
| files/exp/seusus-ctf/389/raw/sub/trace.log | deflate | 106 | 15600 | ✓ |

`ARCHIVE.json` 的字段（逐字）：

```json
{
 "tool": "archive-evidence.mjs",
 "version": 1,
 "qid": "389",
 "packedAt": "2026-10-19T08:10:45.903Z",
 "packedAtLocal": "2026-10-19 16:10:45",
 "root": "C:\\LMSTemp\\archive-selftest-swDUSZ\\ws",
 "archiveRoot": "C:\\LMSTemp\\archive-selftest-swDUSZ\\archive-out",
 "contentId": "ee100f642067b1736ecc8484dc6b4923d5080156c3137dea1632dee6c16f8ee7",
 "sources": [
  {
   "arg": "exp\\seusus-ctf\\389\\raw",
   "abs": "C:\\LMSTemp\\archive-selftest-swDUSZ\\ws\\exp\\seusus-ctf\\389\\raw",
   "kind": "dir"
  },
  {
   "arg": "exp\\seusus-ctf\\389\\STATUS.md",
   "abs": "C:\\LMSTemp\\archive-selftest-swDUSZ\\ws\\exp\\seusus-ctf\\389\\STATUS.md",
   "kind": "file"
  }
 ],
 "fileCount": 5,
 "totalBytes": 19847,
 "files": [
  {
   "path": "exp/seusus-ctf/389/STATUS.md",
   "size": 30,
   "sha256": "94319b1a725067c3871066c3981b07479b1d63bd2cdbfaef828b18ab95cb5f4a",
   "mtime": "2026-10-19T08:10:45.889Z"
  },
  {
   "path": "exp/seusus-ctf/389/raw/answer.txt",
   "size": 31,
   "sha256": "9520a31d54f1a324ec29c337857a47fe30bdbcf42df95b60002abd63e1255755",
   "mtime": "2026-10-19T08:10:45.887Z"
  },
  "…（其余同类条目省略）"
 ]
}
```

- qid / 源根 / 打包时间 / 每个文件的「相对路径 + size + sha256」齐备 ⇒ ✅
- zip 内条目数 = 6（1 份 ARCHIVE.json + 5 个源文件）⇒ ✅
- 压缩方式两条路径都走到：deflate 1 个（可压缩的 trace.log/清单）、store 4 个（随机 blob.bin）⇒ ✅

→ PASS · ARCHIVE.json 内容完整 · 5 个源文件 + 1 份清单，deflate/store 各有用到

## 4 幂等：同样内容再归档一次不重复造包

```powershell
node bin/archive-evidence.mjs --qid 389 --src exp\seusus-ctf\389\raw --src exp\seusus-ctf\389\STATUS.md --root "C:\LMSTemp\archive-selftest-swDUSZ\ws" --out "C:\LMSTemp\archive-selftest-swDUSZ\archive-out"
```

```text
[=] 内容未变（contentId ee100f642067b173…），不重复打包。
    已有归档：C:\LMSTemp\archive-selftest-swDUSZ\archive-out\389\389_evidence_20261019-1610.zip
    zip sha256：3c3dfdf1f3618f595d46d3e637d9ab33ae83ff25fc8b69fe769daea88c66d2f4
    需要重打时加 --force。
```

- 返回状态 = `duplicate`（要求 duplicate）⇒ ✅
- 目录里 zip 个数 = 1（要求仍是 1）⇒ ✅
- 打印的 sha256 与首次一致 ⇒ ✅

→ PASS · 幂等（同内容不重打） · 内容指纹相同即复用已有 zip

## 5 `--force`：内容没变也重打一份（旧包保留）

```powershell
node bin/archive-evidence.mjs --qid 389 --src ... --root "C:\LMSTemp\archive-selftest-swDUSZ\ws" --out "C:\LMSTemp\archive-selftest-swDUSZ\archive-out" --force
```

```text
[!] --force：忽略已有归档 389_evidence_20261019-1610.zip，按当前内容重新打包。
[✓] 已归档 5 个文件（19847 B）→ C:\LMSTemp\archive-selftest-swDUSZ\archive-out\389\389_evidence_20261019-1610-2.zip
    zip sha256：f131cd497d0aebdffecd10d2f8e07aa928b4a9067340b2ca24cb303b545692a6
    核对索引：C:\LMSTemp\archive-selftest-swDUSZ\archive-out\389\index.json
    （归档根在工作区之外 ✅ —— 工作区被清也不影响这份证据）
```

- 状态 = `forced`（要求 forced）⇒ ✅
- contentId 与首次相同（内容确实没变）⇒ ✅
- 目录里 zip 个数 = 2（要求 2：新包另存，旧包不删）⇒ ✅

→ PASS · --force 重打 · 同内容强制重打，旧包保留

## 6 内容变了：指纹变、新包另存（旧包仍是旧证据的凭证）

给 `answer.txt` 追加一行（模拟「赛后补充了一条证据」），再归档一次（**不用** --force）：

```text
[✓] 已归档 5 个文件（19873 B）→ C:\LMSTemp\archive-selftest-swDUSZ\archive-out\389\389_evidence_20261019-1610-3.zip
    zip sha256：79113d41e471e62e0b75107aa923982524c92306a0fcbaf4ca2c8f9a575923ab
    核对索引：C:\LMSTemp\archive-selftest-swDUSZ\archive-out\389\index.json
    （归档根在工作区之外 ✅ —— 工作区被清也不影响这份证据）
```

- contentId 变了 ⇒ ✅（ee100f642067… → 497baf1d877c…）
- 状态 = `created`（要求 created）⇒ ✅
- 目录里 zip 个数 = 3（要求 3）⇒ ✅
- 新包 sha256 与前两个都不同 ⇒ ✅

→ PASS · 内容变更产生新包 · 旧包不动，新指纹 → 新 zip

## 7 `--verify`：拿 zip 就能独立复算（逐条 CRC + 与 ARCHIVE.json 对 sha256）

```powershell
node bin/archive-evidence.mjs --verify "389_evidence_20261019-1610.zip"
```

```text
zip: C:\LMSTemp\archive-selftest-swDUSZ\archive-out\389\389_evidence_20261019-1610.zip
zip sha256: 3c3dfdf1f3618f595d46d3e637d9ab33ae83ff25fc8b69fe769daea88c66d2f4
条目数: 6
qid=389  打包时间=2026-10-19 16:10:45  源根=C:\LMSTemp\archive-selftest-swDUSZ\ws
文件（逐条对 sha256）：
  ✓ exp/seusus-ctf/389/STATUS.md  30 B  94319b1a725067c3…
  ✓ exp/seusus-ctf/389/raw/answer.txt  31 B  9520a31d54f1a324…
  ✓ exp/seusus-ctf/389/raw/notes.md  90 B  f204d47ca928032c…
  ✓ exp/seusus-ctf/389/raw/sub/blob.bin  4096 B  4794399e8fefa888…
  ✓ exp/seusus-ctf/389/raw/sub/trace.log  15600 B  c34367dcb5d52f54…
[✓] 校验通过：每个文件都与 ARCHIVE.json 逐字节一致
```

- 校验结论 = 通过 ⇒ ✅（对的是**第一份** zip：5 个文件、当时的内容）

→ PASS · --verify 自校验 · 6 个条目全部 CRC 通过

## 8 负控：把 zip 里的字节改掉，`--verify` 必须报错（否则这工具等于没校验）

- 篡改方式：blob.bin 包体第 100 字节取反（offset 1219，method=store）
- `--verify` 结论 = [✗] 报错 ⇒ ✅
- 报错内容：`files/exp/seusus-ctf/389/raw/sub/blob.bin: CRC/长度不符 / exp/seusus-ctf/389/raw/sub/blob.bin: sha256/size 与 ARCHIVE.json 不符`

→ PASS · 负控：篡改必被检出 · CRC + sha256 双层，改一个字节即报错

## 9 独立交叉验证（python 的 zipfile + hashlib，换一套实现读同一个包）

```text
zipfile.testzip() = OK（全部条目 CRC 正确）
names = 6 entries
qid = 389 | packedAt = 2026-10-19T08:10:45.903Z | fileCount = 5
exp/seusus-ctf/389/STATUS.md                       30 B  sha256=94319b1a725067c3  OK
exp/seusus-ctf/389/raw/answer.txt                  31 B  sha256=9520a31d54f1a324  OK
exp/seusus-ctf/389/raw/notes.md                    90 B  sha256=f204d47ca928032c  OK
exp/seusus-ctf/389/raw/sub/blob.bin              4096 B  sha256=4794399e8fefa888  OK
exp/seusus-ctf/389/raw/sub/trace.log            15600 B  sha256=c34367dcb5d52f54  OK
```

- python 的 zipfile 读同一个包：条目数、qid、逐文件 sha256 全部吻合 ⇒ ✅
- 意义：不依赖我手写的 zip 读代码 —— **两套独立实现**给出同一结论，才算证据。

→ PASS · python zipfile 交叉验证 · zipfile.testzip() 全过 + 每个文件 sha256 吻合

## 10 归档索引 `index.json`（谁在什么时候存了什么）

```json
{
 "version": 1,
 "qid": "389",
 "archives": [
  {
   "contentId": "ee100f642067b1736ecc8484dc6b4923d5080156c3137dea1632dee6c16f8ee7",
   "zip": "389_evidence_20261019-1610.zip",
   "zipSha256": "3c3dfdf1f3618f595d46d3e637d9ab33ae83ff25fc8b69fe769daea88c66d2f4",
   "at": "2026-10-19T08:10:45.903Z",
   "fileCount": 5,
   "totalBytes": 19847,
   "forced": false
  },
  {
   "contentId": "ee100f642067b1736ecc8484dc6b4923d5080156c3137dea1632dee6c16f8ee7",
   "zip": "389_evidence_20261019-1610-2.zip",
   "zipSha256": "f131cd497d0aebdffecd10d2f8e07aa928b4a9067340b2ca24cb303b545692a6",
   "at": "2026-10-19T08:10:45.925Z",
   "fileCount": 5,
   "totalBytes": 19847,
   "forced": true
  },
  {
   "contentId": "497baf1d877cad152a1a393523d979b667b9c2fb989be0b5f000c46c9f1e0a34",
   "zip": "389_evidence_20261019-1610-3.zip",
   "zipSha256": "79113d41e471e62e0b75107aa923982524c92306a0fcbaf4ca2c8f9a575923ab",
   "at": "2026-10-19T08:10:45.940Z",
   "fileCount": 5,
   "totalBytes": 19873,
   "forced": false
  }
 ],
 "updatedAt": "2026-10-19T08:10:45.940Z"
}
```

- 索引里三条记录（首次 / --force 重打 / 内容变更后的新包），各带 contentId 与 zipSha256 ⇒ ✅

→ PASS · 索引可审计 · contentId → zip 名 → zip sha256 一一对应

## 11 并发加固：两个进程同时归档同一题（索引不能丢记录、zip 不能撞名覆盖）

```powershell
# A / B 内容不同，同时归档进同一个 <out>/900/index.json
node bin/archive-evidence.mjs --qid 900 --src exp\race\900\A --root "C:\LMSTemp\archive-selftest-swDUSZ\ws" --out "C:\LMSTemp\archive-selftest-swDUSZ\archive-out"
node bin/archive-evidence.mjs --qid 900 --src exp\race\900\B --root "C:\LMSTemp\archive-selftest-swDUSZ\ws" --out "C:\LMSTemp\archive-selftest-swDUSZ\archive-out"
```

- 两个子进程 exit=0；index.json 记录数 = 2（要求 2）；zip 个数 = 2（要求 2）；不同 contentId = 2（要求 2）⇒ ✅
- 每个 zip 都能独立校验 ⇒ ✅

→ PASS · 并发归档不丢索引记录 · 两进程同时归档 ⇒ 2 条索引 + 2 个 zip，各自可校验

## 12 锁：被占时拒绝写索引，残留锁能自动回收

- 锁被活进程占着：子进程 exit=1，报「等锁超时」，且**没有**产生 index.json ⇒ ✅
  报错原文：`[✗] 等锁超时（400ms）：C:\LMSTemp\archive-selftest-swDUSZ\archive-out\901\index.json.lock`
- 残留锁（pid 999999 已死、锁龄 60s）：子进程 exit=0，自动清锁并写入索引 ⇒ ✅

→ PASS · 锁生效 + 残留锁回收 · 抢不到锁就不写；持有者死掉的锁 10s 后自动回收

## 结论

| # | 验收项 | 结果 |
|---|---|---|
| 1 | 首次归档 + 命名 + sha256 | ✅ PASS |
| 2 | ARCHIVE.json 内容完整 | ✅ PASS |
| 3 | 幂等（同内容不重打） | ✅ PASS |
| 4 | --force 重打 | ✅ PASS |
| 5 | 内容变更产生新包 | ✅ PASS |
| 6 | --verify 自校验 | ✅ PASS |
| 7 | 负控：篡改必被检出 | ✅ PASS |
| 8 | python zipfile 交叉验证 | ✅ PASS |
| 9 | 索引可审计 | ✅ PASS |
| 10 | 并发归档不丢索引记录 | ✅ PASS |
| 11 | 锁生效 + 残留锁回收 | ✅ PASS |

**全部通过**：打包命名正确、ARCHIVE.json 字段齐备、同内容幂等不重打、`--force` 另存新包、`--verify` 可独立复算、篡改必被检出、python 的 zipfile 交叉验证吻合、索引可审计、多进程并发归档不丢索引/不撞名、抢不到锁时拒绝裸写且残留锁可自动回收。

### 复跑方式

```powershell
node bin\archive-evidence.mjs --selftest                          # 控制台看结果
node bin\archive-evidence.mjs --selftest --md-out docs\archive-evidence-自测.md   # 重新生成本文件
```

（本报告由 `node bin/archive-evidence.mjs --selftest --md-out` 自动生成，表格里的 sha256 是本次实跑值。）
