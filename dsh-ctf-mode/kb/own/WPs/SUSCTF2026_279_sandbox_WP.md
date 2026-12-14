# SUSCTF@2026 正赛 279 «sandbox»（Pwn/Medium 600）完整题解

**flag：`susctf{SECcoMp_UsErN0t1fY-TOctoU23ee203f5}`**（远程 `/flag`，第 1 次连接即取到）

## 0. 一句话
出题人自己写了一个 **seccomp USER_NOTIF 用户态监督者**去审查沙箱里的 `open()` 路径串
（黑名单 `flag`/`proc`/`dev`），审完回 `SECCOMP_USER_NOTIF_FLAG_CONTINUE` 让内核真做 ——
而内核在 CONTINUE 后会**再读一次同一块用户内存**。用 `fork` + `MAP_SHARED` 共享页把路径里的
`flag` 字节来回翻转，就能让监督者看到「干净串」、内核看到「真路径」。

## 1. 程序结构
- `socketpair` + `fork`；
- **子进程**：`prctl(NO_NEW_PRIVS)` → `seccomp(SET_MODE_FILTER, FLAG_NEW_LISTENER, filter)`
  → 把返回的 **listener fd** 用 `SCM_RIGHTS` 交给父进程 → 关闭 fd → `puts("Try escape")`
  → `printf("shellcode: ")` → `mmap(RWX)` → **只 `read(0, sc, 0x1000)` 一次** → `call sc`；
- **父进程**：`waitpid`/`poll(listener,100ms)`/`ioctl(NOTIF_RECV)` 循环，做监督者。
- filter（15 条）：arch==x86_64；`nr<0x40000000`；`nr<=64` 放行，其中
  `open(2)` → `USER_NOTIF`、`execve(59)`/`kill(62)` → `KILL`；`nr>64`（openat/getdents64/ptrace/
  symlink/link/rename/readlink/chdir/userfaultfd…）**全部 KILL**。
  ⇒ 沙箱里只剩「0..64 的老 syscall 集合」+ `fork/clone/mmap/socketpair/shm*`。
- 监督者检查（0x19c0）：`process_vm_readv(notif.pid, buf, 0x1000, notif.data.args[0], 0x1000)`
  （失败回退 `/proc/<pid>/mem` + `pread`）→ 要求串内有 NUL → `strcasestr` 查 `flag`/`proc`/`dev`。
  干净 → `resp.flags = CONTINUE`；命中 → `resp.error = -1`（实测 `open` 返回 -1）。

## 2. 漏洞：CONTINUE 造成的 TOCTOU
`SECCOMP_USER_NOTIF_FLAG_CONTINUE` 让内核**重新执行**原系统调用；内核恢复时会
`getname()→strncpy_from_user` **再拷一次路径**。两次读之间用另一个线程改内存即可。

## 3. 利用（`gen_sc.py` 生成 stage-1，`exp279.py` 驱动）
1. `mmap(0x1000, RW, MAP_SHARED|MAP_ANONYMOUS)` 共享页；把候选路径写进去；
2. `fork` 翻转线程：把「被禁子串里的一个字节」在 `原值 / 'x'` 之间来回写（**必须 paced**，见坑 1）；
3. 主进程死循环 `open(page, O_RDONLY)`；命中判据：返回值 ≥ 3（-1=被拒、-2=放行但内核读到干净串）；
4. 拿到的 fd 先 `fstat` 判 `S_ISREG`（**坑 2**），是普通文件就 `read` 出来打印，然后继续下一个候选；
5. 候选路径用不受监督的 `stat()` 预筛（存在 + S_ISREG），命中后继续跑完并在末尾打 `EXPLOIT-DONE-279`。

## 4. 三个必须知道的坑（都实测过）
1. **翻转必须 pacing**：同一地址背靠背两个 store 会在 store buffer 里合并，**中间值对外部读者永不可见**。
   实测（200 次采样）：无延迟 → 干净值可见 0 次；延迟 ≥200 cycles → 约各半。
   最终用 LCG 随机延迟（`D = 200 + (rand & 0x7ff)`）让「监督者读」与「内核读」的相位不相关。
2. **目录候选 + fd 泄漏**：`open` 目录成功但 `read` 返回 EISDIR；不 `close` 就每赢一次泄漏一个 fd，
   10240 个用满后所有 `open` 直接 `EMFILE(-24)` 且**不再产生通知** → 后面的候选永远打不开
   （现象：前面候选飞快、后面候选永远失败）。修法：`stat`/`fstat` 判 `S_ISREG` + 失败即 `close`。
3. **载荷只被 `read` 一次（≤0x1000）**：二进制里 `read(0, sc, 0x1000)` 会把已到达的字节一次吃掉，
   所以必须两段式：先发 ~98 B 的 stage0（`mmap` 新 RWX 区 → 读 u64 长度 → 循环读满 → `jmp`），
   等 `shellcode: ` 提示出来后再发「长度 + 主体」。

## 5. 结果与证据
- 远程命令：`node wsrx279.mjs <traffic> 9999 29999` + `python exp279.py 127.0.0.1 29999 200`
- 远程回显（逐字）：
  ```
  Z9
  /flag
  susctf{SECcoMp_UsErN0t1fY-TOctoU23ee203f5}
  flag
  susctf{SECcoMp_UsErN0t1fY-TOctoU23ee203f5}
  ./flag
  susctf{SECcoMp_UsErN0t1fY-TOctoU23ee203f5}
  EXPLOIT-DONE-279
  ```
- 落盘：`exp/seusus-ctf/279-sandbox/{out_remote_01.bin,remote_run1.log,FLAG.txt,notes.md,gen_sc.py,exp279.py,stage0.s}`
- 量化胜率（隔离本地 diag7，100k 次）：真赢 13.8%、被拒 68%、放行但内核读到干净串 18.2%。

## 6. 教训
- 共享测试机上的同名文件/同名进程会**污染结论**：本题一度把「另一个 agent 载荷读我造的 /flag」误当成我的成功。
  纪律：隔离目录 + 载荷自带独有标记（本题 `Z9`），只采信带标记的输出。
- 竞态类题的「0 次命中」不一定是对手（内核/监督者）的问题，先怀疑**自己翻转的内存是否真的对外可见**。
