# 读汇编的模式识别（x86-64 / ARM 速查）

> **来源**：`CTF-skills` 合集 `binary-analysis-patterns/SKILL.md`
> （社区供稿，**无 LICENSE 声明** → 本仓只取事实性知识，**用自己的话重排**并补本机工具面）。
> 上游那段"AUTHORIZED USE ONLY"合规样板未采用（本仓授权判据见 `AGENTS.md`）。

---

## 为什么要有这篇

伪码（Hex-Rays/Ghidra）会**丢失或扭曲**信息：状态机被压扁、分支条件被折叠、字节偏移被吃掉。
所以关键判断必须回到反汇编。**读汇编不是"看得懂就行"，是一次模式匹配**——
看到某个形状就知道那是什么源码结构。下面就是这套形状表。

---

## 一、函数骨架

### 序言 / 尾声（x86-64）

```asm
; 标准序言
push rbp
mov  rbp, rsp
sub  rsp, 0x20        ; 分配局部变量

; 叶子函数（不调用别人）可能省掉 rbp
sub  rsp, 0x18

; 标准尾声
mov  rsp, rbp
pop  rbp
ret
; 或等价：leave / ret
```

> **判据**：EP 处**没有**这个标准形状 → 加壳 / 手写汇编 / 自解密 stub。
> 这是 `anti-debug-techniques.md` 里认壳的第一条。

### 调用约定

| | 参数 | 返回值 | 被调用者保存 |
|---|---|---|---|
| **System V AMD64**（Linux/macOS） | `RDI RSI RDX RCX R8 R9`，第 7 个起压栈 | `RAX`（128 位再带 `RDX`） | `RBX RBP R12-R15` |
| **Microsoft x64**（Windows） | `RCX RDX R8 R9`，第 5 个起压栈 | `RAX` | `RBX RBP RDI RSI R12-R15` + **影子空间 32 字节** |

```asm
; Windows：注意 sub rsp,0x28 = 0x20 影子空间 + 8 对齐
sub rsp, 0x28
mov rcx, [a]
mov rdx, [b]
mov r8,  [c]
mov r9,  [d]
mov [rsp+0x20], [e]      ; 第 5 个参数在栈上
call func
add rsp, 0x28
```
> ★ **影子空间是识别 Windows 代码最快的特征**：`sub rsp, 0x28/0x38/0x48` 这类奇怪的对齐，
> 在 Linux 代码里不会出现。

### ARM 骨架

```asm
; ARM64 (AArch64)：参数 X0-X7，返回 X0，FP=X29，LR=X30
stp x29, x30, [sp, #-16]!     ; 保存 FP/LR
mov x29, sp
...
ldp x29, x30, [sp], #16
ret

; ARM32：参数 R0-R3，LR=R14
push {fp, lr}
add  fp, sp, #4
...
pop  {fp, pc}                 ; ★ 靠弹 PC 返回，不是 ret
```

---

## 二、控制流形状

```asm
; if (a == b)
cmp eax, ebx
jne skip
  ...if body...
skip:

; if (a < b) 有符号
cmp eax, ebx
jge skip

; if (a < b) 无符号  ← ★ 有符号/无符号看 jl/jb、jge/jae
cmp eax, ebx
jae skip

; for (i=0; i<n; i++)
xor ecx, ecx
loop_start:
cmp ecx, [n]
jge loop_end
  ...body...
inc ecx
jmp loop_start
loop_end:

; do-while（★ 条件在底部，这是和 for 最快的区分）
loop_body:
  ...body...
cmp eax, ebx
jl loop_body
```

### switch

```asm
; 跳转表（case 多且连续）
mov eax, [switch_var]
cmp eax, max_case
ja  default_case
jmp [jump_table + rax*8]

; 顺序比较（case 少）
cmp eax, 1
je  case_1
cmp eax, 2
je  case_2
jmp default_case
```

> ★ **跳转表 = 逆向的富矿**：`jmp [table + idx*8]` 出现的地方，把 `table` dump 出来就拿到
> **完整的 case 地址表** —— 自研 VM 的 opcode dispatcher、状态机、解析器全是这个形状。
> 见 `dsl-vm-reverse.md` 的 Phase 3。

---

## 三、数据结构形状

```asm
; array[i]，元素 4 字节 / 8 字节
mov eax, [rbx + rcx*4]
mov rax, [rbx + rcx*8]
; ★ 看到 "base + idx*size" 的寻址 = 数组访问；size 就是元素宽度

; 二维 arr[i][j]
imul eax, [cols]
add  eax, [j]
mov  edx, [rbx + rax*4]

; struct 字段（偏移固定、无 index 寄存器）
mov   rdi, [struct_ptr]
mov   eax, [rdi]            ; s->a     offset 0
movzx eax, byte [rdi+4]     ; s->b     offset 4
mov   rax, [rdi+8]          ; s->c     offset 8（中间 3 字节 padding）
movzx eax, word [rdi+16]    ; s->d     offset 16

; 链表遍历
list_loop:
test rdi, rdi
jz   list_done
  ...process node...
mov  rdi, [rdi+8]           ; node = node->next
jmp  list_loop
list_done:
```

**类型恢复表**（从访问宽度反推）：

| 访问方式 | 类型 |
|---|---|
| `movzx/movsx eax, byte [...]` | `char` / `bool` |
| `movzx/movsx eax, word [...]` | `short` |
| `mov eax, [...]` | `int` |
| `movss xmm0, [...]` | `float` |
| `mov rax, [...]` | `long` / 指针 |
| `movsd xmm0, [...]` | `double` |

> ★ `movzx` 出的是 **unsigned**、`movsx` 出的是 **signed** —— 这一条能直接告诉你源码里
> 那个变量是 `uint8_t` 还是 `int8_t`（很多 CTF 题的"差一位"问题就出在这）。

---

## 四、常见算法形状

```asm
; strlen
xor ecx, ecx
strlen_loop:
cmp byte [rdi+rcx], 0
je  strlen_done
inc ecx
jmp strlen_loop

; strcpy / strcmp 循环：逐字节 load-cmp-store + 检查 0
; memcpy（编译器优化版）
mov rdi, dest
mov rsi, src
mov rcx, count
rep movsb                ; ★ rep movs* = 批量拷贝，直接认得

; 乘常量（编译器用 lea 代替 mul）
lea eax, [rax + rax*2]   ; x*3
lea eax, [rax + rax*4]   ; x*5
lea eax, [rax + rax*8]   ; x*9
; x*10 = lea(x*5) + add eax,eax
```

```asm
; 除 2 的幂（有符号）—— ★ 这段"cdq/and/add/sar"是判据
mov eax, [x]
cdq
and edx, 7
add eax, edx
sar eax, 3               ; = x / 8

; 模 2 的幂
and eax, 7               ; = x % 8

; 位操作
test eax, 0x80 / jnz     ; 测第 7 位
or eax, 0x10             ; 置位
and eax, ~0x10           ; 清位
xor eax, 0x10            ; 翻位
bsr eax, ecx / xor eax,31; 前导零计数
popcnt eax, ecx          ; 置位数
```

> **CTF 常见点**：异或常量（`xor eax, IMM` 出现在循环里）→ 直接抄那个 IMM；
> `rol/ror/shl/shr` 组合 → 位循环置换；`imul` + 常量大数 → 乘法器/模运算。

---

## 五、从汇编恢复签名与变量

```asm
; 参数识别：看函数开头谁被"就地保存"到栈
func:
    mov [rbp-8], rdi      ; 第 1 个参数（System V）
    mov [rbp-16], rsi     ; 第 2 个参数
    ...
    mov rax, [result]     ; 返回在 RAX
    ret

; 局部变量：rbp 负偏移
mov qword [rbp-8], rax
mov rax, [rbp-8]
lea rax, [rbp-0x40]       ; 栈上数组起点
mov [rax], edx            ; array[0]
mov [rax+4], ecx          ; array[1]
```

---

## 六、工具面（本机）

```bash
# 一次拿到 asm + 伪码
ida ./chal --decompile        # → chal.decomp.c （伪码，用来"找地方"）
ida ./chal                    # → chal.asm + chal.i64（反汇编，用来"下结论"）

# r2：xref 与函数清单（本机已装，见 tool-radare2.md）
r2 -A -q -c 'afl' ./chal
r2 -A -q -c 's main; pdf' ./chal
r2 -A -q -c 'axt @ str.wrong' ./chal      # ★ 从字符串反查判断点

# 反汇编单条（rasm2）
rasm2 -d "0f05"                            # → syscall
rasm2 -a x86 -b 64 "syscall"               # → 0f05
```

**判据（本仓纪律）**：
- **伪码用来"找地方"，汇编用来"下结论"**。
- 关键判断（比较、跳转边界）**必须回汇编确认** —— 伪码可能把条件反了或折叠了。
- 一条结论要么给出**具体指令 + 地址**，要么标成**推断值**。

---

## 七、坑

- **只看 `main`**：校验常在 `init_array` / 构造函数 / 线程入口 / 异常 handler 里。
- **把 `jmp [table+idx*8]` 当普通跳转**：那是跳转表，要 dump 出来看。
- **把有符号/无符号搞混**：`jl/jge` vs `jb/jae`、`movsx` vs `movzx` —— CTF 边界题的常客。
- **把编译器正常的泛型/状态机膨胀当混淆**（Rust 的泛型实例化尤其明显）。
- **镜像/字节序搞错**：ARM 有 Thumb（`blx` 目标最低位置 1），x86-64 全是小端。
