# Pwn
- checksec + 源码优先；先拿泄露再拿写，本地跑通再打远程。
- 本地 ELF 环境：WSL kali-rolling，gdb 17.2 + GEF，pwntools / z3 / gmpy2 / ROPgadget / checksec / patchelf / qemu-user / seccomp-tools 已装；sage 10.9 也在（`sage script.sage` / `sage-python -c`，`/opt/mamba/envs/sage`）；用 `node bin\wsl.mjs tool gdb ...` 或 `lab.mjs` 起 wsl gdb，Windows 侧只打远程。
