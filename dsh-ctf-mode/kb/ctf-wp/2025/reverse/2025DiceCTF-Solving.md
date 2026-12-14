<!-- 来源：https://ghproxy.net/https://raw.githubusercontent.com/dicegang/dicectf-quals-2025-challenges/main/rev/dicetok/README.md ｜ 抓取：2026-10-13 17:54 ｜ 发布：unknown -->
# Solving

> 赛事：2025DiceCTF ｜ 方向：reverse ｜ 原文：https://ghproxy.net/https://raw.githubusercontent.com/dicegang/dicectf-quals-2025-challenges/main/rev/dicetok/README.md
> 发布日期：**未能从页面识别（unknown）** ｜ 抓取日期：2026-10-13
> 用途：本机离线查阅（`kb search --kind ctfwp`）。**版权归原作者**，不外发、不再分发。

# Solving

tl;dr patching or intercepting a network request to enable hidden behaviour.

For each 'video' loaded, a request is sent to `api.thecatapi.com`; an image URL is loaded from the response, then the image is rendered to the terminal.

There is hidden behaviour where if the field `dice` is set with the value `"gang"`, a static embedded image with the flag is loaded and displayed instead.

To solve, we can either patch this branch, or run a `catapi.com` [proxy](./solve/).

Run the proxy (`cargo b -p solve && sudo ./target/debug/solve`), point `api.thecatapi.com` to `localhost` in /etc/hosts, then run dicetok

