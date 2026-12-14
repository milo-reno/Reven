<!-- 来源：https://ghproxy.net/https://raw.githubusercontent.com/L3AK-TEAM/L3akCTF-2025-public/main/forensics/BOMbardino-crocodilo/solution/solution.md ｜ 抓取：2026-10-13 17:54 ｜ 发布：unknown -->
# BOMbardino crocodilo - Solution

> 赛事：2025L3akCTF ｜ 方向：misc ｜ 原文：https://ghproxy.net/https://raw.githubusercontent.com/L3AK-TEAM/L3akCTF-2025-public/main/forensics/BOMbardino-crocodilo/solution/solution.md
> 发布日期：**未能从页面识别（unknown）** ｜ 抓取日期：2026-10-13
> 用途：本机离线查阅（`kb search --kind ctfwp`）。**版权归原作者**，不外发、不再分发。

# BOMbardino crocodilo - Solution

A malicious BAT file can be identified in the user's Download directory. Analyzing the BAT file will seem difficult at first, some may think of some correspondence in Chinese. Noticing the special marker placed at the beginning of the text stream, we can confirm that some sort of Byte Order Mark (BOM)-based obfuscation was applied. So by removing the 0xFF and 0xFE bytes, the payload can be analyzed.

The payload drops another BAT file to startup folder as persistence **(First part of the flag)**. It then fetches another BAT file onto C:\Public\Document (intentionally mispelled) where a Python stealer can be identified in one of the folders. The Python stealer is encrypted with PyObfuscate and decrypting it will show that several files and an encrypted Desktop screenshot is exfiltrated to Discord C2. The RC4 encryption key is hardcoded in the Python stealer. The challenge also provides an EML file with the Discord invite. There, the encrypted Desktop screenshot can be downloaded and decrypted **(Second part of the flag)**.
