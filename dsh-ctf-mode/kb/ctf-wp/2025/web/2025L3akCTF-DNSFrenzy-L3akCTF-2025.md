<!-- 来源：https://ghproxy.net/https://raw.githubusercontent.com/L3AK-TEAM/L3akCTF-2025-public/main/web/DNSFrenzy/solution/writeup.md ｜ 抓取：2026-10-13 17:54 ｜ 发布：unknown -->
# DNSFrenzy - L3akCTF 2025

> 赛事：2025L3akCTF ｜ 方向：web ｜ 原文：https://ghproxy.net/https://raw.githubusercontent.com/L3AK-TEAM/L3akCTF-2025-public/main/web/DNSFrenzy/solution/writeup.md
> 发布日期：**未能从页面识别（unknown）** ｜ 抓取日期：2026-10-13
> 用途：本机离线查阅（`kb search --kind ctfwp`）。**版权归原作者**，不外发、不再分发。

# DNSFrenzy - L3akCTF 2025
### Solution
The goal is to somehow cache your internal domain to resolve to `127.0.0.1`. However, the resolver explicitly ensures that this does not happen.

There are numerous issues with the resolver to allow for the intended exploit chain to occur. The most outstanding issue is that the resolver doesn't verify the sender of the response to its DNS query. This means that if we are able to respond faster than the intended server, we should be able to redirect the resolver towards our own DNS server to carry out the rest of the query. This seems to be the case as well since there is a `time.sleep(1)` before sending the DNS request to the actual server. 

The resolver does check if the TXID of the response is the same as that of the request. In most cases, this would cause issues with the exploit mentioned above. However, the TXID is generated in a predictable and reproducable way.

We now have a race condition + weak TXID generation. In order to obtain the flag, we need to take over the DNS request/response chain and provide our internal domain to be cached.

```py
self.update_cache(query.questions[0].qname, final_ip)
```

This particular line after the resolution is what allows us to cache our internal domain. Looking at the `resolve_next_hop` function, the code appears to be setting the qname to whatever the response has. Since we control the response, we should be able to change this value to our internal domain. 

After the internal domain is cached, make a DNS request for that same domain and you will get the flag.

Solve script: [exploit.py](exploit.py)
