<!-- 来源：https://ghproxy.net/https://raw.githubusercontent.com/hax1ng/SCTF-2026-writeups/main/README.md ｜ 抓取：2026-10-13 17:44 ｜ 发布：unknown -->
# SCTF 2026 — Writeups

> 赛事：SCTF2026 ｜ 方向：collections ｜ 原文：https://ghproxy.net/https://raw.githubusercontent.com/hax1ng/SCTF-2026-writeups/main/README.md
> 发布日期：**未能从页面识别（unknown）** ｜ 抓取日期：2026-10-13
> 用途：本机离线查阅（`kb search --kind ctfwp`）。**版权归原作者**，不外发、不再分发。

# SCTF 2026 — Writeups

> 🏆 **We finished 7th overall at SCTF 2026, competing as W4llz.**
> A hard-fought weekend against a stacked field — and a result we're genuinely proud of.

![SCTF 2026 final scoreboard — W4llz placed 7th](SCTF%20Ranking.png)

Writeups and solve scripts for the challenges our team worked on at **SCTF 2026**
(14–15 June 2026). Each challenge has its own folder containing:

- **`README.md`** — the full writeup (markdown)
- **`<Challenge>.pdf`** — the same writeup rendered to PDF
- **`solve/`** — the solve script(s) and key artifacts needed to reproduce the result

> **Flag format note:** SCTF's stated format is `SCTF{...}`, but several challenges
> (Invincible, Don't Poison Me, CHAOS;HEAD, slang) actually emit a `flag{...}` token
> from the remote service. The flags below are exactly what the servers returned.

## Index

### Crypto

| Challenge | Difficulty | Status | Writeup | PDF |
|---|---|---|---|---|
| [Cuneiform](crypto/Cuneiform/) | Hard | `SCTF{d71b0c45-d382-42dc-ba68-5780ae1f6e6a}` | [md](crypto/Cuneiform/README.md) | [pdf](crypto/Cuneiform/Cuneiform.pdf) |
| [Cipher Chain](crypto/Cipher_Chain/) | Hard | `SCTF{curve25519_bsuiahduie_cif_diqw}` | [md](crypto/Cipher_Chain/README.md) | [pdf](crypto/Cipher_Chain/Cipher_Chain.pdf) |
| [Invincible](crypto/Invincible/) | Hard | `flag{TKnV39ITwwbERMKXAn9jWicVC8SMfByg}` | [md](crypto/Invincible/README.md) | [pdf](crypto/Invincible/Invincible.pdf) |

### Misc

| Challenge | Difficulty | Status | Writeup | PDF |
|---|---|---|---|---|
| [Chronostasis](misc/chronostasis/) | Medium | `SCTF{w0r!d.3xecut3(3th3r_!p_str1k3);}` | [md](misc/chronostasis/README.md) | [pdf](misc/chronostasis/chronostasis.pdf) |
| [DeepSea Finance](misc/DeepSea_Finance/) | Medium–Hard | `SCTF{d33p_s34_f1n4nc3_!$_dr41n3d_2026@#^&*}` | [md](misc/DeepSea_Finance/README.md) | [pdf](misc/DeepSea_Finance/DeepSea_Finance.pdf) |
| [Don't Poison Me](misc/dont_poison_me/) | Hard | `flag{p2KA2k5chthMVvMP4MyKc95npsijWcY0}` | [md](misc/dont_poison_me/README.md) | [pdf](misc/dont_poison_me/dont_poison_me.pdf) |
| [SYC4113](misc/SYC4113/) | Hard | `SCTF{A_voice_from_a_high_place_naturally_carries_far-it_is_not_relying_on_the_autumn_wind}` | [md](misc/SYC4113/README.md) | [pdf](misc/SYC4113/SYC4113.pdf) |
| [The Last Honest Witness](misc/TheLastHonestWitness/) | Hard | `SCTF{SYC_!ntern_Ray}` | [md](misc/TheLastHonestWitness/README.md) | [pdf](misc/TheLastHonestWitness/TheLastHonestWitness.pdf) |
| [GateCrash](misc/GateCrash/) ⃰ | — | _solved by [xzhiyouu](https://www.littleboytech.xyz/about)_ | [note](misc/GateCrash/README.md) | [pdf](misc/GateCrash/GateCrash.pdf) |

### Pwn

| Challenge | Difficulty | Status | Writeup | PDF |
|---|---|---|---|---|
| [CHAOS;HEAD](pwn/CHAOS_HEAD/) | Hard | `flag{mnsnk7NndJwZ8TLn4jrikoaKVLXR6PR4}` | [md](pwn/CHAOS_HEAD/README.md) | [pdf](pwn/CHAOS_HEAD/CHAOS_HEAD.pdf) |
| [heapMage](pwn/heapmage/) | Hard (571 pts) | `SCTF{s0rry-my-b4d-as3184cz3defg}` | [md](pwn/heapmage/README.md) | [pdf](pwn/heapmage/heapmage.pdf) |
| [ParcelBridge Vault](pwn/ParcelBridge_Vault/) | Medium–Hard | `SCTF{9e9ed634577a6bd8b7c609db6cde9609}` | [md](pwn/ParcelBridge_Vault/README.md) | [pdf](pwn/ParcelBridge_Vault/ParcelBridge_Vault.pdf) |
| [slang](pwn/slang/) | Hard | `flag{cfhJPAN5h0xARRuuG3xQH4KRsac5ugc5}` | [md](pwn/slang/README.md) | [pdf](pwn/slang/slang.pdf) |

### Rev

| Challenge | Difficulty | Status | Writeup | PDF |
|---|---|---|---|---|
| [Babel Furnace](rev/babel_furnace/) | Hard (~1000 pts) | `SCTF{1_d0n't_w@nT_tO_crEat3_VMs_AnYmoRe!??!?!!?}` | [md](rev/babel_furnace/README.md) | [pdf](rev/babel_furnace/babel_furnace.pdf) |
| [Zombie Progression](rev/Zombie_Progression/) | Hard | `SCTF{Qy@S_1s_R1ght_14332516_@_114514?!}` | [md](rev/Zombie_Progression/README.md) | [pdf](rev/Zombie_Progression/Zombie_Progression.pdf) |
| [Ghost Projection](rev/ghost_projection/) | Hard (1000 pts) | ⚠️ **Partial** — oracle built, passphrase not recovered | [md](rev/ghost_projection/README.md) | [pdf](rev/ghost_projection/ghost_projection.pdf) |

### Web

| Challenge | Difficulty | Status | Writeup | PDF |
|---|---|---|---|---|
| [Treasury Gateway](web/Treasury_Gateway/) | Hard (833 pts) | `SCTF{unsafe_zero_copy_header_overread_verified}` | [md](web/Treasury_Gateway/README.md) | [pdf](web/Treasury_Gateway/Treasury_Gateway.pdf) |
| [Transit Privilege](web/Transit_Privilege/) | Hard (952 pts) | ⚠️ **Partial** — OPERATOR mint works, ADMIN escalation blocked | [md](web/Transit_Privilege/README.md) | [pdf](web/Transit_Privilege/Transit_Privilege.pdf) |

⃰ **GateCrash** was solved and written up by our teammate **[xzhiyouu](https://www.littleboytech.xyz/about)**
— all credit to her. It's included as-is (PDF only) and intentionally **not** rewritten to this repo's standard.
Go read her blog: **https://www.littleboytech.xyz** 🙌

## Summary

- **15** challenges fully solved with flags captured (+ **GateCrash** solved by a teammate).
- **2** challenges (Ghost Projection, Transit Privilege) are documented as honest **partial** solves —
  the analysis and attack chain are written up, but the final flag was not captured.

## Credits

Big shoutout to **[xzhiyouu](https://www.littleboytech.xyz/about)** for solving and writing up
**GateCrash** — go check out her blog at **https://www.littleboytech.xyz** 🙌

## Repo layout

```
<category>/<Challenge>/
├── README.md          # the writeup
├── <Challenge>.pdf    # rendered PDF
└── solve/             # solve scripts + key artifacts
```

## Regenerating the PDFs

PDFs are built from each `README.md` with [`scripts/md2pdf.sh`](scripts/md2pdf.sh)
(pandoc → HTML → WeasyPrint, with [`scripts/style.css`](scripts/style.css)):

```bash
./scripts/md2pdf.sh path/to/README.md path/to/output.pdf
```

Requirements: `pandoc` and `weasyprint`.

