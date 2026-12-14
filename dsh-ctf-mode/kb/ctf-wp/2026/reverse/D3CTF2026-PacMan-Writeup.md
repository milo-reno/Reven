<!-- 来源：https://ghproxy.net/https://raw.githubusercontent.com/hax1ng/d3ctf-2026-writeups/main/rev/pacman/README.md ｜ 抓取：2026-10-13 17:51 ｜ 发布：unknown -->
# PacMan Writeup

> 赛事：D3CTF2026 ｜ 方向：reverse ｜ 原文：https://ghproxy.net/https://raw.githubusercontent.com/hax1ng/d3ctf-2026-writeups/main/rev/pacman/README.md
> 发布日期：**未能从页面识别（unknown）** ｜ 抓取日期：2026-10-13
> 用途：本机离线查阅（`kb search --kind ctfwp`）。**版权归原作者**，不外发、不再分发。

# PacMan Writeup

## Challenge

> Let's play Pac-Man.

The attachment was an iOS application named `pacman.ipa`. At first glance, the
obvious plan was to beat the Pac-Man game. That is technically possible, but the
app expects us to collect **1,000 beans**, so reversing the hidden flag logic is
much faster.

## 1. Unpacking the app

An IPA is basically a ZIP archive:

```bash
unzip pacman.ipa -d extracted
file extracted/Payload/MachActorVM.app/MachActorVM
```

The interesting file was:

```text
Mach-O 64-bit arm64 executable
```

Some useful strings immediately revealed the basic shape of the challenge:

```text
Pac-Man
Restart
arrow.up
arrow.down
arrow.left
arrow.right
VM UNLOCKED
score:%06u/%06u  beans:%05u  moves:%05u
```

There was also a 25-by-13 Pac-Man map stored directly in the binary.

## 2. What the game wants

The four buttons call `directionUp`, `directionDown`, `directionLeft`, and
`directionRight`. These all end up in the same movement function with a
direction number:

```text
0 = up
1 = down
2 = left
3 = right
```

The game starts with ten beans in random open spaces. Eating a bean:

1. adds 10 points;
2. increments the bean counter;
3. places another bean somewhere else.

The win check is:

```c
if ((score >> 4) > 0x270)
    unlocked = 1;
```

That is another way of requiring a score of at least 10,000:

```text
10 points per bean × 1,000 beans = 10,000 points
```

The program also checks that the counters and timing statistics look like a
real game. For example, the score must equal `beans * 10`, there must be at
least as many moves as beans, and the moves cannot all happen impossibly fast.

Instead of manually playing for ages, I followed what happens after the win
condition.

## 3. The hidden actor VM

Once the game is complete, the app takes a snapshot of its game state and
passes it into a custom virtual machine. The VM is deliberately made noisy:

- it creates four Mach ports;
- it starts four worker threads;
- requests and replies are sent with Mach messages;
- message fields are protected by hashes;
- encrypted operands are stored in the binary;
- anti-hooking code checks important function stubs;
- another check searches process information for names such as `frida`,
  `cycript`, `substrate`, `ellekit`, and `libhooker`.

Despite all of that, the actual VM can be reproduced offline. The Mach messages
are only a complicated way of passing values between four local functions.

### VM data

At file offset `0xa800` is a table of 72 records. Each record is 24 bytes:

```c
struct Node {
    uint16_t opcode;
    uint8_t  argc;
    uint8_t  tag;
    uint32_t operand_index;
    uint64_t value1;
    uint64_t value2;
};
```

The encrypted operand pool begins at offset `0xaec0`.

The VM starts with:

```text
node = 0x27
key  = 0x13895ca3bafed00d
```

Most of its hashing uses the SplitMix64 finalizer:

```python
def sm(x):
    x = (x + 0x9e3779b97f4a7c15) & 0xffffffffffffffff
    x = ((x ^ (x >> 30)) * 0xbf58476d1ce4e5b9) & 0xffffffffffffffff
    x = ((x ^ (x >> 27)) * 0x94d049bb133111eb) & 0xffffffffffffffff
    return x ^ (x >> 31)
```

An operand is decoded with:

```python
decoded[i] = encrypted[i] ^ sm(base ^ (i * 0x517cc1b727220a95))
```

The important opcodes are:

| Opcode | Meaning |
|---|---|
| `0x71c3` | Decode up to three operands; operand 3 selects the next node |
| `0xc4a7` | Decode up to two operands; operand 2 selects the next node |
| `0x39e1` | Terminal node |
| Other values | Calculate the next node with the routing actor |

After each node, the key is changed again:

```python
key = sm(actor_key ^ key)
```

The program includes timing-dependent values in its Mach messages, which makes
the code look nondeterministic. However, those values cancel when the sender
verifies the reply. The real node path and key schedule are therefore fixed and
can be calculated using only the binary.

## 4. Replaying the VM

The recovered node path was:

```text
27 → 05 → 16 → 37 → 28 → 1f → 32 → 18
   → 31 → 04 → 1b → 2c → 2f → 1d → 10 → 0a
   → 02 → 09 → 06 → 12 → 2d → 17 → 3a → 0b
   → 3d → 1a → 40 → 34 → 0e
```

Node `0x0e` is the terminal node. Its verification succeeds with:

```text
final key = 0x5ead5b71a04140a7
```

## 5. Decrypting the flag

The binary contains 40 encrypted bytes at offset `0xb3a0`:

```text
3b9e145d9dc72295907788ecee4ab0cf
ecdfeb5d85abeb916081e698a7ae8665
b13de3d3959ea556
```

The final VM key is packed as eight little-endian bytes and used as an RC4 key.
Decrypting the ciphertext gives:

```text
d3ctf{GoOdjob!!!Y0u_@re_be5t_P4c-Man!!!}
```

## Solver

```python
import struct
from pathlib import Path

MASK = (1 << 64) - 1
G = 0x9e3779b97f4a7c15
M1 = 0xbf58476d1ce4e5b9
M2 = 0x94d049bb133111eb
C = 0x517cc1b727220a95


def sm(x):
    x = (x + G) & MASK
    x = ((x ^ (x >> 30)) * M1) & MASK
    x = ((x ^ (x >> 27)) * M2) & MASK
    return x ^ (x >> 31)


binary = Path(
    "extracted/Payload/MachActorVM.app/MachActorVM"
).read_bytes()

# Read the 72 VM nodes.
nodes = []
for i in range(72):
    node = struct.unpack_from("<HBBIQQ", binary, 0xa800 + i * 24)
    nodes.append(node)

# Read the encrypted operand pool.
operands = [
    struct.unpack_from("<Q", binary, offset)[0]
    for offset in range(0xaec0, 0xb3a0, 8)
]

node = 0x27
key = 0x13895ca3bafed00d

for step in range(1, 290):
    opcode, argc, tag, index, value1, value2 = nodes[node]

    if opcode == 0x39e1:
        base = value2 ^ key ^ (opcode << 32) ^ node
        decoded = 0 if argc == 0 else operands[index] ^ sm(base)
        assert decoded == sm(value2 ^ key)
        break

    if opcode == 0xa913:
        raise RuntimeError("Reached a trap node")

    if opcode == 0x71c3:
        base = value2 ^ key ^ (opcode << 32) ^ node
        values = [
            operands[index + i] ^ sm(base ^ (i * C))
            for i in range(min(argc, 3))
        ]
        values += [0] * (3 - len(values))

        next_node = values[2] & 0xffffffff
        actor_key = sm(
            value2 ^ key ^ (values[2] & 0xffffffff)
            ^ values[1] ^ values[0]
        )

    elif opcode == 0xc4a7:
        base = value2 ^ key ^ (opcode << 32) ^ node
        values = [
            operands[index + i] ^ sm(base ^ (i * C))
            for i in range(min(argc, 2))
        ]
        values += [0] * (2 - len(values))

        next_node = values[1] & 0xffffffff
        actor_key = sm(
            value2 ^ key ^ (values[1] & 0xffffffff) ^ values[0]
        )

    else:
        next_node = (node + (value2 & 7) + 1) % 72
        actor_key = sm(key ^ value2 ^ next_node)

    assert next_node < 72
    key = sm(actor_key ^ key)
    node = next_node
else:
    raise RuntimeError("No terminal node reached")

print(f"Final key: {key:#018x}")

# Standard RC4 using the final key as little-endian bytes.
S = list(range(256))
key_bytes = struct.pack("<Q", key)
j = 0

for i in range(256):
    j = (j + S[i] + key_bytes[i & 7]) & 0xff
    S[i], S[j] = S[j], S[i]

ciphertext = binary[0xb3a0:0xb3a0 + 40]
plaintext = bytearray()
i = j = 0

for byte in ciphertext:
    i = (i + 1) & 0xff
    j = (j + S[i]) & 0xff
    S[i], S[j] = S[j], S[i]
    plaintext.append(byte ^ S[(S[i] + S[j]) & 0xff])

print(plaintext.decode())
```

Output:

```text
Final key: 0x5ead5b71a04140a7
d3ctf{GoOdjob!!!Y0u_@re_be5t_P4c-Man!!!}
```

## Flag

```text
d3ctf{GoOdjob!!!Y0u_@re_be5t_P4c-Man!!!}
```

