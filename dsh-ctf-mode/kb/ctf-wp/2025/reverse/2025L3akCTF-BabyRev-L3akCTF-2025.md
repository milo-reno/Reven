<!-- 来源：https://ghproxy.net/https://raw.githubusercontent.com/L3AK-TEAM/L3akCTF-2025-public/main/rev/babyrev/solution/README.md ｜ 抓取：2026-10-13 17:54 ｜ 发布：unknown -->
# BabyRev - L3akCTF 2025

> 赛事：2025L3akCTF ｜ 方向：reverse ｜ 原文：https://ghproxy.net/https://raw.githubusercontent.com/L3AK-TEAM/L3akCTF-2025-public/main/rev/babyrev/solution/README.md
> 发布日期：**未能从页面识别（unknown）** ｜ 抓取日期：2026-10-13
> 用途：本机离线查阅（`kb search --kind ctfwp`）。**版权归原作者**，不外发、不再分发。

# BabyRev - L3akCTF 2025

**Author:** 0xnil

**Difficulty:** Easy

**Category:** rev


## Solution
The program implements a substitution cipher that maps lowercase letters to other letters:

```
a->q, b->w, c->e, d->r, e->t, f->y, g->u, h->i, i->o, j->p, k->a, l->s, m->d, n->f
o->g, p->h, q->j, r->k, s->l, t->z, u->x, v->c, w->v, x->b, y->n, z->m
```

The encrypted flag is: `L3AK{ngx_qkt_fgz_ugffq_uxtll_dt}`

Reverse the mapping to decrypt:

```python
#!/usr/bin/env python3

encrypted = "L3AK{ngx_qkt_fgz_ugffq_uxtll_dt}"

# Reverse mapping
reverse = {
    'q': 'a', 'w': 'b', 'e': 'c', 'r': 'd', 't': 'e', 'y': 'f', 'u': 'g',
    'i': 'h', 'o': 'i', 'p': 'j', 'a': 'k', 's': 'l', 'd': 'm', 'f': 'n',
    'g': 'o', 'h': 'p', 'j': 'q', 'k': 'r', 'l': 's', 'z': 't', 'x': 'u',
    'c': 'v', 'v': 'w', 'b': 'x', 'n': 'y', 'm': 'z'
}

decrypted = ""
for char in encrypted:
    if char.islower():
        decrypted += reverse.get(char, char)
    else:
        decrypted += char

print(f"Flag: {decrypted}")
```

## Flag

**L3AK{you_are_not_gonna_guess_me}**

