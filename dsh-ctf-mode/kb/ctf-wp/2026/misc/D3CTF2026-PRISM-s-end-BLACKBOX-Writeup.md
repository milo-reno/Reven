<!-- 来源：https://ghproxy.net/https://raw.githubusercontent.com/hax1ng/d3ctf-2026-writeups/main/misc/prism/README.md ｜ 抓取：2026-10-13 17:51 ｜ 发布：unknown -->
# PRISM's end BLACKBOX — Writeup

> 赛事：D3CTF2026 ｜ 方向：misc ｜ 原文：https://ghproxy.net/https://raw.githubusercontent.com/hax1ng/d3ctf-2026-writeups/main/misc/prism/README.md
> 发布日期：**未能从页面识别（unknown）** ｜ 抓取日期：2026-10-13
> 用途：本机离线查阅（`kb search --kind ctfwp`）。**版权归原作者**，不外发、不再分发。

# PRISM's end BLACKBOX — Writeup

## TL;DR

This challenge was a 5×5×5 cube-like puzzle with 150 uniquely numbered
stickers. The server secretly rewired the nine move names every round, then
asked us to move certain sticker IDs into certain scanner positions.

The main trick was that the wiring was **not completely random**. It was made
from:

1. one permutation of the three axes,
2. one permutation of the three layer names, and
3. one direction bit for each named axis.

Five free `shadow` queries were therefore enough to recover all nine moves.
After that, each opening became a graph-search problem. There were three
openings for each of seven seals, so we solved 21 puzzles on one connection.

The service finally printed:

```text
d3ctf{e51313c3-083c-1254-0893-13442004c196}}
```

Yes, the service itself printed two closing braces.

---

## First contact

The challenge gave us:

```bash
ncat --ssl rjeo7tn6pncvzpeu4sfrd243xu4.cloud.d3c.tf 443
```

On connection, it presented a small anti-bot handshake:

```text
The prism wakes up.
mirror token: 4KFObYMgPU
reply with its reverse:
>
```

We simply reversed the token:

```text
UPgMYbOFK4
```

The server then opened the real game:

```text
the reflection aligns.

PRISM's end BLACKBOX
sealed layers: 7
openings per seal: 3
type help for commands
>
```

This connection was precious. Reconnecting could burn the instance, so the
entire challenge had to be solved while keeping one TLS socket alive.

---

## What the prism actually is

The prism behaves like a 5×5×5 twisty cube. Its six visible faces contain 25
stickers each:

```text
6 faces × 25 stickers = 150 stickers
```

Every sticker has a unique ID from `000` through `149`. We could dump the
current state with commands such as:

```text
look ids front
look ids back
look ids left
look ids right
look ids top
look ids bottom
```

The available moves looked normal:

```text
turn <roll|pitch|yaw> <low|mid|high> <+|->
```

There was one extra rule:

> Two consecutive turns could not use the same **named** axis.

For example:

```text
turn roll low +
turn roll high -
```

was rejected, even if those two commands secretly controlled different
physical slices.

---

## The black-box wiring

The server admitted this in `oracle`:

```text
wiring = randomized per opening
```

The name `roll low +` might secretly mean “rotate the middle yaw slice
clockwise,” while `yaw high +` might actually control a pitch slice in the
opposite direction.

There are nine named slices:

```text
roll  low/mid/high
pitch low/mid/high
yaw   low/mid/high
```

and nine physical slices:

```text
physical yaw   layers 0/2/4
physical pitch layers 0/2/4
physical roll  layers 0/2/4
```

At first this appears to require discovering nine unrelated mappings.
Fortunately, the `shadow` command gives five free experiments per opening:

```text
shadow roll low +
```

It does not change the real cube. Instead, it returns a hash of the state that
would result:

```text
trace = 43af2de5df95be0ed0d246d4
```

The hash is:

```text
BLAKE2s-96(
    canonical_face_order_sticker_ids,
    person = "PRISMv2"
)
```

Because we already knew all 150 sticker IDs, we could simulate every possible
physical slice turn, hash each simulated state, and compare it with the trace.
That uniquely revealed the physical move.

---

## The important structural weakness

Our first solver treated the four unqueried moves as an arbitrary permutation.
That produced plausible-looking paths that failed on the real server.

Looking at several rounds revealed the actual structure.

Suppose the five probes produced:

```text
roll low  -> physical yaw,   layer 4, negative
roll mid  -> physical yaw,   layer 2, negative
pitch low -> physical pitch, layer 4, negative
pitch mid -> physical pitch, layer 2, negative
yaw high  -> physical roll,  layer 0, positive
```

Notice three facts:

1. Every level under named `roll` maps to the same physical axis.
2. Every level under named `pitch` maps to the same physical axis.
3. `low`, `mid`, and `high` use one shared layer permutation.

So the wiring separates cleanly into:

```text
named axis  -> physical axis + direction
named level -> physical layer
```

In mathematical terms:

```text
wire(named_axis, named_level)
    = (axis_map[named_axis],
       level_map[named_level],
       direction[named_axis])
```

The five probes we used were:

```text
shadow roll low +
shadow pitch mid +
shadow yaw high +
shadow roll mid +
shadow pitch low +
```

They cover:

- all three named axes,
- all three level names,
- two consistency checks.

That is enough to reconstruct every move:

```python
for named_axis in ("roll", "pitch", "yaw"):
    for level in ("low", "mid", "high"):
        wiring[named_axis, level] = (
            axis_map[named_axis],
            level_map[level],
            direction[named_axis],
        )
```

No real turns had to be wasted on wiring discovery.

---

## Simulating turns

I represented a full state in canonical face order:

```text
front, back, left, right, top, bottom
```

Each move was stored as a permutation:

```text
destination_position -> source_position
```

Applying a move was then just:

```python
new_state[dest] = old_state[permutation[dest]]
```

Outer slices also rotate a complete face, while middle slices only move their
four exposed strips. Direction handling was especially important here: one
wrong clockwise/counter-clockwise convention still creates realistic cube
states, but every eventual answer will be wrong.

For every shadow trace, the simulation was checked against the server's
BLAKE2s result. That gave a strong correctness test for the geometry.

---

## Understanding the scanner

The scanner observes 24 sticker positions. Its layout changes between seals.
Commands useful for this were:

```text
scan
scan ids
scan map
```

`scan map` shows the marked physical stickers, but it does not explicitly show
their order. That matters because later goals refer to scanner slot numbers
such as `03`, `17`, and `22`.

There is a very easy way to recover the exact ordering:

1. Dump all six faces.
2. Run `scan ids`.
3. Every sticker ID is unique.
4. Look up each returned ID in the full face dump.

This directly gives:

```text
scanner slot -> physical cube position
```

It works for every scanner shape without guessing how the map is traversed.

---

## Making the search small

A full cube state contains 150 bytes, but most goals only care about a subset
of sticker IDs.

For example, if the oracle says:

```text
selected_slots = 03 04 05 07 ...
target_ids     = 007 008 036 017 ...
```

we only need to track the positions of those target IDs. All other stickers
are irrelevant to whether the goal is satisfied.

So a search state became:

```text
(
    position_of_target_0,
    position_of_target_1,
    ...,
    position_of_target_n,
    last_named_axis
)
```

Each position fits in one byte because there are only 150 positions. Even the
final seal therefore needed only 24 position bytes plus the previous axis,
instead of copying all 150 sticker IDs at every search node.

The previous axis is included because the server rejects two consecutive
commands with the same named axis.

---

## Search methods

### Exact-position goals

For goals with an exact destination for every tracked sticker, I used
meet-in-the-middle search:

1. Search backward from the goal.
2. Search forward from the current state.
3. Join when both searches reach the same tracked-sticker state.
4. Check that the two moves at the join use different named axes.

Backward search applies inverse turns, but stores the corresponding forward
command so that path reconstruction remains simple.

This reduced a depth-12 search from roughly:

```text
18 × 12^11
```

naive command sequences to two much shallower searches.

For a few deeper rounds, I used:

- a backward hash table, and
- a multithreaded depth-first enumeration of forward prefixes.

The expensive searches were offloaded to the `kracken` compute host.

### “Required IDs anywhere in the scanner”

Seal 2 did not assign exact slots. It only required ten IDs to appear anywhere
among the 24 scanner positions.

For that seal, I used a beam search over tracked sticker positions. States were
ranked using:

- how many required stickers were still outside the scanner, and
- each sticker's precomputed single-sticker distance to any scanner position.

The beam was wide enough to retain alternate paths that temporarily moved a
good sticker away before placing several others.

---

## The seven seals

Every seal required three successful openings.

### Seal 1 — `selected_slots`

```text
goal_type = selected_slots
```

Ten selected scanner slots had to contain ten exact sticker IDs.

This was the simplest exact-position search and also where the structured
wiring weakness was discovered.

### Seal 2 — `required_ids`

```text
goal_type = required_ids
rule = every required id must appear in scan ids
```

The required IDs could occupy any marked scanner position. This was solved
with the beam search described above.

### Seal 3 — larger `selected_slots`

This returned to exact slots, but constrained 21 of the 24 scanner entries.
The scanner used rings on a different set of faces, so hard-coding the Seal 1
scanner locations would have failed.

### Seal 4 — `locked_match`

```text
locked_slots = ...
locked_ids   = ...
target_slots = ...
target_ids   = ...
```

The target slots had to be changed to their requested IDs, while the locked
slots had to remain unchanged.

For search purposes, both lists are just exact constraints:

```python
goal_slots = locked_slots + target_slots
goal_ids   = locked_ids   + target_ids
```

### Seal 5 — `cycle_program`

The oracle gave cycles over scanner slots:

```text
cycles = (03 23 22) (06 15 16) (11 17 12 19)
fixed_slots = ...
base_ids = ...
```

Using the standard cycle convention, `(a b c)` means:

```text
item at a moves to b
item at b moves to c
item at c moves to a
```

I applied the cycles left to right to `base_ids`, then added the fixed slots as
unchanged exact constraints.

### Seal 6 — `local_delta`

This was another cycle program, now with more cycles and `anchors` instead of
`fixed_slots`:

```text
rule = apply cycles to base_ids while anchors stay fixed
```

One opening required a 15-turn solution. A normal breadth-first search became
too memory-heavy, so this was where the multithreaded forward DFS plus backward
table was most useful.

### Seal 7 — `full_scan_match`

```text
goal_type = full_scan_match
rule = scan ids must equal target_ids
```

All 24 scanner entries had to match exactly. The high number of constraints
actually helped the meet-in-the-middle search because false state matches were
rare.

The final opening was solved in ten turns.

---

## Final exchange

The last scanner state was:

```text
008 018 035 094 031 126 117 041
054 112 056 057 066 081 027 093
045 073 116 087 106 096 141 143
```

The server accepted it:

```text
seal 7/7 opening 3/3 accepted.
seal 7/7 opens. the last lens clears.
the prism opens.
d3ctf{e51313c3-083c-1254-0893-13442004c196}}
```

---

## Lessons learned

- “Randomized” does not always mean independent randomness.
- Free black-box hashes can identify exact state transitions.
- Unique sticker IDs make scanner-order recovery much easier.
- Track only the pieces relevant to the goal, not the entire puzzle.
- Include protocol rules, such as the previous named axis, in the search state.
- Before executing a remote path, simulate it locally and verify every oracle
  condition.
- Most importantly: preserve the one good connection.

