<!-- 来源：https://ghproxy.net/https://raw.githubusercontent.com/hax1ng/d3ctf-2026-writeups/main/pwn/d3kheap2pro/README.md ｜ 抓取：2026-10-13 17:51 ｜ 发布：unknown -->
# D³CTF 2026 — d3kheap2pro Writeup

> 赛事：D3CTF2026 ｜ 方向：pwn ｜ 原文：https://ghproxy.net/https://raw.githubusercontent.com/hax1ng/d3ctf-2026-writeups/main/pwn/d3kheap2pro/README.md
> 发布日期：**未能从页面识别（unknown）** ｜ 抓取日期：2026-10-13
> 用途：本机离线查阅（`kb search --kind ctfwp`）。**版权归原作者**，不外发、不再分发。

# D³CTF 2026 — d3kheap2pro Writeup

**Category:** Kernel pwn  
**Bug:** Double-free / stale pointer  
**Target:** Linux 7.1.4 with the new SLUB “sheaf” allocator  
**Solved with:** A data-only credential corruption

## The short version

The challenge gives us a kernel module that allocates 2 KiB objects and stores
their pointers in 512 numbered slots. Its reference counter starts at two, but
every “free” request gives the object back to SLUB without clearing the slot.
That means the same pointer can be freed twice.

The hard part is that this is Linux 7.1.4. Small SLUB allocations are handled
in batches called **sheaves**, so the familiar “overwrite the freelist pointer”
approach is not useful here. I instead arranged for one copy of a pointer to
remain in a full sheaf while another copy convinced SLUB that the object's
entire eight-page slab was empty. The pages were returned to the page
allocator even though the sheaf still contained stale pointers into them.

I then recycled those pages into slabs containing `struct cred` objects. When
the module later allocated through its stale pointer, its zeroing allocation
wiped several credentials. A completely zeroed modern credential is too broken
to safely open the flag, but its `fsuid` is zero, so it can change the
root-owned flag to mode `0444`. The uncorrupted main thread then reads it.

No kernel address, ROP chain, or control-flow hijack was needed.

---

## Challenge setup

The VM boots with most of the usual kernel mitigations:

```text
KASLR
SMEP
SMAP
KPTI
Hardened usercopy
SLUB debugging support
KFENCE
```

The boot script copies the flag to `/flag` and applies:

```sh
chown root:root /flag
chmod 0400 /flag
```

It then loads `d3kheap2pro.ko` and drops us into a shell as the `ctf` user.
The module creates the world-accessible interface:

```text
/proc/d3kheap2pro
```

The supplied module still contains symbols and useful debug information, so
`objdump`, `readelf`, and `pahole` are enough to understand it.

---

## Reversing the module

The userspace request is just one index:

```c
struct d3kheap2pro_ureq {
    size_t idx;
};
```

There are 512 global entries, each looking like:

```c
struct slot {
    void *buffer;
    refcount_t ref_count;
};

struct slot d3kheap2pro_bufs[512];
```

The module creates a dedicated slab cache with 2 KiB objects:

```c
kmem_cache_create("d3kheap2pro_cache", 0x800, ...);
```

The two important ioctl commands are:

```c
#define CMD_ALLOC 0x3361626e
#define CMD_FREE  0x74747261
```

Their logic is approximately:

```c
ALLOC(index):
    reject index >= 512
    reject a slot whose buffer is already non-NULL

    slot[index].buffer = kmem_cache_alloc(cache, GFP_KERNEL | __GFP_ZERO)
    slot[index].ref_count = 1
    refcount_inc(&slot[index].ref_count)   // count is now 2

FREE(index):
    reject index >= 512
    reject a slot whose buffer is NULL
    reject a non-positive reference count

    refcount_dec(&slot[index].ref_count)
    kmem_cache_free(cache, slot[index].buffer)
```

Notice what `FREE` does **not** do:

```c
slot[index].buffer = NULL;
```

It also calls `kmem_cache_free()` regardless of whether the reference counter
has reached zero.

For one allocated pointer `P`, the timeline is therefore:

| Operation | Reference count | Slot pointer | SLUB state |
|---|---:|---|---|
| Allocate | 2 | `P` | allocated |
| First free | 1 | `P` | freed once |
| Second free | 0 | `P` | freed twice |

The module refuses a third free because the count is zero, but two copies are
already enough.

This is a very clean double-free. Unfortunately, “clean” does not mean
“simple to exploit.”

---

## Why Linux 7.1 makes this interesting

Older SLUB writeups often look like this:

1. Free an object twice.
2. Overwrite the freelist pointer stored inside that object.
3. Make the next allocation return an attacker-chosen address.

Linux 7.1 introduced a fast path based on **sheaves**. A sheaf is essentially
an array of already-freed object pointers. For this challenge's 2 KiB cache,
one full sheaf holds 12 pointers.

Each CPU has:

- a main sheaf;
- a spare sheaf; and
- access to a node-level collection of sheaves called the **barn**.

The barn keeps up to ten full sheaves in this setup. Instead of constantly
touching linked freelists inside individual objects, the allocator moves whole
batches of pointers between these places.

A rough warehouse analogy is useful:

- A **slab** is a pallet containing objects.
- A **sheaf** is a basket containing 12 claim tickets for objects.
- The **barn** is a shelf holding spare baskets.

The bug lets us photocopy claim tickets. Our aim is to leave one basket of
photocopied tickets on the shelf while convincing the warehouse that every
real object on the pallet was returned. The warehouse throws away the pallet,
reuses the space for something else, and our old tickets still point into it.

The module's 2 KiB cache uses order-3 slabs:

```text
order 3 = 2^3 pages = 8 pages = 32 KiB
32 KiB / 2 KiB = 16 objects per slab
```

This gives us a useful target: make SLUB discard an entire 32 KiB slab while a
sheaf still contains pointers into it.

---

## Building a stale sheaf

The final exploit starts with 450 module allocations on CPU 0. The allocation
layout is deterministic enough that I can group indices by the order-3 slab
that contains them.

I then switch to CPU 1. That is important: this cache's CPU 1 main and spare
sheaves have not been used yet, so the free path begins in a known state.

The source uses named groups of 12 indices:

```text
G0, G1 ... G9
TARGET
X
P1 ... P5
PRIME0 ... PRIME10
TB1, TB2
Q, R
```

The exact index tables are in `exploit.c`. Conceptually, they do three jobs.

### 1. Fill the barn

The exploit first performs:

```c
free_group(G0);
free_group(G1);
...
free_group(G9);
free_group(TARGET);
free_group(X);
```

After the required main/spare rotations, the barn is full and contains the
target sheaf. Eight of that sheaf's twelve entries point into the victim
order-3 slab; the remaining four are harmless filler.

At this point those eight target pointers must stay in the barn.

### 2. Prepare SLUB to discard an empty slab

SLUB normally retains some empty/partial slabs instead of immediately
returning their pages. The cache has a `min_partial` threshold, so simply
freeing the victim is not enough.

The `P` and `PRIME` groups complete and release several other order-3 slabs
first:

```c
free_group(P1);
...
free_group(P5);

for each PRIME group:
    free_group(PRIME);
```

This prepares both SLUB's partial-slab accounting and the page allocator's
per-CPU lists. In total, the priming stage releases twelve consecutive
order-3 pages before the victim is discarded.

### 3. Return a second copy of every live victim object

`TB1` and `TB2` contain duplicate references produced by the module bug:

```c
free_group(TB1);
free_group(TB2);
free_group(Q);
free_group(R);
```

Together they return another copy of all twelve allocated objects from the
victim slab. The four objects not handed to users were already free in the
slab.

SLUB now sees all 16 objects as free and releases the order-3 slab. However,
the barn still contains the earlier target sheaf with eight raw addresses
inside those released pages:

```text
Barn:
    [ other full sheaves ]
    [ TARGET: stale, stale, ... stale, filler ... ]

Buddy/page allocator:
    victim's eight pages are available for an unrelated cache
```

That is the main exploitation primitive: **stale kernel pointers to pages that
are no longer owned by the module's slab cache**.

---

## Turning the freed pages into credentials

We need those released pages to come back as something security-sensitive.
Credentials are a good target, but the module cache uses order-3 slabs while
the credential cache uses ordinary order-0 pages. I used System V message
queues as a bridge.

The exploit creates 16 queues with 100 messages each:

```c
enum {
    NR_QUEUES = 16,
    MSGS_PER_QUEUE = 100
};

struct {
    long type;
    char text[128];
} msg;
```

A 128-byte message plus its kernel header is served by `kmalloc-192`. Allocating
many of them encourages the buddy allocator to split our released order-3
block into normal 4 KiB pages.

The queues are then removed:

```c
msgctl(queue, IPC_RMID, NULL);
```

Some message cleanup is RCU-deferred, so the exploit waits ten seconds before
starting the credential spray.

The page journey is now roughly:

```text
d3kheap2pro order-3 slab
        ↓ discarded
buddy allocator order-3 block
        ↓ split by message allocations
kmalloc-192 order-0 slabs
        ↓ messages removed
free order-0 pages
        ↓ credential spray
cred slabs
```

The stale pointers in the barn never changed. They still refer to offsets in
the same physical memory, which now contains credentials.

---

## Spraying credentials without freeing them again

Before releasing the target slab, the exploit creates 180 detached worker
threads. Creating them early prevents task stacks and other thread setup
allocations from disturbing the recycled target pages later.

Every worker initially opens five `/dev/null` descriptors and waits on a
futex. When the main thread starts the spray, each worker repeats this five
times:

```c
close(reserved_fd);
open("/dev/null", O_RDONLY);
setuid(1000);
```

Calling `setuid()` makes the kernel prepare and commit a new credential.
Opening `/dev/null` first makes the file's `f_cred` field pin the old
credential, preventing it from being immediately freed and reused.

This leaves a dense set of live credential objects:

```text
180 workers × 5 pinned generations ≈ 900 credential allocations
```

Futexes and explicit worker phases make sure all threads finish each stage
before the heap is touched again.

---

## Triggering the stale allocations

The final module allocations use slots 450 through 485:

```c
for (int i = 450; i < 450 + 36; i++)
    alloc_one(i);
```

The first 24 allocations consume the `R` and `Q` batches. The next 12 reach
the target sheaf in the barn.

The module allocates its 2 KiB objects with zeroing enabled. A stale 2 KiB
allocation now lands over pages full of much smaller credentials and zeros
several of them:

```text
stale 0x800-byte module allocation
┌───────────────────────────────────────────┐
│ cred │ cred │ cred │ cred │ ...           │
└───────────────────────────────────────────┘
                    ↓
             all zeroed
```

One or more worker threads are now using a zeroed `struct cred`.

---

## Why I used `chmod` instead of opening the flag

The old kernel-pwn slogan is:

> Zero a credential, get UID 0, read the flag.

That is only half true on a modern kernel. A credential contains numeric IDs,
but it also contains pointers such as:

- user and user-namespace pointers;
- group information;
- security/LSM data; and
- reference-counted bookkeeping.

Zeroing everything does make `uid`, `euid`, `fsuid`, and friends equal zero,
but it also makes those pointers `NULL`. Complicated operations may fail or
crash when the kernel tries to use the broken fields.

The reliable split was:

1. Corrupted workers repeatedly call only:

   ```c
   chmod("/flag", 0444);
   ```

2. A zeroed credential has `fsuid == 0`, which passes the owner check on the
   root-owned flag.

3. Once one worker succeeds, it sets an atomic flag.

4. The main thread still has an intact `ctf` credential. It safely opens the
   now world-readable `/flag` and prints it.

The important worker loop is:

```c
for (;;) {
    if (syscall(SYS_chmod, "/flag", 0444) == 0) {
        atomic_store(&flag_chmodded, 1);
        for (;;)
            syscall(SYS_sched_yield);
    }
    syscall(SYS_sched_yield);
}
```

Raw syscalls keep libc and thread-cancellation machinery out of the corrupted
credential path.

---

## Reliability details

Kernel heap exploits are fussy, and this one has several moving pieces. These
details made the final version repeatable:

- Pin the initial module allocations to CPU 0.
- Perform the controlled sheaf operations on CPU 1.
- Create worker tasks before recycling the target pages.
- Use futex barriers instead of timing guesses for worker phases.
- Pin old credentials with `file->f_cred`.
- Wait ten seconds for deferred message destruction.
- Open 64 harmless `/dev/null` files before the module burst to consume a
  likely KFENCE sampling window.
- Use a data-only attack so KASLR, SMEP, SMAP, and KPTI do not matter.

The supplied kernel has KFENCE enabled with a 100 ms sampling interval. Under
the supplied QEMU setup I also occasionally saw an early-boot KFENCE/static-key
`int3` panic before reaching the shell. That is an instance retry, not an
exploit failure.

---

## Building and testing

I built a small static binary so it did not depend on guest libraries:

```sh
musl-gcc -O2 -static -pthread exploit.c -o exploit
```

The resulting solver was:

```text
ELF 64-bit LSB executable, x86-64, statically linked
SHA-256:
8987c3eea45675d51f534e819b2788d50b0e7838faacec14b3ab62bf76378102
```

For local testing I copied it into a duplicate of the supplied rootfs,
`rootfs-exploit.qcow2`, booted the VM, and ran it as the normal `ctf` user.
The full source is in `exploit.c` beside this writeup.

The successful local output looked like:

```text
[+] stale allocations triggered
[+] flag: flag{...}
```

---

## Remote run

The remote service was:

```sh
ncat --ssl r2wgdhzq5nate3fbwkf4bc6yy54.cloud.d3c.tf 443
```

I compressed and base64-encoded the static solver, uploaded it in paced
512-character chunks, and reconstructed it in `/tmp`:

```sh
base64 -d /tmp/e | gzip -d > /tmp/x
chmod +x /tmp/x
sha256sum /tmp/x
/tmp/x
```

Pacing matters because sending the whole base64 stream at once can overflow
the emulated serial input and silently drop characters.

The final remote output was:

```text
[+] stale allocations triggered
[+] flag: d3ctf{everYthinG-th@T-kllLs_ME_m@KE5_mE_fee1-4liVE7}
```

---

## Things that did not work

### A normal freelist-poisoning exploit

The sheaf fast path moves arrays of pointers rather than relying only on an
in-object linked freelist. There is also no convenient module read/write
operation for modifying a freed object's freelist word.

### Spraying credentials immediately

The module owns dedicated order-3 slabs, while credentials come from a
different cache backed by order-0 pages. Cross-cache reuse only became
reliable after fully discarding the victim slab and using messages to split
and recycle its pages.

### Reading the flag from the corrupted worker

A fully zeroed credential has root-looking numeric IDs but invalid namespace
and security pointers. Keeping the corrupted thread's job to one `chmod`
operation was much safer.

### Heap spraying without CPU affinity

Sheaves are per-CPU. Letting the scheduler move the exploit between CPUs made
the batches land in different main/spare sheaves and destroyed the planned
barn order.

---

## Final takeaway

The vulnerability itself is one missing pointer clear:

```c
kmem_cache_free(cache, slot->buffer);
// slot->buffer should have been cleared
```

The interesting part is everything after that. Linux 7.1's sheaves change
SLUB exploitation from manipulating a linked list into manipulating batches
of pointers. Once a stale batch survives longer than its backing slab, normal
page-level cross-cache techniques work again.

The final chain was:

```text
module refcount bug
    → double-free
    → duplicate pointers in sheaves
    → victim order-3 slab discarded
    → stale target sheaf survives in the barn
    → SysV messages split/recycle the pages
    → worker credentials reclaim them
    → stale 2 KiB allocations zero credentials
    → corrupted worker chmods /flag to 0444
    → intact main thread reads the flag
```

It is a long chain, but each step has a simple purpose: keep an old address,
make the memory change owners, then use the old address to modify the new
owner.

