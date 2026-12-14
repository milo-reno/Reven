<!-- 来源：https://ghproxy.net/https://raw.githubusercontent.com/hax1ng/d3ctf-2026-writeups/main/pwn/d3kheap2pro-revenge/README.md ｜ 抓取：2026-10-13 17:51 ｜ 发布：unknown -->
# d3kheap2pro-revenge Writeup

> 赛事：D3CTF2026 ｜ 方向：pwn ｜ 原文：https://ghproxy.net/https://raw.githubusercontent.com/hax1ng/d3ctf-2026-writeups/main/pwn/d3kheap2pro-revenge/README.md
> 发布日期：**未能从页面识别（unknown）** ｜ 抓取日期：2026-10-13
> 用途：本机离线查阅（`kb search --kind ctfwp`）。**版权归原作者**，不外发、不再分发。

# d3kheap2pro-revenge Writeup

## The short version

The kernel module lets us allocate 2 KiB objects and "free" each object twice.
Normally that sounds like a straightforward double-free, but Linux 7.1's new
SLUB **sheaf** system changes where recently freed objects are stored.

The useful trick is:

1. Free enough objects to keep duplicate pointers inside a per-CPU sheaf.
2. Make SLUB return the actual backing pages to the buddy allocator.
3. Reclaim those pages with kernel credential objects.
4. Allocate through the stale sheaf pointers.
5. The module requests zeroed allocations, so it overwrites the credentials
   now living at those old addresses with zeroes.
6. A process with a zeroed `fsuid` can change the mode of the root-owned flag.

The final remote flag was:

```text
d3ctf{4nD-A_HUNdrED-P3rc3NT_rea5oN-To-RemeMB3r_The-naM3.6}
```

The complete exploit is in [`solve.c`](./solve.c).

---

## What the challenge gives us

The attachment contains:

- a Linux 7.1.4 kernel,
- a QCOW2 root filesystem,
- a kernel configuration,
- and a custom module named `d3kheap2pro.ko`.

The module creates:

```text
/proc/d3kheap2pro
```

It also creates a private slab cache containing objects of size `0x800`
(2048 bytes).

The important ioctls are:

```c
#define D3_ALLOC 0x3361626e
#define D3_FREE  0x74747261

struct request {
    size_t idx;
};
```

There are 512 global object slots.

---

## The bug

The allocation path is roughly:

```c
if (slots[idx] == NULL) {
    slots[idx] = kmem_cache_alloc(cache, GFP_KERNEL | __GFP_ZERO);
    atomic_set(&slots[idx]->ref, 1);
    atomic_inc(&slots[idx]->ref);
}
```

The object starts with a reference count of two.

The free path behaves roughly like this:

```c
if (atomic_read(&slots[idx]->ref) > 0) {
    atomic_dec(&slots[idx]->ref);
    kmem_cache_free(cache, slots[idx]);
}
```

The pointer is never cleared. More importantly,
`kmem_cache_free()` is called on **both** decrements.

Therefore this is legal from the module's point of view:

```c
d3op(D3_FREE, idx);
d3op(D3_FREE, idx);
```

Both calls pass the reference-count check, and both calls free the same kernel
pointer. That gives us a double-free.

---

## Why a normal double-free attack is not enough

Modern SLUB has several protections, and this kernel also enables hardened
freelists and randomized kmalloc caches.

Linux 7.1 additionally has **per-CPU sheaves**. A sheaf is basically a small,
fast container holding recently freed objects. It avoids constantly touching
the main slab freelist.

For this challenge's 2 KiB cache, the relevant values are:

| Property | Value |
|---|---:|
| Object size | `0x800` |
| Objects per slab | 16 |
| Slab order | 3 |
| Pages per slab | 8 |
| Sheaf capacity | 12 |
| Main + spare sheaves | 24 pointers |
| Ten full barn sheaves | 120 pointers |
| Total retained outside the slab freelist | 144 pointers |

The surprising behavior is that freeing an object validates its slab cache
**before** putting the pointer into a sheaf. Later, the fast allocation path
can pop that pointer from the sheaf without checking the backing slab again.

That creates the primitive we want:

> Keep a pointer in a sheaf, retire its old slab, reuse the physical pages for
> another kernel cache, and finally allocate through the stale pointer.

This is a cross-cache use-after-free hidden inside the allocator's fast path.

---

## Building the stale-pointer layout

The exploit initially allocates 144 challenge objects:

```c
#define TARGET_OBJS 96
#define FILLER_OBJS 48

for (size_t i = 0; i < 144; i++)
    d3op(D3_ALLOC, i);
```

The first 96 objects occupy six slabs:

```text
96 objects / 16 objects per slab = 6 slabs
```

### First frees

The first copy of each target pointer must eventually reach the real slab
freelist so that its slab can become empty and be returned to the page
allocator.

The frees are interleaved:

```c
for (size_t column = 0; column < 4; column++)
    for (size_t i = column; i < 96; i += 4)
        d3op(D3_FREE, i);
```

The odd-looking order keeps all six slabs partial at the same time. This helps
us get past SLUB's `min_partial` behavior instead of repeatedly emptying and
retaining only one slab.

### Duplicate frees

We then free the same 96 slots a second time:

```c
for (size_t i = 0; i < 96; i++)
    d3op(D3_FREE, i);
```

These are the duplicate pointers we want to preserve.

Finally, we free the 48 filler objects once:

```c
for (size_t i = 96; i < 144; i++)
    d3op(D3_FREE, i);
```

In total, this performs:

```text
96 first frees + 96 duplicate frees + 48 filler frees = 240 frees
```

Only 144 pointers fit in the sheaf system. The oldest 96 frees are flushed
back into the real SLUB freelists, emptying the six target slabs. The newer
144 entries, including the duplicate target pointers, remain cached in the
sheaves.

At this point:

- the real slabs can be retired and returned to the buddy allocator;
- the sheaves still contain pointers into those retired slabs.

---

## Reusing the retired pages with credentials

Now we need another useful kernel allocation to land on the retired pages.
I used `struct cred`, the object holding a process's UID, GID, capabilities,
and LSM security pointer.

### Making lots of distinct credentials

Changing securebits with:

```c
prctl(PR_SET_SECUREBITS, bits, 0, 0, 0);
```

causes the kernel to prepare and install a new credential.

First, the exploit enters a user namespace so the unprivileged process is
allowed to change its namespace-local securebits:

```c
unshare(CLONE_NEWUSER);
```

It also creates an `io_uring`. Registering a personality stores a reference to
the current credential:

```c
syscall(SYS_io_uring_register, ringfd,
        IORING_REGISTER_PERSONALITY, NULL, 0);
```

That is useful because it prevents old sprayed credentials from immediately
being freed through RCU.

Before retiring the challenge slabs, 512 credentials are allocated and pinned.
This consumes old partial credential slabs so later allocations are more
likely to request fresh pages.

### Worker processes

The exploit then creates as many lightweight worker processes as the guest's
process limit permits. On the challenge image this was 211.

They are created with:

```c
clone(worker_entry, stack,
      CLONE_VM | CLONE_FS | CLONE_SIGHAND | SIGCHLD, args);
```

Sharing the address space and filesystem keeps the memory cost low, while
omitting `CLONE_THREAD` means each worker still has its own current
credential.

After the target slabs have been retired, every worker:

1. allocates and pins 24 intermediate credentials;
2. installs one final credential and leaves it as its live current credential.

The intermediate credentials provide volume, while the final credentials are
the objects we hope to corrupt.

### Nudging page reuse

The exploit also touches and releases a 3 MiB anonymous mapping:

```c
groom = mmap(NULL, 3UL << 20, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

for (size_t off = 0; off < (3UL << 20); off += 0x1000)
    groom[off] = 0x41;

munmap(groom, 3UL << 20);
```

This churns the per-CPU page lists and makes it much more likely that the
following credential slabs reuse the recently retired order-3 pages.

---

## Triggering the stale allocations

The final allocator trigger performs another 144 allocations:

```c
for (size_t i = 144; i < 288; i++)
    d3op(D3_ALLOC, i);
```

These allocations drain the pointers retained by the challenge cache's
sheaves. Some are now stale pointers into pages occupied by credential slabs.

The module allocates with:

```c
GFP_KERNEL | __GFP_ZERO
```

So each stale allocation clears `0x800` bytes at its old address. It does not
merely return an overlapping pointer: it actively zeroes the credentials that
replaced the old challenge objects.

If a worker's current `struct cred` is hit, important fields become:

```text
uid   = 0
euid  = 0
fsuid = 0
gid   = 0
...
security = NULL
```

This is not a clean, healthy root credential. It is a broken credential full
of zeroes.

---

## Reading the flag without crashing Landlock

My first credential hit crashed the kernel while opening a file.

The reason is that the image enables Landlock. A freshly opened file can make
Landlock follow:

```text
current->cred->security
```

Our zeroed credential has `security == NULL`, so using it like a normal root
credential is unsafe.

The workaround is to open the flag **before** corrupting any credentials:

```c
flag_pathfd = open("/flag", O_PATH);
```

`O_PATH` gives us a reference to the inode without reading its contents.

After the stale allocation, every worker makes one carefully chosen syscall:

```c
syscall(SYS_fchmodat2, flag_pathfd, "", 0644, AT_EMPTY_PATH);
```

This applies `chmod` directly to the already-open descriptor. A worker whose
credential was zeroed has `fsuid == 0`, matching the root-owned flag, so the
operation succeeds.

The worker reports success through a pipe. The parent still has its original,
uncorrupted credential and can now safely do:

```c
int fd = open("/flag", O_RDONLY);
read(fd, buf, sizeof(buf));
```

Because the mode is now `0644`, the unprivileged parent can read it.

---

## Exploit flow from start to finish

Putting everything together:

1. Open `/flag` using `O_PATH`.
2. Create an `io_uring`.
3. Enter a user namespace.
4. Allocate and pin 512 credentials to exhaust old credential slabs.
5. Create lightweight workers and park them at barriers.
6. Allocate 144 objects from the vulnerable cache.
7. First-free 96 target objects in an interleaved order.
8. Second-free the same 96 objects.
9. Free another 48 filler objects.
10. The oldest pointers reach SLUB; the duplicate pointers stay in sheaves.
11. The six target slabs are returned to the page allocator.
12. Groom the per-CPU page lists.
13. Let workers spray pinned and live credentials onto the retired pages.
14. Allocate 144 challenge objects, draining the stale sheaf pointers.
15. `__GFP_ZERO` clears any credentials overlapping those stale objects.
16. A corrupted worker calls `fchmodat2()` through the pre-opened `O_PATH` FD.
17. The intact parent opens and reads the now-world-readable flag.

---

## Building and running

The exploit is statically linked so the minimal guest does not need any
libraries:

```bash
musl-gcc -static -O2 -Wall -Wextra -o solve solve.c
```

For local testing I added `-enable-kvm` to QEMU because this kernel was
unpleasantly slow and occasionally unreliable under TCG.

The final output locally was:

```text
[*] resurrecting stale pointers (reverse cross-cache allocation)
[*] waiting for a zeroed credential to read /flag
[+] local exploit succeeded: flag{arttnba3_t3s7_f1@9!}
```

The same binary was uploaded to the remote guest using gzip plus base64. Its
remote output ended with:

```text
[*] resurrecting stale pointers (reverse cross-cache allocation)
[*] waiting for a zeroed credential to read /flag
[+] local exploit succeeded: d3ctf{4nD-A_HUNdrED-P3rc3NT_rea5oN-To-RemeMB3r_The-naM3.6}
```

---

## Final thoughts

The module's reference-count bug is tiny, but the intended exploitation path
is very tied to the allocator changes in this kernel.

The main lesson is that allocator caches are not just an implementation
detail. A security check on the **free** path is not sufficient if an
allocation fast path can later return a pointer whose backing slab has changed
ownership.

In less formal terms: SLUB put our duplicate pointer in a drawer, threw away
the house it pointed into, built a credential slab on the same land, and then
handed us the old key.

