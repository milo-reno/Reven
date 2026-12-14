<!-- 来源：https://ghproxy.net/https://raw.githubusercontent.com/hax1ng/d3ctf-2026-writeups/main/crypto/d3hferp/README.md ｜ 抓取：2026-10-13 17:51 ｜ 发布：unknown -->
# D3HFERP Writeup

> 赛事：D3CTF2026 ｜ 方向：crypto ｜ 原文：https://ghproxy.net/https://raw.githubusercontent.com/hax1ng/d3ctf-2026-writeups/main/crypto/d3hferp/README.md
> 发布日期：**未能从页面识别（unknown）** ｜ 抓取日期：2026-10-13
> 用途：本机离线查阅（`kb search --kind ctfwp`）。**版权归原作者**，不外发、不再分发。

# D3HFERP Writeup

**Category:** Crypto  
**Points:** 1000  
**Flag:** `d3ctf{S1mpl3_Att4ck_br34ks_HFERP_2026}`

## TL;DR

The challenge implements a toy version of **HFERP**, a multivariate
post-quantum encryption scheme.

At first, the public key looks like 53 completely random quadratic equations in
31 unknowns over the tiny field \(\mathbb F_3=\{0,1,2\}\). Directly solving that
system is unpleasant.

However, 20 of those equations secretly come from one low-degree polynomial
over the large field \(\mathbb F_{3^{20}}\). A suitable extension-field linear
combination of their quadratic matrices has rank only 2. Output scrambling
hides the combination, but cannot remove this rank defect.

I used a support-minors MinRank attack to:

1. recover the hidden 20-dimensional HFE equation space;
2. recover the 11-dimensional oil-variable space;
3. reconstruct an extension-field rank-2 equation;
4. rewrite it as a quartic in one field element;
5. solve that quartic for each ciphertext block;
6. recover the remaining oil variables with linear algebra;
7. join the base-3 blocks and decode the flag.

This is essentially the “big-field support-minors” weakness discussed in
[Improved Cryptanalysis of HFERP](https://www.nist.gov/publications/improved-cryptanalysis-hferp-unseen-implications-simple-attack).

---

## What the challenge is doing

The important parameters are:

```python
q, d, o, r, s = 3, 20, 11, 11, 11
n = d + o             # 31 input variables
m = d + o + r + s     # 53 output equations
```

Everything is over \(\mathbb F_3\).

The 31 secret input coordinates are split into:

- 20 “vinegar” or HFE coordinates;
- 11 “oil” coordinates.

The 53 central equations are split into three groups:

| Equations | Count | Structure |
|---|---:|---|
| HFE | 20 | Depend only on the first 20 variables |
| UOV-like | 22 | No oil-times-oil terms |
| Random “plus” equations | 11 | Fully random |

Finally, random invertible matrices scramble both the input coordinates and the
output equations. This is why none of those groups is visible in the supplied
public key.

### The hidden-field part

The first 20 variables are interpreted as one element

\[
X\in K=\mathbb F_{3^{20}}.
\]

The HFE part evaluates

\[
Q(X)+L(X)+c
  = a_0X^2+a_1X^4+b_0X+b_1X^3+c.
\]

Although this is a quartic over \(K\), writing the result in an
\(\mathbb F_3\)-basis produces 20 multivariate quadratic equations.

That is the main trapdoor: decrypting the first layer privately means solving
one quartic rather than a generic system of 20 quadratics.

---

## Why the public equations are still distinguishable

Every quadratic polynomial can be represented by a symmetric matrix:

\[
p(x)=x^TPx+\ell^Tx+c.
\]

The public key contains 53 such matrices \(P_0,\ldots,P_{52}\).

The output transformation replaces the secret equations by linear
combinations, but the span of the matrices is unchanged. Therefore, somewhere
inside the public span is an extension-field combination

\[
Q=\sum_{i=0}^{52} y_iP_i
\]

that corresponds to the hidden field equation.

Let the secret field input be the linear form

\[
X=u\cdot x
\]

for some \(u\in K^{31}\). Since \(x\) has base-field coordinates,

\[
X^3=u^3\cdot x.
\]

The quadratic part of the hidden quartic has matrix

\[
Q
=a_0u^Tu
+\frac{a_1}{2}\left(u^T u^3+(u^3)^Tu\right).
\]

Its row space is contained in

\[
\operatorname{span}_K\{u,u^3\},
\]

so its rank over \(K\) is at most 2.

That tiny rank is the leak. A random \(31\times31\) matrix would almost always
have rank 31.

---

## Finding the rank-2 combination

We want coefficients \(y_i\in K\) such that

\[
\operatorname{rank}_K\left(\sum_i y_iP_i\right)\leq2.
\]

Brute-forcing the \(y_i\)'s is obviously impossible, so I used support-minors
modeling.

### Rank 2 without giant determinants

A matrix has rank at most 2 when all of its rows live in a 2-dimensional
space. Pick 8 rows of the unknown matrix and introduce support coordinates
\(c_{ij}\) for that 2-dimensional row space.

For every three selected rows \(i<j<k\), the following relation must hold:

\[
c_{jk}A_i-c_{ik}A_j+c_{ij}A_k=0.
\]

Here each row \(A_i\) is linear in the unknown \(y\)'s, so these equations are
bilinear in \(y\) and \(c\).

I normalized

\[
y_{52}=1,\qquad c_{01}=1.
\]

With 8 selected rows, the system has:

\[
31\binom83=1736
\]

bilinear equations.

After linearizing products such as \(y_ic_{jk}\), there are:

\[
53\binom82=1484
\]

monomials. This is heavily overdetermined and very friendly to linear algebra
and Gröbner-basis software.

`make_support_msolve.py` creates this system:

```bash
python3 make_support_msolve.py
```

I solved it using `msolve`:

```bash
msolve -f support.ms -o support.out -t 18 -v 2
```

The result had quotient dimension 40, but its square-free elimination
polynomial had degree 20. The extra dimension comes from multiplicity/support
artifacts; the actual field orbit has the expected degree 20.

---

## Recovering the HFE and oil spaces

There is also a convenient base-field shortcut.

`attack_output.sage` constructs the linearized support-minors matrix directly.
Its right kernel has dimension 40, but half of that lives only in the auxiliary
support variables. Projecting the kernel onto the actual \(y\)-coordinates has
dimension 20.

That projection is exactly the hidden HFE output space:

```text
support matrix (1736, 1484) rank 1444
linearized kernel dimension 40
base projection rank 20
HFE output coefficient rank 20
```

For each of those 20 coefficient vectors, I combined the public quadratic
matrices. All resulting matrices share the same 11-dimensional kernel:

```text
oil basis (11, 31) rank 11
```

Why? The HFE equations depend only on the 20 hidden-field coordinates. Any
input that changes only the 11 oil coordinates is invisible to their quadratic
parts.

The script saves:

- `hfe_coeffs.txt` — a basis for the hidden HFE output equations;
- `oil_basis.txt` — a basis for the hidden oil input space.

Run it with:

```bash
sage-run attack_output.sage 0
```

---

## Turning the MinRank solution back into a quartic

`msolve` gives a rational parametrization. Its degree-20 elimination polynomial
defines a copy of

\[
K=\mathbb F_{3^{20}}.
\]

For a root \(z\) of that polynomial, `msolve` encodes every variable as

\[
y_i=-\frac{p_i(z)}{d(z)}.
\]

In this instance \(d(z)=1\). Substituting these values gave a public matrix
combination of rank exactly 2:

```text
extension-field public combination rank: 2
```

### Recovering the hidden input form

Let \(r_0,r_1\) be a basis for the row space of the rank-2 matrix. The desired
vector \(u\) has the form

\[
u=r_0+t r_1
\]

and must satisfy

\[
u^3\in\operatorname{span}\{r_0,r_1\}.
\]

Cubing gives

\[
u^3=r_0^3+t^3r_1^3.
\]

This turns the search for \(t^3\) into a small linear system over \(K\). Once
\(t^3\) is known, the inverse Frobenius map gives

\[
t=(t^3)^{3^{19}}.
\]

Now both \(u\) and \(u^3\) are known.

I fitted the quadratic matrix against

\[
u^Tu
\quad\text{and}\quad
\frac12\left(u^Tu^3+(u^3)^Tu\right)
\]

to recover \(a_0,a_1\). The public linear part similarly lies in
\(\operatorname{span}\{u,u^3\}\), giving \(b_0,b_1\).

At this point the scary 53-equation public map contains an explicitly recovered
quartic:

\[
a_1X^4+b_1X^3+a_0X^2+b_0X+c.
\]

---

## Decrypting one ciphertext block

For a ciphertext block \(ct\), combine its 53 coordinates using the same
extension-field coefficients:

\[
Y=\sum_i y_i\,ct_i.
\]

The hidden field value \(X\) must satisfy

\[
a_1X^4+b_1X^3+a_0X^2+b_0X+c-Y=0.
\]

This is just a quartic over \(K\), so it has at most four candidates.

### Recovering a public input representative

Expand the coefficients of \(u\) in an \(\mathbb F_3\)-basis of \(K\). This
creates a \(20\times31\) base-field matrix representing

\[
x\longmapsto u\cdot x.
\]

For each quartic root \(X\), solve

\[
u\cdot x_0=X.
\]

The solutions form an affine space:

\[
x=x_0+O\lambda,
\]

where \(O\) is the recovered 11-dimensional oil space and
\(\lambda\in\mathbb F_3^{11}\).

### Using the UOV equations

A quadratic form is UOV-shaped when its oil-times-oil block is zero. Restrict
every public matrix to \(O\times O\) and solve for combinations whose
restriction vanishes.

This gives a 42-dimensional output space:

- 20 HFE equations;
- 22 UOV-like equations.

After removing the recovered 20-dimensional HFE part, 22 UOV equations remain.
Once \(x_0\) is fixed, these equations are linear in the 11 unknown oil
coordinates \(\lambda\).

So each candidate root is completed using an ordinary \(22\times11\) linear
system. The final candidate is checked against all 53 public equations. Each
ciphertext block had exactly one valid result.

---

## Recovered base-3 blocks

The seven plaintext vectors were:

```text
1122021101010012111120012210221
0200011020011011101100100111222
1012220022121121010110011012200
0122110000212122120111211202010
1111211010122221101202122211220
1102101202122000010202111212101
1100100121012201000000000000000
```

The challenge packing function treats these as consecutive little-endian
base-3 digits. Concatenating the vectors and computing

\[
N=\sum_i d_i3^i
\]

produces the original byte string.

The first two bytes contain the flag length:

```text
length = 38
```

The following 38 bytes decode to:

```text
d3ctf{S1mpl3_Att4ck_br34ks_HFERP_2026}
```

---

## Reproduction

The included scripts divide the attack into three steps:

```bash
# 1. Recover the HFE output subspace and the oil input space.
sage-run attack_output.sage 0

# 2. Build and solve the extension-field support-minors system.
python3 make_support_msolve.py
msolve -f support.ms -o support.out -t 18 -v 2

# 3. Recover the quartic, decrypt every block, and decode the flag.
sage-run solve.sage
```

Expected final output:

```text
extension-field public combination rank: 2
recovered hidden quartic coefficients
block 0 1122021101010012111120012210221
block 1 0200011020011011101100100111222
block 2 1012220022121121010110011012200
block 3 0122110000212122120111211202010
block 4 1111211010122221101202122211220
block 5 1102101202122000010202111212101
block 6 1100100121012201000000000000000
length: 38
flag: d3ctf{S1mpl3_Att4ck_br34ks_HFERP_2026}
```

---

## Takeaway

The public key looks like a large random multivariate system, but its hidden
field component has a very small extension-field rank. Random input and output
transformations disguise *where* that component is, but they do not destroy
the rank invariant.

Once the rank-2 combination is recovered, the supposed 31-variable problem
collapses into:

1. one quartic equation over \(\mathbb F_{3^{20}}\);
2. one small linear system for the oil variables.

In other words, the title of the recovered flag is quite literal: the Simple
Attack really does break this HFERP instance.

