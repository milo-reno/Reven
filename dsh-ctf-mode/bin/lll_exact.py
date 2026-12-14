"""312/272 partial-d attack: exact LLL (Fraction) + Coppersmith known-MSBs-of-p."""
import math
from fractions import Fraction
from sympy import Poly, symbols, gcd as sgcd

x = symbols('x')


def lll_reduce(basis, delta=Fraction(3, 4)):
    """LLL over ZZ, exact rational Gram-Schmidt (sympy algorithm, exact rounding)."""
    B = [list(map(int, row)) for row in basis]
    m = len(B)
    n = len(B[0])
    half = Fraction(1, 2)
    y = [row[:] for row in B]
    ystar = [[Fraction(0)] * n for _ in range(m)]
    mu = [[Fraction(0)] * m for _ in range(m)]
    g = [Fraction(0)] * m

    def dot(u, v):
        return sum(a * b for a, b in zip(u, v))

    def closest(z):
        f = Fraction(z) + half
        return int(f.numerator // f.denominator)

    for i in range(m):
        ystar[i] = [Fraction(t) for t in y[i]]
        for j in range(i):
            mu[i][j] = dot(y[i], ystar[j]) / g[j]
            ystar[i] = [ystar[i][z] - mu[i][j] * ystar[j][z] for z in range(n)]
        g[i] = dot(ystar[i], ystar[i])
        if g[i] == 0:
            raise ValueError('dependent rows')

    def reduce_row(k, l):
        r = closest(mu[k][l])
        if r:
            y[k] = [y[k][z] - r * y[l][z] for z in range(n)]
            for z in range(l):
                mu[k][z] -= r * mu[l][z]
            mu[k][l] -= r

    k = 1
    while k < m:
        if abs(mu[k][k - 1]) > half:
            reduce_row(k, k - 1)
        if g[k] >= (delta - mu[k][k - 1] ** 2) * g[k - 1]:
            for l in range(k - 2, -1, -1):
                if abs(mu[k][l]) > half:
                    reduce_row(k, l)
            k += 1
        else:
            nu = mu[k][k - 1]
            alpha = g[k] + nu ** 2 * g[k - 1]
            beta = g[k - 1] / alpha
            mu[k][k - 1] = nu * beta
            g[k] = g[k] * beta
            g[k - 1] = alpha
            y[k], y[k - 1] = y[k - 1], y[k]
            mu[k][:k - 1], mu[k - 1][:k - 1] = mu[k - 1][:k - 1], mu[k][:k - 1]
            for i in range(k + 1, m):
                xi = mu[i][k]
                mu[i][k] = mu[i][k - 1] - nu * xi
                mu[i][k - 1] = mu[k][k - 1] * mu[i][k] + xi
            k = max(k - 1, 1)
    return y


def coppersmith_partial_p(N, p0, X, m=3):
    """f(x)=x+p0 monic, p=p0+x0 divides N, |x0|<=X.  beta=1/2, delta=1."""
    t = m
    f = Poly(x + p0, x, domain='ZZ')
    polys = [(x ** j) * (f ** i) * N ** (m - i) for i in range(m) for j in range(1)]
    polys += [(x ** i) * (f ** m) for i in range(t)]
    deg = max(p.degree() for p in polys)
    rows = []
    for p in polys:
        row = []
        for kk in range(deg + 1):
            c = p.coeff_monomial(x ** kk) if kk <= p.degree() else 0
            row.append(int(c) * X ** kk)
        rows.append(row)
    red = lll_reduce(rows)
    cand = []
    for row in red:
        if all(c == 0 for c in row):
            continue
        coeffs = []
        ok = True
        for kk, c in enumerate(row):
            if c % (X ** kk):
                ok = False
                break
            coeffs.append(c // X ** kk)
        if ok:
            cand.append(Poly(coeffs[::-1], x))
    found = []
    for i in range(len(cand)):
        for j in range(i + 1, len(cand)):
            gg = sgcd(cand[i], cand[j])
            if gg.degree() == 1:
                a = int(gg.coeff_monomial(x))
                b = int(gg.coeff_monomial(1))
                if a and (-b) % a == 0:
                    r = (-b) // a
                    p = p0 + r
                    if abs(r) <= X and p > 1 and N % p == 0:
                        found.append(p)
    return sorted(set(found)), cand


def derive_p0(N, e, D, k):
    """p0 approximation of p from (known high part D of d, candidate k)."""
    A = k * (N + 1) - e * D + 1
    if A <= 0 or A.bit_length() > N.bit_length() // 2 + 40:
        return None
    try:
        inv = pow(e % k, -1, k) if k > 1 else 0
    except ValueError:
        return None
    x0 = (A * inv) % k if k > 1 else 0
    C = (A - e * x0) // k
    disc = C * C - 4 * N
    if disc <= 0:
        return None
    p0 = (C - math.isqrt(disc)) // 2
    return p0 if p0 > 1 else None


def attack(N, e, dhi, t_range, Xextra=40, m_list=(2, 3, 4), log=print):
    for t in t_range:
        D = dhi << t
        base = (e * D) // N
        for k in (base + 1, base, base + 2, base - 1):
            if not (1 <= k < e):
                continue
            p0 = derive_p0(N, e, D, k)
            if p0 is None:
                continue
            X = 1 << (t + Xextra)
            for m in m_list:
                sols, cand = coppersmith_partial_p(N, p0, X, m=m)
                if sols:
                    log(f'  FACTOR t={t} k={k} m={m}')
                    return sols[0], dict(t=t, k=k, m=m)
    return None, None
