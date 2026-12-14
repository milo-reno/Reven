<!-- 来源：https://7rocky.github.io/ctf/other/balsn-ctf/prime/ ｜ 抓取：2026-10-14 14:32 ｜ 发布：unknown -->
# Prime

> 赛事：7rocky/balsn-ctf ｜ 方向：misc ｜ 原文：https://7rocky.github.io/ctf/other/balsn-ctf/prime/
> 发布日期：**未能从页面识别（unknown）** ｜ 抓取日期：2026-10-14
> 用途：本机离线查阅（`kb search --kind ctfwp`）。**版权归原作者**，不外发、不再分发。

Se nos proporciona el código fuente del servidor en SageMath:

```
import
 
gmpy2

import
 
random

from
 
secret
 
import
 
FLAG

def
 
main
():

 
n
 
=
 
int
(
input
(
"prime: "
))

 
if
 
n
 
<=
 
0
:

 
print
(
"No mystiz trick"
)

 
elif
 
n
.
bit_length
() 
<
 
256
 
or
 
n
.
bit_length
() 
>
 
512
:

 
print
(
"Not in range"
)

 
elif
 
not
 
is_prime
(
n
):

 
print
(
"Not prime"
)

 
else
:

 
x
 
=
 
int
(
input
(
"factor: "
))

 
if
 
x
 
>
 
1
 
and
 
x
 
<
 
n
 
and
 
n
 
%
 
x
 
==
 
0
:

 
print
(
"You got me"
)

 
print
(
FLAG
)

 
else
:

 
print
(
"gg"
)

def
 
is_prime
(
n
):

 
# check if n = a^b for some a, b > 1

 
for
 
i
 
in
 
range
(
2
, 
n
.bit_length()):

 
root
, 
is_exact
 
=
 
gmpy2
.iroot(
n
, 
i
)

 
if
 
is_exact
:

 
return
 
False

 
rs
 
=
 [
2
, 
3
, 
5
, 
7
, 
11
, 
13
, 
17
, 
19
, 
23
, 
29
, 
31
, 
37
, 
41
, 
43
, 
47
, 
53
, 
59
, 
61
, 
67
, 
71
, 
73
, 
79
, 
83
, 
89
, 
97
]

 
return
 
all
(
test
(
n
, 
r
) 
for
 
r
 
in
 
rs
)

def
 
test
(
n
, 
r
):

 
"""

 check whether `(x + a) ^ n = x ^ n + a (mod x ^ r
 - 1)` in Z/nZ for some `a`.

 """

 R.
<
x
>
 
=
 Zmod(n)[]

 
S
 
=
 R.quotient_ring(x 
^
 
r
 
-
 
1
)

 
a
 
=
 
1
 
+
 
random
.
getrandbits
(
8
)

 
if
 
S
(x 
+
 
a
) 
^
 
n
 
!=
 
S
(x 
^
 (
n
 
%
 
r
)) 
+
 
a
:

 
return
 
False

 
return
 
True

if
 
__name__
 
==
 
"__main__"
:

 
main
()
```

## Análisis del código fuente

El script implementa la prueba de primalidad AKS y pide un número primo que tenga un factor diferente de y el mismo número:

```
def
 
main
():

 
n
 
=
 
int
(
input
(
"prime: "
))

 
if
 
n
 
<=
 
0
:

 
print
(
"No mystiz trick"
)

 
elif
 
n
.
bit_length
() 
<
 
256
 
or
 
n
.
bit_length
() 
>
 
512
:

 
print
(
"Not in range"
)

 
elif
 
not
 
is_prime
(
n
):

 
print
(
"Not prime"
)

 
else
:

 
x
 
=
 
int
(
input
(
"factor: "
))

 
if
 
x
 
>
 
1
 
and
 
x
 
<
 
n
 
and
 
n
 
%
 
x
 
==
 
0
:

 
print
(
"You got me"
)

 
print
(
FLAG
)

 
else
:

 
print
(
"gg"
)

def
 
is_prime
(
n
):

 
# check if n = a^b for some a, b > 1

 
for
 
i
 
in
 
range
(
2
, 
n
.bit_length()):

 
root
, 
is_exact
 
=
 
gmpy2
.iroot(
n
, 
i
)

 
if
 
is_exact
:

 
return
 
False
```

Si esto sucede, el servidor mostrará la flag . Pero esto es una contradicción, ya que un número primo solo es divisible entre y entre sí mismo. Por lo tanto, el objetivo del reto es enviar un número compuesto especial que sea considerado como número primo por la implementación de la prueba de primalidad AKS. En resumen, necesitamos romper esta prueba de primalidad.

### Prueba de primalidad AKS

En primer lugar, necesitamos investigar un poco sobre la prueba de primalidad AKS. Encontré buena información sobre estos recursos:

Wikipedia

PRIMES is in P

WXML Final Report: AKS Primality Test

Básicamente, la prueba está construida a partir del Pequeño Teorema de Fermat, donde . Esto es válido para todos los números primos, pero hay otros números especiales que también satisfacen la condición. (números de Carmichael, más sobre esto a continuación). Para superar esto, la prueba AKS considera la potencia -ésima de un monomio , y se cumple que

Ya que . La congruencia anterior es cierta solo para números primos. Como resultado, dado un número , la prueba AKS toma un monomio por un cierto y calcula . Solo si al reducir módulo se obtiene como resultado , entonces es primo.

La prueba de AKS utiliza también un polinomio irreducible para hacer que el cálculo sea más eficiente, es decir:

Aplicar módulo no cambia el resultado de la prueba, solo reduce el grado de en cada iteración para ser más eficiente.

De acuerdo con PRIMES is in P , Estos son los pasos del algoritmo AKS:

Input: integer . If for and , output COMPOSITE . Find the smallest such that . If for some , output COMPOSITE . If , output PRIME . For to do if , output COMPOSITE ; Output PRIME .

Input: integer .

If for and , output COMPOSITE .

Find the smallest such that .

If for some , output COMPOSITE .

If , output PRIME .

For to do if , output COMPOSITE ;

Output PRIME .

### El fallo de implementación

Hemos visto que la prueba AKS es determinista, entonces, ¿cómo vamos a romperla? Bueno, esta es solo una implementación vulnerable:

```
def
 
is_prime
(
n
):

 
# check if n = a^b for some a, b > 1

 
for
 
i
 
in
 
range
(
2
, 
n
.bit_length()):

 
root
, 
is_exact
 
=
 
gmpy2
.iroot(
n
, 
i
)

 
if
 
is_exact
:

 
return
 
False

 
rs
 
=
 [
2
, 
3
, 
5
, 
7
, 
11
, 
13
, 
17
, 
19
, 
23
, 
29
, 
31
, 
37
, 
41
, 
43
, 
47
, 
53
, 
59
, 
61
, 
67
, 
71
, 
73
, 
79
, 
83
, 
89
, 
97
]

 
return
 
all
(
test
(
n
, 
r
) 
for
 
r
 
in
 
rs
)

def
 
test
(
n
, 
r
):

 
"""

 check whether `(x + a) ^ n = x ^ n + a (mod x ^ r
 - 1)` in Z/nZ for some `a`.

 """

 R.
<
x
>
 
=
 Zmod(n)[]

 
S
 
=
 R.quotient_ring(x 
^
 
r
 
-
 
1
)

 
a
 
=
 
1
 
+
 
random
.
getrandbits
(
8
)

 
if
 
S
(x 
+
 
a
) 
^
 
n
 
!=
 
S
(x 
^
 (
n
 
%
 
r
)) 
+
 
a
:

 
return
 
False

 
return
 
True
```

Hay dos cosas en esta implementación que difieren del algoritmo.:

El script de SageMath utiliza pruebas varios valores de (todos los números primos de menores que ), mientras que el algoritmo AKS sugiere buscar un valor específico de (paso 2)

El script de SageMath toma un valor aleatorio para la prueba, mientras que el algoritmo de AKS itera desde hasta (paso 5)

## Rompiendo la implementación de AKS

No está claro qué puede suceder si o no se eligen correctamente, o lo peligroso que es para que la prueba falle.

Después de investigar sobre cómo romper pruebas de primalidad, podemos encontrar los números de Carmichael . Estos son números compuestos que satisfacen el Pequeño Teorema de Fermat. En otras palabras, es un número Carmichael si es compuesto y fpara cualquier entero que es coprimo con .

Vamos a probarlo:

```
$
 
sage
 -q

sage:
 
import
 
gmpy2

....:
 
import
 
random

sage:

sage:
 
def
 
test
(n, r):

....: 
 
"""

....:
 
 check whether `(x + a) ^ n = x ^ n + a (mod x ^ r - 1)` in Z/nZ for some `a`.

....:
 
 """

....: 
 R.<x> = Zmod(n)[]

....: 
 S = R.quotient_ring(x ^ r - 
1
)

....:

....: 
 a = 
1
 + random.getrandbits(
8
)

....: 
 
if
 S(x + a) ^ n != S(x ^ (n % r)) + a:

....: 
 
return
 
False

....: 
 
return
 
True

....:

sage: 
test(
561
, 
2
)
True

sage: 
test(
561
, 
3
)
False

sage: 
test(
561
, 
4
)
False

sage: 
test(
561
, 
5
)
False

sage: 
test(
1105
, 
2
)
True

sage: 
test(
1105
, 
3
)
False

sage: 
test(
1729
, 
2
)
True

sage: 
test(
1729
, 
3
)
True

sage: 
test(
1729
, 
5
)
False
```

### Encontrando números de Carmichael

Algunos números de Carmichael devuelven True , Podríamos estar en el camino correcto. Hay una manera de generar algunos números de Carmichael: si y y son números primos para algún , entonces es un número de Carmichael. Vamos a generar unos cuantos:

```
$
 
python3
 -q
>>> from Crypto.Util.number import isPrime
>>>
>>> for k in range(1000):
... if isPrime(6 * k + 1) and isPrime(12 * k + 1) and isPrime(18 * k + 1):
... print(k, (6 * k + 1) * (12 * k + 1) * (18 * k + 1))
...
1 1729
6 294409
35 56052361
45 118901521
51 172947529
55 216821881
56 228842209
100 1299963601
121 2301745249
195 9624742921
206 11346205609
216 13079177569
255 21515221081
276 27278026129
370 65700513721
380 71171308081
426 100264053529
506 168003672409
510 172018713961
511 173032371289
710 464052305161
741 527519713969
800 663805468801
825 727993807201
871 856666552249
930 1042789205881
975 1201586232601
```

Probemos el último con todos con los valores de de la implementación:

```
sage: 
rs = [
2
, 
3
, 
5
, 
7
, 
11
, 
13
, 
17
, 
19
, 
23
, 
29
, 
31
, 
37
, 
41
, 
43
, 
47
, 
53
, 
59
, 
61
, 
67
, 
71
, 
73
, 
79
, 
83
, 
89
, 
97
]

sage: 
[(r, test(
1201586232601
, r)) 
for
 r 
in
 rs]
[(2, True),
 (3, True),
 (5, True),
 (7, False),
 (11, False),
 (13, True),
 (17, False),
 (19, False),
 (23, False),
 (29, False),
 (31, False),
 (37, False),
 (41, False),
 (43, False),
 (47, False),
 (53, False),
 (59, False),
 (61, False),
 (67, False),
 (71, False),
 (73, False),
 (79, False),
 (83, False),
 (89, False),
 (97, False)]
```

Como se puede ver, para , la prueba falla. Ahora tenemos que averiguar por qué.

Después de muchas pruebas con números más grandes de Carmichael, descubrí que la prueba falla cuando divide a . Como y los tres factores son números primos, entonces .

En el ejemplo anterior, es el número de Carmichael con , por lo que , que es divisible por todo .

## Solución

Entonces, necesitamos un número tal que sea divisible por todos los números primos menores que . Esto se puede lograr fácilmente estableciendo y luego para algún entero . Así, como es divisible por cada en la implementación de AKS, también los será y romperemos la prueba.

```
>>> from math import prod
>>>
>>> rs = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97]
>>> k_0 = prod(rs[2:])
>>> k_0
384261327324253070792183691221959345
>>>
>>> m = 1
>>> while True:
... k = m * k_0
... m += 1
... if isPrime(6 * k + 1) and isPrime(12 * k + 1) and isPrime(18 * k + 1):
... print(k, (6 * k + 1) * (12 * k + 1) * (18 * k + 1))
... break
...
141792429782649383122315782060902998305 3694572010169851255631956434046586025725603891058582291439147359413655694039141973775417050450842378469305302694178881
```

Y aquí tenemos un candidato y rompe la prueba:

```
sage: 
[(r, test(
3694572010169851255631956434046586025725603891058582291439147359413655694039141973775417050450842378469305302694178881
, r)) 
for
 r 
in
 rs]
[(2, True),
 (3, True),
 (5, True),
 (7, True),
 (11, True),
 (13, True),
 (17, True),
 (19, True),
 (23, True),
 (29, True),
 (31, True),
 (37, True),
 (41, True),
 (43, True),
 (47, True),
 (53, True),
 (59, True),
 (61, True),
 (67, True),
 (71, True),
 (73, True),
 (79, True),
 (83, True),
 (89, True),
 (97, True)]
```

## Flag

Ahora que tenemos un número Carmichael que rompe la prueba y su valor de correspondiente, debemos ingresar el número y un factor (por ejemplo, ) para obtener la flag :

```
$
 
nc
 prime.balsnctf.com 10003
prime: 3694572010169851255631956434046586025725603891058582291439147359413655694039141973775417050450842378469305302694178881
factor: 850754578695896298733894692365417989831
You got me
BALSN{th3_imp1_15_bR0k3n_4nd_mUch_sL0W3r_tH4n_pycrypto_is_prime_qwq}
```
