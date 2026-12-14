# Crypto
- 把给定量写成方程/格，找减少未知量的攻击；小实例本地验证后再打真数据。
- 本机有 **sage 10.9**（`sage run.sage` / `sage -c "..."` / `sage-python -c "import sage.all ..."`）：格（`Matrix(ZZ,...).LLL()/BKZ`）、椭圆曲线、`GF(p^n)`、`factor`/`discrete_log`/`Zmod(n)` 直接写 sage 原生语法，别再手工翻译成 sympy。
- 小整数用 venv python（z3/gmpy2/sympy）；要 `sage.all` 语义就切 sage，两边别混跑。
