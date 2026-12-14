# dsh-ctf-mode —— CTF 解题模式 bundle 的运行镜像
# bundle 本体是 DSH agent preset（cordis.patch.yml + persona + refs/ + prompts/ + bin/），
# 这个镜像把它连同 node/python 运行时一起打包，便于在平台上按镜像分发。
FROM node:20-slim

LABEL org.opencontainers.image.title="dsh-ctf-mode" \
      org.opencontainers.image.description="DSH CTF 解题模式 bundle：persona + 11 篇题型知识库 refs + 作战手册 + bin 工具" \
      org.opencontainers.image.version="1.0.0" \
      org.opencontainers.image.source="dsh-agent-preset dsh-ctf-mode"

ENV DEBIAN_FRONTEND=noninteractive \
    DSH_CTF_MODE=/opt/dsh-ctf-mode \
    CTF_ROOT=/opt/dsh-ctf-mode \
    CTF_PY=/usr/bin/python3 \
    PYTHONUNBUFFERED=1 \
    LANG=C.UTF-8

# 国内网络：deb.debian.org 只有 ~150KB/s，换 USTC 源（实测 1.7MB/s）
RUN set -eux; \
    for f in /etc/apt/sources.list /etc/apt/sources.list.d/debian.sources; do \
      [ -f "$f" ] && sed -i -e 's|http://deb.debian.org/debian|http://mirrors.ustc.edu.cn/debian|g' \
                            -e 's|http://security.debian.org/debian-security|http://mirrors.ustc.edu.cn/debian-security|g' "$f" || true; \
    done

RUN apt-get update && apt-get install -y --no-install-recommends \
      python3 python3-pip python3-venv \
      git curl wget jq file xxd unzip zip p7zip-full \
      binutils netcat-openbsd openssl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# 常用 python 侧依赖（bundle 里 lib/ 用到的：requests、Crypto）
RUN python3 -m pip install --no-cache-dir --break-system-packages \
      -i https://mirrors.aliyun.com/pypi/simple/ requests pycryptodome

WORKDIR /opt/dsh-ctf-mode
COPY . .

# 入口自证：跑一遍模式自检
CMD ["node", "bin/selftest.mjs", "--quick"]
