# -*- coding: utf-8 -*-
"""modules/pcap.py — 流量分析(经典 pcap 纯 Python 解析)。

支持: pcap 双端序(usec/ns); ETH(含 VLAN)/IPv4/IPv6; TCP/UDP/ICMP。
产物: TCP 流重组 dump / HTTP 对象导出 / FTP 凭据+文件 / TFTP 文件 /
ICMP echo data 拼接 / 协议统计报告。pcapng 报 error(P1)。
"""
from __future__ import annotations

import re
import struct
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from ..artifacts import ArtifactStore
from ..verdict import Verdict, err

TECH = "pcap-analysis"

_PCAP_MAGICS = {
    b"\xa1\xb2\xc3\xd4": (">", 1_000), b"\xd4\xc3\xb2\xa1": ("<", 1_000),
    b"\xa1\xb2\x3c\x4d": (">", 1), b"\x4d\x3c\xb2\xa1": ("<", 1),
}


class _Pkt:
    __slots__ = ("ts", "data")

    def __init__(self, ts: float, data: bytes):
        self.ts = ts
        self.data = data


def parse_pcap(data: bytes) -> Optional[List[_Pkt]]:
    if data[:4] not in _PCAP_MAGICS:
        return None
    endian, _ = _PCAP_MAGICS[data[:4]]
    (linktype,) = struct.unpack_from(endian + "I", data, 20)
    if linktype != 1:  # 只吃 ETH(常见靶机流量)
        return None
    pkts: List[_Pkt] = []
    pos = 24
    while pos + 16 <= len(data):
        ts_s, ts_u, incl, _orig = struct.unpack_from(endian + "IIII", data, pos)
        pos += 16
        if pos + incl > len(data):
            break
        pkts.append(_Pkt(ts_s + ts_u / 1e6, data[pos: pos + incl]))
        pos += incl
    return pkts


class _Flow:
    __slots__ = ("key", "segs")

    def __init__(self, key: str):
        self.key = key
        self.segs: List[Tuple[int, bytes]] = []  # (seq, payload)

    def data(self, max_total: int = 8 * 1024 * 1024,
             max_gap: int = 65536) -> bytes:
        """按 seq 排序去重覆盖重组。
        实测坑: 序号回绕/错分组会产生巨大缺口 → 零填充炸弹(一次 4GB)。
        缺口 > max_gap 视为断流直接续接(丢弃缺口语义), 总量封顶 max_total。"""
        if not self.segs:
            return b""
        segs = sorted(self.segs)
        buf = bytearray()
        cur = segs[0][0]
        for seq, payload in segs:
            if seq + len(payload) <= cur:
                continue
            if len(buf) >= max_total:
                break
            if seq > cur:
                gap = seq - cur
                if gap > max_gap:
                    gap = 0  # 断流续接: 不物化零
                buf += b"\x00" * min(gap, max_total - len(buf))
                cur = seq
            overlap = cur - seq
            take = payload[max(0, overlap):]
            buf += take[: max_total - len(buf)]
            cur = seq + len(payload)
        return bytes(buf[:max_total])


def parse_pcapng(data: bytes) -> Optional[List[_Pkt]]:
    """pcapng: 块结构 [type(4)][len(4)][body...][len(4)]; 取 IDB 的 linktype
    与 EPB 的包数据。端序由 SHB 的 BOM 判定。仅支持 ETH 链路。"""
    if data[:4] != b"\x0a\x0d\x0d\x0a":
        return None
    bom = data[8:12]
    if bom == b"\x4d\x3c\x2b\x1a":
        endian = "<"
    elif bom == b"\x1a\x2b\x3c\x4d":
        endian = ">"
    else:
        return None
    linktypes: List[int] = []
    pkts: List[_Pkt] = []
    pos = 0
    while pos + 8 <= len(data):
        (btype, blen) = struct.unpack_from(endian + "II", data, pos)
        if blen < 12 or pos + blen > len(data):
            break
        if btype == 0x00000001:  # IDB
            (lt,) = struct.unpack_from(endian + "H", data, pos + 8)
            linktypes.append(lt)
        elif btype == 0x00000006 and linktypes:  # EPB
            # body: [iface(4)][ts_hi(4)][ts_lo(4)][caplen(4)][len(4)][data...]
            iface, ts_hi, ts_lo, caplen = struct.unpack_from(
                endian + "IIII", data, pos + 8)
            lt = linktypes[min(iface, len(linktypes) - 1)]
            pkt_off = pos + 8 + 20
            if lt == 1 and caplen <= blen and pkt_off + caplen <= pos + blen:
                pkts.append(_Pkt(ts_hi * 4294.967296 + ts_lo / 1e6,
                                 data[pkt_off: pkt_off + caplen]))
        pos += blen
    return pkts or None


def parse_any(data: bytes) -> Optional[List[_Pkt]]:
    if data[:4] in _PCAP_MAGICS:
        return parse_pcap(data)
    return parse_pcapng(data)


def _parse_l4(pkt: _Pkt) -> Optional[Tuple[str, str, int, str, int, bytes]]:
    """→ (src_ip, dst_ip, src_port, dst_ip2, dst_port, payload); 非 IP/TCP/UDP None。"""
    d = pkt.data
    if len(d) < 14:
        return None
    etype = struct.unpack_from(">H", d, 12)[0]
    off = 14
    if etype == 0x8100:  # VLAN
        etype = struct.unpack_from(">H", d, 16)[0]
        off = 18
    if etype == 0x0800:  # IPv4
        if len(d) < off + 20:
            return None
        ihl = (d[off] & 0xF) * 4
        proto = d[off + 9]
        src = ".".join(str(b) for b in d[off + 12: off + 16])
        dst = ".".join(str(b) for b in d[off + 16: off + 20])
        total = struct.unpack_from(">H", d, off + 2)[0]
        end = min(off + total, len(d))
        l4 = d[off + ihl: end]
    elif etype == 0x86DD:  # IPv6
        if len(d) < off + 40:
            return None
        proto = d[off + 6]
        src = "v6:" + d[off + 8: off + 24].hex()
        dst = "v6:" + d[off + 24: off + 40].hex()
        l4 = d[off + 40:]
    else:
        return None
    if proto == 6 and len(l4) >= 20:  # TCP
        sport, dport = struct.unpack_from(">HH", l4, 0)
        doff = (l4[12] >> 4) * 4
        return src, dst, sport, dst, dport, l4[doff:]
    if proto == 17 and len(l4) >= 8:  # UDP
        sport, dport = struct.unpack_from(">HH", l4, 0)
        return src, dst, sport, dst, dport, l4[8:]
    if proto == 1 and len(l4) >= 8:  # ICMP
        return src, dst, 0, dst, 0, l4
    return None


_HTTP_EXT = {
    "image/png": ".png", "image/jpeg": ".jpg", "image/gif": ".gif",
    "application/zip": ".zip", "application/x-zip-compressed": ".zip",
    "application/pdf": ".pdf", "text/html": ".html", "application/octet-stream": ".bin",
    "image/bmp": ".bmp", "text/plain": ".txt", "application/x-gzip": ".gz",
}


def _dechunk(body: bytes) -> bytes:
    """Transfer-Encoding: chunked 去壳。非 chunked 原样返回。"""
    out = bytearray()
    pos = 0
    while True:
        nl = body.find(b"\r\n", pos)
        if nl == -1:
            return body
        try:
            size = int(body[pos:nl].split(b";")[0], 16)
        except ValueError:
            return body
        if size == 0:
            return bytes(out)
        out += body[nl + 2: nl + 2 + size]
        pos = nl + 2 + size + 2


def _http_objects(stream: bytes) -> List[Tuple[str, bytes]]:
    """从一段字节流里剥 HTTP 响应对象 [(名字, 内容)]。"""
    out: List[Tuple[str, bytes]] = []
    pos = 0
    while True:
        h = stream.find(b"HTTP/1.", pos)
        if h == -1:
            break
        head_end = stream.find(b"\r\n\r\n", h)
        if head_end == -1:
            break
        headers = stream[h: head_end].decode("latin-1", "replace")
        body = stream[head_end + 4:]
        ctype = ""
        clen = -1
        chunked = False
        for line in headers.split("\r\n"):
            ll = line.lower()
            if ll.startswith("content-type:"):
                ctype = line.split(":", 1)[1].strip()
            if ll.startswith("content-length:"):
                try:
                    clen = int(line.split(":", 1)[1].strip())
                except ValueError:
                    pass
            if ll.startswith("transfer-encoding:") and "chunked" in ll:
                chunked = True
        if chunked:
            blob = _dechunk(body)
        else:
            blob = body[:clen] if clen >= 0 else body
        name = "http" + _HTTP_EXT.get(ctype.split(";")[0].strip(), ".bin")
        out.append((name, blob))
        pos = head_end + 4 + (clen if clen >= 0 and not chunked else len(blob))
    return out


def _extract_secrets(blob: bytes) -> List[str]:
    """凭据形态: 表单字段(password=xxx&...) / Basic Auth / Cookie 会话。"""
    out: List[str] = []
    seen = set()

    def _add(s: bytes) -> None:
        try:
            t = s.decode("latin-1")
        except Exception:
            return
        if t not in seen and len(t) >= 4:
            seen.add(t)
            out.append(t)

    for m in re.finditer(rb"(?i)(?:password|passwd|pwd|secret|token|api_?key)"
                         rb"=([^&\s\x00]{4,128})", blob):
        _add(m.group(1))
    for m in re.finditer(rb"(?i)authorization:\s*basic\s+([A-Za-z0-9+/=]{8,})", blob):
        import base64
        try:
            _add(base64.b64decode(m.group(1)))
        except Exception:
            pass
    for m in re.finditer(rb"(?i)(?:user|email|username)=([^&\s]{3,64})", blob):
        _add(m.group(1))
    return out


def crack(path: Path, store: ArtifactStore) -> Verdict:
    data = path.read_bytes()
    pkts = parse_any(data)
    if pkts is None:
        return err(TECH, "非 pcap/pcapng 或非 ETH 链路类型")

    depth = store.depth_of(path)
    v = Verdict(technique=TECH, present=True, confidence=1.0,
                evidence=[f"解析 {len(pkts)} 个数据包"])
    flows: Dict[str, _Flow] = {}
    icmp_data = bytearray()
    udp_files: List[Tuple[str, bytes]] = []          # TFTP
    ftp_lines: List[str] = []
    stats: Dict[str, int] = {"tcp": 0, "udp": 0, "icmp": 0, "other": 0}
    tftp_blocks: Dict[Tuple, Dict[int, bytes]] = {}
    tftp_names: Dict[Tuple, str] = {}

    for p in pkts:
        l4 = _parse_l4(p)
        if l4 is None:
            stats["other"] += 1
            continue
        src, dst_ip, sport, dst2, dport, payload = l4
        # ICMP echo data 拼接(经典题: 每包最后 1 字节 / data 段)
        if not payload and len(p.data) > 14 + 20 + 8:
            pass
        if (dst2, dport) == (dst_ip, 0) and len(payload) >= 8:
            # ICMP
            stats["icmp"] += 1
            icmp_data += payload[8:]  # 去 ICMP 头
            continue
        if sport == 0 and len(payload) >= 8:
            stats["icmp"] += 1
            icmp_data += payload[8:]
            continue
        # UDP/TCP
        if dport == 69 or sport == 69:  # TFTP
            stats["udp"] += 1
            if len(payload) >= 4:
                opcode = struct.unpack_from(">H", payload, 0)[0]
                if opcode in (1, 2):
                    name = payload[2:].split(b"\x00")[0].decode("latin-1", "replace")
                    tftp_names[(src, dst_ip)] = name
                    tftp_blocks.setdefault((src, dst_ip), {})
                elif opcode == 3:
                    (blk,) = struct.unpack_from(">H", payload, 2)
                    tftp_blocks.setdefault((src, dst_ip), {})[blk] = payload[4:]
            continue
        if dport == 21 or sport == 21:
            stats["tcp"] += 1
            if payload:
                ftp_lines.append(payload.decode("latin-1", "replace").strip())
            continue
        # 一般 TCP: 流重组
        key = tuple(sorted([(src, sport), (dst_ip, dport)]))
        fk = f"{key[0][0]}:{key[0][1]}-{key[1][0]}:{key[1][1]}"
        fl = flows.setdefault(fk, _Flow(fk))
        if len(payload) > 40:  # 纯 ACK 空 payload 跳过
            seq_guess = p.ts  # 无 TCP 头 seq 时用到达序兜底
            # 取真实 seq
            d = p.data
            ipl = d[14] if d[12:14] == b"\x08\x00" else d[14] & 0xF
            try:
                ip_off = 14
                ihl = (d[ip_off] & 0xF) * 4
                l4off = ip_off + ihl
                (seq,) = struct.unpack_from(">I", d, l4off + 4)
                fl.segs.append((seq, payload))
            except (struct.error, IndexError):
                fl.segs.append((int(seq_guess * 1e6), payload))
        stats["tcp"] += 1

    # ---- 产物落盘 ----
    d = store.round_dir(depth + 1) / "pcap"
    d.mkdir(parents=True, exist_ok=True)

    if len(icmp_data) > 4:
        out = d / "icmp-data.bin"
        out.write_bytes(bytes(icmp_data))
        if store.register(out, depth + 1, source="pcap"):
            v.artifacts.append(out)
            v.evidence.append(f"ICMP data 拼接 {len(icmp_data)}B")

    for fk, fl in flows.items():
        blob = fl.data()
        if len(blob) < 24:
            continue
        # HTTP 对象优先
        objs = _http_objects(blob)
        if objs:
            for name, content in objs:
                if len(content) < 8:
                    continue
                out = d / f"flow-{fk.replace(':', '_')}-{name}"
                # 文件名限长
                out = d / ("flow-" + fk.replace(":", "_")[:40] + "-" + name)
                out.write_bytes(content)
                if store.register(out, depth + 1, source="pcap"):
                    v.artifacts.append(out)
                    v.evidence.append(f"HTTP 对象: {name} {len(content)}B ({fk})")
        else:
            out = d / ("stream-" + fk.replace(":", "_")[:48] + ".bin")
            out.write_bytes(blob)
            if store.register(out, depth + 1, source="pcap"):
                v.artifacts.append(out)
                v.evidence.append(f"TCP 流 {fk}: {len(blob)}B")

    for conn, blocks in tftp_blocks.items():
        if not blocks:
            continue
        name = tftp_names.get(conn, "tftp.bin")
        blob = b"".join(blocks[k] for k in sorted(blocks))
        out = d / ("tftp-" + name.replace("/", "_"))
        out.write_bytes(blob)
        if store.register(out, depth + 1, source="pcap"):
            v.artifacts.append(out)
            v.evidence.append(f"TFTP 文件 {name}: {len(blob)}B")

    if ftp_lines:
        report = d / "ftp-session.txt"
        report.write_text("\n".join(ftp_lines), encoding="utf-8")
        if store.register(report, depth + 1, source="pcap"):
            v.artifacts.append(report)
        creds = [ln for ln in ftp_lines if ln.upper().startswith(("USER", "PASS"))]
        if creds:
            v.evidence.append(f"FTP 凭据行: {creds[:4]}")

    # 凭据提取(管理密码即 flag 的经典题): 全部流+FTP 行里捞
    secrets: List[str] = []
    for fl in flows.values():
        blob = fl.data()
        if len(blob) >= 16:
            secrets += _extract_secrets(blob)
    if ftp_lines:
        secrets += _extract_secrets(b"\n".join(l.encode("latin-1", "replace")
                                               for l in ftp_lines))
    if secrets:
        uniq = list(dict.fromkeys(secrets))[:64]
        out = d / "pcap-secrets.txt"
        out.write_text("\n".join(uniq), encoding="utf-8")
        if store.register(out, depth + 1, source="pcap"):
            v.artifacts.append(out)
        v.notes["secrets"] = uniq[:16]
        v.evidence.append(f"凭据候选 {len(uniq)} 条(见 pcap-secrets.txt)")

    v.notes["stats"] = stats
    v.notes["flows"] = len(flows)
    return v


class PcapModule:
    name = "pcap"
    label = "流量分析(经典 pcap)"
    accepts = ("pcap",)

    def detect(self, path: Path) -> Optional[Verdict]:
        data = path.read_bytes()
        if data[:4] in _PCAP_MAGICS or data[:4] == b"\x0a\x0d\x0d\x0a":
            return Verdict(technique=TECH, present=True, confidence=1.0,
                           evidence=["pcap/pcapng magic 命中"])
        return None

    def crack(self, path: Path, store: ArtifactStore) -> Verdict:
        return crack(path, store)
