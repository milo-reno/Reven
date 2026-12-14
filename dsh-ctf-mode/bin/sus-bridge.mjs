#!/usr/bin/env node
/**
 * sus-bridge.mjs —— 把 SUSCTF 的 wss 隧道桥接成本地 TCP 端口
 *
 * 用法:
 *   node bin/sus-bridge.mjs <traffic> <远程port> [--listen 12345]
 *
 * 之后 pwntools 直接:
 *   from pwn import remote
 *   io = remote('127.0.0.1', 12345)
 *   # 每个新连接都会新建一条 wss 隧道
 */
import net from 'node:net'
import process from 'node:process'

const args = process.argv.slice(2)
const traffic = args[0]
const rport = args[1]
if (!traffic || !rport) {
  console.error('用法: node bin/sus-bridge.mjs <traffic> <远程port> [--listen 12345]')
  process.exit(1)
}
const li = args.indexOf('--listen')
const lport = li >= 0 ? parseInt(args[li + 1], 10) : 12345
const URL_WSS = `wss://ctf.seusus.com/api/traffic/${traffic}?port=${rport}`

let connNo = 0
const server = net.createServer((sock) => {
  const id = ++connNo
  console.log(`[bridge #${id}] 本地连接接入`)
  const ws = new WebSocket(URL_WSS)
  ws.binaryType = 'arraybuffer'
  let closed = false
  const cleanup = () => { if (!closed) { closed = true; try { ws.close() } catch {} try { sock.destroy() } catch {} } }

  ws.onopen = () => console.log(`[bridge #${id}] 隧道建立`)
  ws.onmessage = (ev) => {
    const b = Buffer.from(ev.data)
    if (!sock.destroyed) sock.write(b)
  }
  ws.onerror = (e) => { console.log(`[bridge #${id}] ws 错误`, e?.message || '') }
  ws.onclose = (e) => { console.log(`[bridge #${id}] 隧道关闭`, e.code); cleanup() }

  sock.on('data', (d) => {
    if (ws.readyState === 1) ws.send(d)
    else { /* 还没 open，先缓存 */ (sock._pending ||= []).push(d) }
  })
  sock.on('close', () => { console.log(`[bridge #${id}] 本地断开`); cleanup() })
  sock.on('error', () => cleanup())

  const flush = setInterval(() => {
    if (ws.readyState === 1 && sock._pending?.length) {
      for (const d of sock._pending) ws.send(d)
      sock._pending = []
      clearInterval(flush)
    }
  }, 100)
})
server.listen(lport, '127.0.0.1', () => {
  console.log(`[bridge] 本地 127.0.0.1:${lport}  <->  wss 隧道 ${traffic} 的 ${rport} 端口`)
  console.log(`[bridge] pwntools: remote('127.0.0.1', ${lport})`)
})
