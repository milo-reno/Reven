#!/usr/bin/env node
/**
 * sus-tunnel.mjs —— 通过 SUSCTF 的 wss 隧道访问容器（raw TCP over WebSocket）
 *
 * 用法:
 *   node bin/sus-tunnel.mjs <traffic> <port> [--send "文本"] [--wait 毫秒] [--bench]
 *   node bin/sus-tunnel.mjs <traffic> <port> --script "line1\nline2"   # 逐行发、逐行收
 *
 * 例:
 *   node bin/sus-tunnel.mjs Ivfp8SHkqSdj7xNUFdAdf 9999 --wait 8000
 */
import process from 'node:process'
import fs from 'node:fs'

const args = process.argv.slice(2)
const traffic = args[0]
const port = args[1]
if (!traffic || !port) {
  console.error('用法: node bin/sus-tunnel.mjs <traffic> <port> [--send 文本] [--script 多行] [--wait ms]')
  process.exit(1)
}
const opt = (name, def) => {
  const i = args.indexOf('--' + name)
  return i >= 0 && args[i + 1] !== undefined ? args[i + 1] : def
}
const waitMs = parseInt(opt('wait', '8000'), 10)
const sendText = opt('send', null)
const script = opt('script', null)
const outFile = opt('out', null)
const httpPath = opt('http', null)   // 单个 GET 路径
const httpSeq = opt('http-seq', null) // 逗号分隔的多个路径

const url = `wss://ctf.seusus.com/api/traffic/${traffic}?port=${port}`
console.log('[tunnel]', url)
const ws = new WebSocket(url)
ws.binaryType = 'arraybuffer'
let raw = Buffer.alloc(0)
let closed = false

ws.onopen = () => {
  console.log('[open]')
  if (sendText) {
    setTimeout(() => { ws.send(Buffer.from(sendText, 'utf8')); console.log('[sent]', JSON.stringify(sendText)) }, 300)
  }
  if (httpPath) {
    setTimeout(() => {
      const line = httpPath.startsWith('GET') ? httpPath : `GET ${httpPath} HTTP/1.1`
      const req = `${line}\r\nHost: localhost\r\nUser-Agent: sus/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n`
      ws.send(Buffer.from(req, 'utf8')); console.log('[sent-http]', line)
    }, 300)
  }
  if (httpSeq) {
    const paths = httpSeq.split(',').map(s => s.trim()).filter(Boolean)
    let j = 0
    const tickH = () => {
      if (j >= paths.length) return
      const line = paths[j++].startsWith('GET') ? paths[j-1] : `GET ${paths[j-1]} HTTP/1.1`
      const req = `${line}\r\nHost: localhost\r\nUser-Agent: sus/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n`
      ws.send(Buffer.from(req, 'utf8')); console.log('[sent-http]', line)
      setTimeout(tickH, 1200)
    }
    setTimeout(tickH, 300)
  }
  if (script) {
    const lines = script.split('\n')
    let i = 0
    const tick = () => {
      if (i >= lines.length) return
      const line = lines[i++] + '\n'
      ws.send(Buffer.from(line, 'utf8'))
      console.log('[sent]', JSON.stringify(line))
      setTimeout(tick, 400)
    }
    setTimeout(tick, 400)
  }
}
ws.onmessage = (ev) => {
  const b = Buffer.from(ev.data)
  raw = Buffer.concat([raw, b])
  process.stdout.write('[recv] ' + b.toString('utf8').replace(/\n/g, '\\n') + '\n')
}
ws.onerror = (e) => console.log('[error]', e?.message || e)
ws.onclose = (e) => { closed = true; console.log('[close]', e.code, e.reason) }

setTimeout(() => {
  console.log('\n[summary] 共收到', raw.length, '字节')
  if (outFile) {
    try { fs.writeFileSync(outFile, raw); console.log('[saved]', outFile, raw.length, 'bytes') } catch (e) { console.log('[save-err]', e.message) }
  }
  if (raw.length) {
    const s = raw.toString('utf8')
    console.log('----- 全文 -----')
    console.log(s)
    console.log('--------------')
  }
  if (!closed) { try { ws.close() } catch {} }
  process.exit(0)
}, waitMs)
