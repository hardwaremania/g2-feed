// 사용법: node tools/seal.mjs <briefing.json> <암호> <출력.enc.json>
// 브리핑 JSON을 AES-256-GCM(PBKDF2-SHA256 키)로 암호화한다. 앱의 src/remote.ts가 푼다.
import { readFileSync, writeFileSync } from 'node:fs'
import { webcrypto as crypto } from 'node:crypto'
const [, , inPath, pass, outPath] = process.argv
if (!inPath || !pass || !outPath) { console.error('usage: seal.mjs in.json pass out.enc.json'); process.exit(1) }
const text = readFileSync(inPath, 'utf8'); JSON.parse(text)
const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12)), iter = 200000
const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pass), 'PBKDF2', false, ['deriveKey'])
const key = await crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iter }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt'])
const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(text)))
const b = (u) => Buffer.from(u).toString('base64')
writeFileSync(outPath, JSON.stringify({ v: 1, kdf: 'PBKDF2-SHA256', iter, salt: b(salt), iv: b(iv), ct: b(ct) }))
console.log('sealed', outPath)
