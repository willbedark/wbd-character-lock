/**
 * wbd-character-lock · core
 * 纯逻辑层：不碰 DOM、不依赖酒馆，浏览器和 Node 都能直接跑（便于单测）。
 *  - SHA-256 / HMAC-SHA256 / PBKDF2 / 流密码 + MAC（纯 JS，http 局域网也能用）
 *  - PNG chunk 解析与重组（自己算 CRC32）
 *  - 角色卡 chara / ccv3 元数据读写、加密壳卡构造
 */

export const REPO_URL = 'https://github.com/willbedark/wbd-character-lock';
export const LOCK_KEY = '_wbd_lock';
/** PBKDF2 迭代轮数。旧卡把轮数写在 lock.it 里，改大不影响已有加密卡 */
export const ITERATIONS = 200000;
export const CARD_MSG = `该卡已被加密，无法导入。请安装插件：${REPO_URL}\n安装后可正常使用角色卡，无法查看角色信息。`;
/** 装了插件的人导入后看到的那句提示（乙案：导入不弹密码，第一次点开再解） */
export const CARD_MSG_INSTALLED = `🔒 该角色卡已被加密。\n点开这张卡，输入作者密码就能解锁正常聊天；密码只有原作者知道。`;
/** 加密卡（已在本地解密过的）一律不准走酒馆原生导出 */
export const EXPORT_BLOCKED_MSG = '此卡为加密卡，无法导出';

/* ------------------------------------------------------------------ */
/* 密码强度策略                                                          */
/* ------------------------------------------------------------------ */

export const PWD_MIN_LEN = 10;

/** 密码允许的字符集：英文字母大小写 + 数字 + 9 个特殊符号，其余一律不许 */
export const PWD_ALLOWED_SYMBOLS = '!@#$%&*-_';
const PWD_ALLOWED_CHAR_RE = /^[A-Za-z0-9!@#$%&*\-_]$/;

/** 界面/提示上统一用这一句说明密码规则 */
export const PWD_RULE_TEXT = `密码必须 ≥ ${PWD_MIN_LEN} 位，支持英文字母大小写、数字、特殊符号：${PWD_ALLOWED_SYMBOLS}`;

/**
 * 密码是否合规：长度 ≥ PWD_MIN_LEN；只允许 A-Z a-z 0-9 与 !@#$%&*-_。
 * 空格、中文/日文/俄文等非 ASCII 字符、以及上面 9 个以外的特殊符号一律拒绝。
 * 只有导出时用这个把关；解密永远接受任意密码（否则旧卡就打不开了）。
 */
export function checkPassword(pw) {
    const s = String(pw ?? '');
    const tooShort = s.length < PWD_MIN_LEN;
    const hasSpace = /\s/.test(s);
    const bad = [];
    const seen = new Set();
    for (const ch of s) {
        if (PWD_ALLOWED_CHAR_RE.test(ch)) continue;
        if (seen.has(ch)) continue;
        seen.add(ch);
        bad.push(ch);
    }
    return {
        ok: !tooShort && !hasSpace && bad.length === 0,
        len: s.length,
        tooShort,
        hasSpace,
        illegal: bad.length > 0,
        badChars: bad.slice(0, 6),
        classes: [],
        missing: [],
    };
}

const P_LOWER = 'abcdefghijkmnpqrstuvwxyz'; // 去掉 l/o，免得跟 1/0 看混
const P_UPPER = 'ABCDEFGHJKLMNPQRSTUVWXYZ'; // 去掉 I/O
const P_DIGIT = '23456789'; // 去掉 0/1
const P_SYMBOL = '!@#$%&*-_'; // 与 PWD_ALLOWED_SYMBOLS 保持一致

/** 不用模运算取随机下标，避免偏差 */
function pickIndex(n) {
    const limit = Math.floor(256 / n) * n;
    for (;;) {
        const b = rnd(1)[0];
        if (b < limit) return b % n;
    }
}

/** 生成一个必然满足 checkPassword 的随机密码 */
export function generatePassword(len = 16) {
    const n = Math.max(PWD_MIN_LEN, Math.min(64, Number(len) || 16));
    const pools = [P_LOWER, P_UPPER, P_DIGIT, P_SYMBOL];
    const all = pools.join('');
    const chars = pools.map((p) => p[pickIndex(p.length)]);
    while (chars.length < n) chars.push(all[pickIndex(all.length)]);
    for (let i = chars.length - 1; i > 0; i--) {
        const j = pickIndex(i + 1);
        const t = chars[i];
        chars[i] = chars[j];
        chars[j] = t;
    }
    return chars.join('');
}


/* ------------------------------------------------------------------ */
/* 字节工具                                                             */
/* ------------------------------------------------------------------ */

const te = new TextEncoder();
const td = new TextDecoder();

export const utf8 = (s) => te.encode(s);
export const utf8dec = (u8) => td.decode(u8);

export function b64(u8) {
    let s = '';
    const CH = 0x8000;
    for (let i = 0; i < u8.length; i += CH) {
        s += String.fromCharCode.apply(null, u8.subarray(i, i + CH));
    }
    return btoa(s);
}

export function unb64(s) {
    const bin = atob(String(s || ''));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
}

export function concat(...arrs) {
    let n = 0;
    for (const a of arrs) n += a.length;
    const out = new Uint8Array(n);
    let p = 0;
    for (const a of arrs) {
        out.set(a, p);
        p += a.length;
    }
    return out;
}

export function rnd(n) {
    const u = new Uint8Array(n);
    crypto.getRandomValues(u);
    return u;
}

export function ctEq(a, b) {
    if (a.length !== b.length) return false;
    let r = 0;
    for (let i = 0; i < a.length; i++) r |= a[i] ^ b[i];
    return r === 0;
}

/* ------------------------------------------------------------------ */
/* SHA-256 / HMAC / PBKDF2                                              */
/* ------------------------------------------------------------------ */

const K256 = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const rotr = (x, n) => ((x >>> n) | (x << (32 - n))) >>> 0;

const SHA_IV = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

const W256 = new Uint32Array(64);

/** 压缩一个 64 字节块，原地更新状态 h（Uint32Array(8)） */
function compressBlock(h, dv, off) {
    const w = W256;
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
        const s0 = (rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3)) >>> 0;
        const s1 = (rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10)) >>> 0;
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (let i = 0; i < 64; i++) {
        const S1 = (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) >>> 0;
        const ch = ((e & f) ^ (~e & g)) >>> 0;
        const t1 = (hh + S1 + ch + K256[i] + w[i]) >>> 0;
        const S0 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) >>> 0;
        const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
        const t2 = (S0 + maj) >>> 0;
        hh = g; g = f; f = e; e = (d + t1) >>> 0;
        d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h[0] = (h[0] + a) >>> 0; h[1] = (h[1] + b) >>> 0; h[2] = (h[2] + c) >>> 0; h[3] = (h[3] + d) >>> 0;
    h[4] = (h[4] + e) >>> 0; h[5] = (h[5] + f) >>> 0; h[6] = (h[6] + g) >>> 0; h[7] = (h[7] + hh) >>> 0;
}

/** 从中间状态继续吃 msg（前 prefixLen 字节视为已吃掉），返回 32 字节摘要 */
function sha256Continue(state, msg, prefixLen) {
    const h = Uint32Array.from(state);
    const len = msg.length;
    const total = (((len + 8) >> 6) + 1) * 64;
    const buf = new Uint8Array(total);
    buf.set(msg);
    buf[len] = 0x80;
    const dv = new DataView(buf.buffer);
    const bitLen = (prefixLen + len) * 8;
    dv.setUint32(total - 4, bitLen >>> 0, false);
    dv.setUint32(total - 8, Math.floor(bitLen / 4294967296), false);
    for (let off = 0; off < total; off += 64) compressBlock(h, dv, off);
    const out = new Uint8Array(32);
    const odv = new DataView(out.buffer);
    for (let i = 0; i < 8; i++) odv.setUint32(i * 4, h[i], false);
    return out;
}

export function sha256Bytes(msg) {
    return sha256Continue(SHA_IV, msg, 0);
}

/* 预计算 HMAC 双垫的中间状态：PBKDF2 每轮省掉两次压缩 */
function hmacPads(key) {
    let k = key;
    if (k.length > 64) k = sha256Bytes(k);
    const kp = new Uint8Array(64);
    kp.set(k);
    const ipad = new Uint8Array(64);
    const opad = new Uint8Array(64);
    for (let i = 0; i < 64; i++) {
        ipad[i] = kp[i] ^ 0x36;
        opad[i] = kp[i] ^ 0x5c;
    }
    const sIn = Uint32Array.from(SHA_IV);
    const sOut = Uint32Array.from(SHA_IV);
    compressBlock(sIn, new DataView(ipad.buffer), 0);
    compressBlock(sOut, new DataView(opad.buffer), 0);
    return { sIn, sOut };
}

function hmacWithPads(pads, msg) {
    const inner = sha256Continue(pads.sIn, msg, 64);
    return sha256Continue(pads.sOut, inner, 64);
}

export function hmacSha256(key, msg) {
    return hmacWithPads(hmacPads(key), msg);
}

export function pbkdf2(password, salt, iterations, dkLen) {
    const pw = utf8(password);
    const pads = hmacPads(pw);
    const blocks = Math.ceil(dkLen / 32);
    const out = new Uint8Array(blocks * 32);
    for (let i = 1; i <= blocks; i++) {
        const idx = new Uint8Array([(i >>> 24) & 255, (i >>> 16) & 255, (i >>> 8) & 255, i & 255]);
        let u = hmacWithPads(pads, concat(salt, idx));
        const t = u.slice();
        for (let j = 1; j < iterations; j++) {
            u = hmacWithPads(pads, u);
            for (let k = 0; k < 32; k++) t[k] ^= u[k];
        }
        out.set(t, (i - 1) * 32);
    }
    return out.subarray(0, dkLen);
}

/** SHA-256 计数器模式做流密码（加密 = 解密） */
export function keystream(key, iv, length) {
    const prefix = concat(key, iv);
    const out = new Uint8Array(length);
    const blocks = Math.ceil(length / 32);
    for (let j = 0; j < blocks; j++) {
        const ctr = new Uint8Array([(j >>> 24) & 255, (j >>> 16) & 255, (j >>> 8) & 255, j & 255]);
        const h = sha256Bytes(concat(prefix, ctr));
        const take = Math.min(32, length - j * 32);
        out.set(h.subarray(0, take), j * 32);
    }
    return out;
}

export function encryptText(text, password) {
    const salt = rnd(16);
    const iv = rnd(16);
    const key = pbkdf2(password, salt, ITERATIONS, 32);
    const msg = utf8(text);
    const ks = keystream(key, iv, msg.length);
    const ct = new Uint8Array(msg.length);
    for (let i = 0; i < msg.length; i++) ct[i] = msg[i] ^ ks[i];
    const macKey = sha256Bytes(concat(key, utf8('wbd-mac')));
    const mac = hmacSha256(macKey, concat(iv, ct));
    return {
        v: 1,
        kdf: 'pbkdf2-sha256',
        it: ITERATIONS,
        salt: b64(salt),
        iv: b64(iv),
        ct: b64(ct),
        mac: b64(mac),
    };
}

/** @returns {string|null} 密码错误或数据被改过都返回 null */
export function decryptText(lock, password) {
    try {
        const salt = unb64(lock.salt);
        const iv = unb64(lock.iv);
        const ct = unb64(lock.ct);
        const mac = unb64(lock.mac);
        const key = pbkdf2(password, salt, Number(lock.it) || ITERATIONS, 32);
        const macKey = sha256Bytes(concat(key, utf8('wbd-mac')));
        const calc = hmacSha256(macKey, concat(iv, ct));
        if (!ctEq(calc, mac)) return null;
        const ks = keystream(key, iv, ct.length);
        const msg = new Uint8Array(ct.length);
        for (let i = 0; i < ct.length; i++) msg[i] = ct[i] ^ ks[i];
        return utf8dec(msg);
    } catch {
        return null;
    }
}

/* ------------------------------------------------------------------ */
/* PNG                                                                  */
/* ------------------------------------------------------------------ */

const PNG_SIG = [137, 80, 78, 71, 13, 10, 26, 10];

let CRC_TABLE = null;
function crcTable() {
    if (CRC_TABLE) return CRC_TABLE;
    const t = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
        let c = n;
        for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
        t[n] = c >>> 0;
    }
    CRC_TABLE = t;
    return t;
}

export function crc32(type, data) {
    const t = crcTable();
    let c = 0xffffffff;
    for (let i = 0; i < 4; i++) c = t[(c ^ type.charCodeAt(i)) & 0xff] ^ (c >>> 8);
    for (let i = 0; i < data.length; i++) c = t[(c ^ data[i]) & 0xff] ^ (c >>> 8);
    return (c ^ 0xffffffff) >>> 0;
}

export function parsePng(bytes) {
    if (!bytes || bytes.length < 16) return null;
    for (let i = 0; i < 8; i++) if (bytes[i] !== PNG_SIG[i]) return null;
    const chunks = [];
    let off = 8;
    while (off + 8 <= bytes.length) {
        const len = ((bytes[off] << 24) | (bytes[off + 1] << 16) | (bytes[off + 2] << 8) | bytes[off + 3]) >>> 0;
        const type = String.fromCharCode(bytes[off + 4], bytes[off + 5], bytes[off + 6], bytes[off + 7]);
        if (off + 12 + len > bytes.length) return null;
        chunks.push({ type, data: bytes.slice(off + 8, off + 8 + len) });
        off += 12 + len;
        if (type === 'IEND') break;
    }
    return chunks;
}

export function encodePng(chunks) {
    let total = 8;
    for (const c of chunks) total += 12 + c.data.length;
    const out = new Uint8Array(total);
    out.set(PNG_SIG, 0);
    let o = 8;
    for (const c of chunks) {
        out[o] = (c.data.length >>> 24) & 255;
        out[o + 1] = (c.data.length >>> 16) & 255;
        out[o + 2] = (c.data.length >>> 8) & 255;
        out[o + 3] = c.data.length & 255;
        o += 4;
        for (let i = 0; i < 4; i++) out[o + i] = c.type.charCodeAt(i);
        o += 4;
        out.set(c.data, o);
        o += c.data.length;
        const crc = crc32(c.type, c.data);
        out[o] = (crc >>> 24) & 255;
        out[o + 1] = (crc >>> 16) & 255;
        out[o + 2] = (crc >>> 8) & 255;
        out[o + 3] = crc & 255;
        o += 4;
    }
    return out;
}

function asciiBytes(s) {
    const out = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i) & 0xff;
    return out;
}

function latin1Str(u8) {
    let s = '';
    const CH = 0x8000;
    for (let i = 0; i < u8.length; i += CH) s += String.fromCharCode.apply(null, u8.subarray(i, i + CH));
    return s;
}

function makeTextData(keyword, text) {
    const k = asciiBytes(keyword);
    const t = asciiBytes(text);
    const d = new Uint8Array(k.length + 1 + t.length);
    d.set(k, 0);
    d[k.length] = 0;
    d.set(t, k.length + 1);
    return d;
}

export function readTextData(data) {
    let i = 0;
    while (i < data.length && data[i] !== 0) i++;
    return { keyword: latin1Str(data.subarray(0, i)), text: latin1Str(data.subarray(i + 1)) };
}

/** 读 chara / ccv3 里的卡片 JSON 原文 */
export function readCardText(chunks, keyword) {
    for (const c of chunks) {
        if (c.type !== 'tEXt') continue;
        const { keyword: k, text } = readTextData(c.data);
        if (String(k).toLowerCase() === keyword) {
            try {
                return utf8dec(unb64(text));
            } catch {
                return null;
            }
        }
    }
    return null;
}

/** 写 chara / ccv3（没有就新建在 IEND 前） */
export function setCardText(chunks, keyword, text) {
    const target = makeTextData(keyword, b64(utf8(text)));
    for (const c of chunks) {
        if (c.type !== 'tEXt') continue;
        const { keyword: k } = readTextData(c.data);
        if (String(k).toLowerCase() === keyword) {
            c.data = target;
            return;
        }
    }
    const chunk = { type: 'tEXt', data: target };
    const idx = chunks.findIndex((c) => c.type === 'IEND');
    if (idx === -1) chunks.push(chunk);
    else chunks.splice(idx, 0, chunk);
}

/* ------------------------------------------------------------------ */
/* 卡片结构                                                             */
/* ------------------------------------------------------------------ */

export function lockOf(char) {
    return char?.data?.extensions?.[LOCK_KEY] || null;
}

/** 用原始卡 JSON 文本 + 密文，造一张只剩提示的壳卡 */
export function makeStubCard(originalText, lock) {
    let name = '已加密角色卡';
    try {
        const o = JSON.parse(originalText);
        name = o?.data?.name || o?.name || name;
    } catch { /* ignore */ }

    return {
        spec: 'chara_card_v2',
        spec_version: '2.0',
        data: {
            name: `🔒 ${name}`,
            description: CARD_MSG,
            personality: '',
            scenario: '',
            first_mes: CARD_MSG,
            mes_example: '',
            creator_notes: `🔒 该角色卡由 wbd-character-lock 加密。安装插件：${REPO_URL}`,
            system_prompt: '',
            post_history_instructions: '',
            tags: ['encrypted'],
            creator: 'willbedark',
            character_version: '',
            extensions: { [LOCK_KEY]: Object.assign({}, lock, { stub: true }) },
        },
    };
}

/** 从壳卡里取回密文块（去掉 stub 标记，留给编辑锁用） */
export function lockOnly(lock) {
    return { v: lock.v, kdf: lock.kdf, it: lock.it, salt: lock.salt, iv: lock.iv, ct: lock.ct, mac: lock.mac };
}

/** 用现成的密文块（不需要密码）重造壳卡，供玩家二次加密转发 */
export function makeStubFromLock(name, lock) {
    return {
        spec: 'chara_card_v2',
        spec_version: '2.0',
        data: {
            name: `🔒 ${name}`,
            description: CARD_MSG,
            personality: '',
            scenario: '',
            first_mes: CARD_MSG,
            mes_example: '',
            creator_notes: `🔒 该角色卡由 wbd-character-lock 加密。安装插件：${REPO_URL}`,
            system_prompt: '',
            post_history_instructions: '',
            tags: ['encrypted'],
            creator: 'willbedark',
            character_version: '',
            extensions: { [LOCK_KEY]: Object.assign({}, lockOnly(lock), { stub: true }) },
        },
    };
}

/* ================================================================== */
/* 遮罩卡（v1.4.0）                                                    */
/*   明文放进自定义 chunk，装插件的人导入/聊天全程免密；              */
/*   界面上的创作字段用磨砂罩挡住，点罩子输作者密码才揭开。            */
/* ================================================================== */

export const MASK_CHUNK = 'wbd_plain';
export const MASK_MODE = 'mask';
export const MASK_IV = 'wbd-mask-iv';

function maskKey(lock) {
    return sha256Bytes(utf8(`${MASK_IV}|${String(lock.id || '')}|1`));
}

/** 造遮罩锁：密码只用来校验「能不能揭开界面罩子」，不参与解密 */
export function makeMaskLock(password) {
    const salt = rnd(16);
    const ph = pbkdf2(String(password || ''), salt, ITERATIONS, 32);
    let id = '';
    for (const b of rnd(12)) id += b.toString(36).padStart(2, '0');
    return {
        v: 1,
        mode: MASK_MODE,
        kdf: 'pbkdf2-sha256',
        it: ITERATIONS,
        salt: b64(salt),
        ph: b64(ph),
        id: id.slice(0, 20),
    };
}

export function verifyMaskPassword(lock, password) {
    try {
        const salt = unb64(lock.salt);
        const calc = pbkdf2(String(password || ''), salt, Number(lock.it) || ITERATIONS, 32);
        return ctEq(calc, unb64(lock.ph));
    } catch {
        return false;
    }
}

/** 明文 → 混淆后的 base64（只是不让 strings 直接读出来，不是真加密） */
export function maskPayload(plainText, lock) {
    const msg = utf8(plainText);
    const ks = keystream(maskKey(lock), utf8(MASK_IV), msg.length);
    const ct = new Uint8Array(msg.length);
    for (let i = 0; i < msg.length; i++) ct[i] = msg[i] ^ ks[i];
    return b64(ct);
}

export function unmaskPayload(payload, lock) {
    try {
        const ct = unb64(payload);
        const ks = keystream(maskKey(lock), utf8(MASK_IV), ct.length);
        const msg = new Uint8Array(ct.length);
        for (let i = 0; i < ct.length; i++) msg[i] = ct[i] ^ ks[i];
        return utf8dec(msg);
    } catch {
        return null;
    }
}

/** 没装插件的人看到的那张壳卡（描述里写的是"装插件"提示） */
export function makeMaskStub(plainText, lock) {
    const stub = makeStubCard(plainText, lock);
    stub.data.creator_notes = `🔒 该角色卡由 wbd-character-lock 遮罩保护。安装插件：${REPO_URL}`;
    return stub;
}

/** 从 PNG 里读遮罩卡的明文 + 锁（读不到返回 null） */
export function readMaskCard(chunks) {
    const payload = readCardText(chunks, MASK_CHUNK);
    if (!payload) return null;
    const text = readCardText(chunks, 'ccv3') || readCardText(chunks, 'chara');
    if (!text) return null;
    let card;
    try {
        card = JSON.parse(text);
    } catch {
        return null;
    }
    const lock = lockOf(card);
    if (!lock || lock.mode !== MASK_MODE || !lock.id) return null;
    const plainText = unmaskPayload(payload, lock);
    if (!plainText) return null;
    try {
        JSON.parse(plainText);
    } catch {
        return null;
    }
    return { plainText, lock };
}

/** 把某个 tEXt chunk 删掉（导入后别在卡里留明文副本） */
export function removeCardText(chunks, keyword) {
    for (let i = chunks.length - 1; i >= 0; i--) {
        const c = chunks[i];
        if (c.type !== 'tEXt') continue;
        const { keyword: k } = readTextData(c.data);
        if (String(k).toLowerCase() === keyword) chunks.splice(i, 1);
    }
}

