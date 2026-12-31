/**
 * 核心逻辑单测（纯 Node，不依赖酒馆）
 * 运行：node tests/test-core.mjs
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const here = path.dirname(fileURLToPath(import.meta.url));
const core = await import(new URL('../core.js', import.meta.url));

let pass = 0;
function ok(name, fn) {
    try {
        fn();
        pass++;
        console.log(`  ✓ ${name}`);
    } catch (e) {
        console.log(`  ✗ ${name}\n    ${e.message}`);
        process.exitCode = 1;
    }
}

console.log('\n[1] SHA-256 / HMAC / PBKDF2 对照 node:crypto');
const rand = (n) => crypto.randomBytes(n);
for (const len of [0, 1, 3, 55, 56, 57, 63, 64, 65, 127, 1000, 123456]) {
    ok(`sha256 len=${len}`, () => {
        const b = rand(len);
        assert.equal(core.b64(core.sha256Bytes(new Uint8Array(b))), crypto.createHash('sha256').update(b).digest('base64'));
    });
}
for (const [klen, mlen] of [[32, 10], [16, 100], [64, 200], [100, 5]]) {
    ok(`hmac key=${klen} msg=${mlen}`, () => {
        const k = rand(klen);
        const m = rand(mlen);
        assert.equal(
            core.b64(core.hmacSha256(new Uint8Array(k), new Uint8Array(m))),
            crypto.createHmac('sha256', k).update(m).digest('base64'),
        );
    });
}
ok('pbkdf2 sha256 iterations=1000 dkLen=48', () => {
    const salt = rand(16);
    const mine = core.pbkdf2('正确密码🙂abc', new Uint8Array(salt), 1000, 48);
    const ref = crypto.pbkdf2Sync(Buffer.from('正确密码🙂abc', 'utf8'), salt, 1000, 48, 'sha256');
    assert.equal(Buffer.from(mine).toString('hex'), ref.toString('hex'));
});
ok('pbkdf2 多块 dkLen=64', () => {
    const salt = rand(8);
    const mine = core.pbkdf2('pw', new Uint8Array(salt), 10, 64);
    const ref = crypto.pbkdf2Sync(Buffer.from('pw'), salt, 10, 64, 'sha256');
    assert.equal(Buffer.from(mine).toString('hex'), ref.toString('hex'));
});

console.log('\n[2] 加解密');
const SECRET = JSON.stringify({ data: { name: '测试', description: '很长的设定'.repeat(500) } });
const lock = core.encryptText(SECRET, 'my-password-123');
ok('正确密码能还原', () => assert.equal(core.decryptText(lock, 'my-password-123'), SECRET));
ok('错误密码返回 null', () => assert.equal(core.decryptText(lock, 'my-password-124'), null));
ok('密文被改一个字节 → 拒绝', () => {
    const bad = { ...lock };
    const b = core.unb64(bad.ct);
    b[10] ^= 1;
    bad.ct = core.b64(b);
    assert.equal(core.decryptText(bad, 'my-password-123'), null);
});
ok('salt 被换 → 拒绝', () => {
    const bad = { ...lock, salt: core.b64(core.rnd(16)) };
    assert.equal(core.decryptText(bad, 'my-password-123'), null);
});
ok('两次加密同明文 salt/ct 不同', () => {
    const a = core.encryptText('x', 'p');
    const b = core.encryptText('x', 'p');
    assert.notEqual(a.salt, b.salt);
    assert.notEqual(a.ct, b.ct);
});

console.log('\n[3] PNG：原样重编码必须字节一致（校验 chunk 与 CRC）');
const sample = path.join(here, 'sample.png');
if (fs.existsSync(sample)) {
    ok('sample.png 重编码一致', () => {
        const raw = new Uint8Array(fs.readFileSync(sample));
        const chunks = core.parsePng(raw);
        assert.ok(chunks && chunks.length >= 3, 'chunks 解析失败');
        const out = core.encodePng(chunks);
        assert.equal(out.length, raw.length);
        assert.equal(Buffer.compare(Buffer.from(out), Buffer.from(raw.slice(0, out.length))), 0);
    });
} else {
    console.log('  (跳过：没有 tests/sample.png)');
}

console.log('\n[4] 端到端：加密导出 → 壳卡 → 解密');
const originalText = JSON.stringify({
    spec: 'chara_card_v2',
    spec_version: '2.0',
    data: { name: '测试角色', description: '设定'.repeat(1000), first_mes: '你好', extensions: { world: 'w1' } },
});
const chunks = [{ type: 'IHDR', data: new Uint8Array([1, 2, 3]) }, { type: 'IDAT', data: new Uint8Array([9, 9, 9]) }, { type: 'IEND', data: new Uint8Array(0) }];
core.setCardText(chunks, 'chara', originalText);
const lock2 = core.encryptText(originalText, 'pw-123456');
const stub = core.makeStubCard(originalText, lock2);
core.setCardText(chunks, 'chara', JSON.stringify(stub));
const v3 = JSON.parse(JSON.stringify(stub));
v3.spec = 'chara_card_v3';
v3.spec_version = '3.0';
core.setCardText(chunks, 'ccv3', JSON.stringify(v3));
const png = core.encodePng(chunks);

ok('壳卡 chara 只剩提示', () => {
    const t = JSON.parse(core.readCardText(core.parsePng(png), 'chara'));
    assert.equal(t.data.description, core.CARD_MSG);
});
ok('壳卡 ccv3 也被替换（v3 优先，必须一起改）', () => {
    const t = JSON.parse(core.readCardText(core.parsePng(png), 'ccv3'));
    assert.equal(t.spec, 'chara_card_v3');
    assert.equal(t.data.description, core.CARD_MSG);
});
ok('壳卡里搜不到原文片段', () => {
    const dump = JSON.stringify(core.parsePng(png).map((c) => Buffer.from(c.data).toString('latin1')));
    assert.equal(dump.includes('设定设定设定'), false);
});
ok('密码能从壳卡还原完整卡', () => {
    const t = JSON.parse(core.readCardText(core.parsePng(png), 'ccv3'));
    assert.equal(core.decryptText(t.data.extensions._wbd_lock, 'pw-123456'), originalText);
});
ok('错误密码打不开', () => {
    const t = JSON.parse(core.readCardText(core.parsePng(png), 'ccv3'));
    assert.equal(core.decryptText(t.data.extensions._wbd_lock, 'nope'), null);
});
ok('lockOnly 去掉 stub 标记', () => {
    const t = JSON.parse(core.readCardText(core.parsePng(png), 'ccv3'));
    const l = core.lockOnly(t.data.extensions._wbd_lock);
    assert.equal(l.stub, undefined);
    assert.equal(l.ct, t.data.extensions._wbd_lock.ct);
});

console.log('\n[5] 密码强度策略');
const { checkPassword, generatePassword, PWD_MIN_LEN } = core;
ok('PWD_MIN_LEN = 10', () => assert.equal(PWD_MIN_LEN, 10));
ok('合格：Abcdef123!（10 位）', () => assert.equal(checkPassword('Abcdef123!').ok, true));
ok('合格：10 位纯小写+数字（不再强制四类）', () => assert.equal(checkPassword('abcdef1234').ok, true));
ok('合格：9 个允许的特殊符号都能用', () => assert.equal(checkPassword('Abc123!@#$%&*-_').ok, true));
ok('9 位 → 拒绝（tooShort）', () => {
    const s = checkPassword('Abcdef12!');
    assert.equal(s.len, 9);
    assert.equal(s.tooShort, true);
    assert.equal(s.ok, false);
});
ok('带空格 → 拒绝', () => {
    const s = checkPassword('Abcdef 123!');
    assert.equal(s.hasSpace, true);
    assert.equal(s.ok, false);
});
ok('中文 → 拒绝（illegal）', () => {
    const s = checkPassword('密码abc123456');
    assert.equal(s.ok, false);
    assert.equal(s.illegal, true);
});
ok('俄文 → 拒绝（illegal）', () => {
    const s = checkPassword('Пароль123456');
    assert.equal(s.ok, false);
    assert.equal(s.illegal, true);
});
ok('日文 → 拒绝（illegal）', () => {
    const s = checkPassword('パスワード12345');
    assert.equal(s.ok, false);
    assert.equal(s.illegal, true);
});
ok('不允许的特殊符号 ^ = + ? → 拒绝', () => {
    for (const ch of ['^', '=', '+', '?', '/', '~', '.']) {
        const s = checkPassword('Abcdef123' + ch);
        assert.equal(s.ok, false, `应拒绝 ${ch}`);
        assert.equal(s.illegal, true, `${ch} 应判 illegal`);
    }
});
ok('随机生成 300 个：全部合格、长度对、互不相同', () => {
    const set = new Set();
    for (let i = 0; i < 300; i++) {
        const p = generatePassword(12);
        assert.equal(p.length, 12);
        assert.equal(checkPassword(p).ok, true, `不合格: ${p}`);
        set.add(p);
    }
    assert.equal(set.size, 300);
});
ok('generatePassword 只产出允许字符集内的字符', () => {
    const re = /^[A-Za-z0-9!@#$%&*\-_]+$/;
    for (let i = 0; i < 200; i++) assert.equal(re.test(generatePassword(20)), true);
});
ok('generatePassword 太短会被拉到 10 位', () => assert.equal(generatePassword(4).length, 10));

console.log('\n[6] 迭代轮数：新卡用 200000，旧卡（12000）照旧能开');
function makeLock(text, password, it) {
    const salt = core.rnd(16);
    const iv = core.rnd(16);
    const key = core.pbkdf2(password, salt, it, 32);
    const msg = core.utf8(text);
    const ks = core.keystream(key, iv, msg.length);
    const ct = new Uint8Array(msg.length);
    for (let i = 0; i < msg.length; i++) ct[i] = msg[i] ^ ks[i];
    const macKey = core.sha256Bytes(core.concat(key, core.utf8('wbd-mac')));
    const mac = core.hmacSha256(macKey, core.concat(iv, ct));
    return { v: 1, kdf: 'pbkdf2-sha256', it, salt: core.b64(salt), iv: core.b64(iv), ct: core.b64(ct), mac: core.b64(mac) };
}
ok('12000 轮旧卡仍能解', () => {
    const l = makeLock('旧卡内容', 'OldPass123!', 12000);
    assert.equal(core.decryptText(l, 'OldPass123!'), '旧卡内容');
});
ok('新加密卡写的是 200000 轮', () => assert.equal(core.encryptText('x', 'Aa12345678!').it, 200000));

console.log(`\n通过 ${pass} 项`);
