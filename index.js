/**
 * wbd-character-lock · UI
 * 独立的 SillyTavern 扩展：角色卡加密导出 / 密码解锁编辑。
 *
 *  - 加密导出：卡 JSON 加密后塞进 PNG 的 chara / ccv3，明面只剩一句提示。
 *  - 无插件导入：只能得到一张「已被加密」的壳卡，拿不到任何设定。
 *  - 有插件导入：**不问密码**，壳卡直接进列表（v1.3.0 起）。
 *  - 第一次点开这张卡：输一次密码 → 解密并写回明文 → 之后聊天免密、设定仍上锁。
 *  - 导出封锁：加密卡不允许再裸导出，唯一的出口是「加密转发」（密码沿用原作者的）。
 */

import {
    eventSource,
    event_types,
    getRequestHeaders,
    select_selected_character,
    createOrEditCharacter,
} from '../../../../script.js';

import {
    REPO_URL,
    LOCK_KEY,
    CARD_MSG,
    CARD_MSG_INSTALLED,
    PWD_MIN_LEN,
    checkPassword,
    generatePassword,
    encryptText,
    decryptText,
    parsePng,
    encodePng,
    readCardText,
    setCardText,
    makeStubCard,
    makeStubFromLock,
    lockOf,
    lockOnly,
    EXPORT_BLOCKED_MSG,
    MASK_CHUNK,
    MASK_MODE,
    makeMaskLock,
    verifyMaskPassword,
    maskPayload,
    makeMaskStub,
    readMaskCard,
    removeCardText,
} from './core.js';

/* ------------------------------------------------------------------ */
/* 提示                                                                 */
/* ------------------------------------------------------------------ */

function toast(kind, msg) {
    try {
        const t = window.toastr;
        if (t && typeof t[kind] === 'function') t[kind](msg);
        else console.log('[wbd-lock]', msg);
    } catch {
        console.log('[wbd-lock]', msg);
    }
}

/* ------------------------------------------------------------------ */
/* 忙等遮罩（密钥派生是同步阻塞的，先让遮罩画出来再干活）                   */
/* ------------------------------------------------------------------ */

let busyEl = null;

function hideBusy() {
    if (busyEl) {
        busyEl.remove();
        busyEl = null;
    }
}

function showBusy(text) {
    hideBusy();
    const el = document.createElement('div');
    el.className = 'wbd-busy-mask';
    el.innerHTML = `<div class="wbd-busy-box"><div class="wbd-busy-spin"></div><div class="wbd-busy-text"></div></div>`;
    el.querySelector('.wbd-busy-text').textContent = text;
    document.body.appendChild(el);
    busyEl = el;
}

/** 跑一段同步重活，先让浏览器把遮罩画出来 */
async function withBusy(text, fn) {
    showBusy(text);
    await new Promise((r) => setTimeout(r, 40));
    try {
        return fn();
    } finally {
        hideBusy();
    }
}

/** 把 checkPassword 的结果说成人话 */
function policyMessage(st) {
    if (st.tooShort) return `密码至少 ${PWD_MIN_LEN} 位，现在只有 ${st.len} 位`;
    if (st.hasSpace) return '密码里不要有空格';
    if (st.missing.length) return `还缺：${st.missing.join('、')}`;
    return '';
}


/* ------------------------------------------------------------------ */
/* 密码弹窗                                                             */
/* ------------------------------------------------------------------ */

let modalOpen = false;

/**
 * @param {{title:string, desc:string, confirmText:string, withConfirm?:boolean, showDelete?:boolean, policy?:boolean}} opts
 *        policy=true 时启用导出密码强度校验（长度 + 四类字符），不达标不许提交
 * @returns {Promise<{password:string}|'delete'|null>}
 */
function openPasswordModal(opts) {
    return new Promise((resolve) => {
        modalOpen = true;
        const policy = !!opts.policy;
        const wrap = document.createElement('div');
        wrap.className = 'wbd-lock-mask';
        const desc = String(opts.desc || '').split('\n').map((l) => `<div>${l}</div>`).join('');
        wrap.innerHTML = `
            <div class="wbd-lock-dialog" role="dialog" aria-modal="true">
                <div class="wbd-lock-title">${opts.title}</div>
                <div class="wbd-lock-desc">${desc}</div>
                <input class="wbd-lock-input" type="password" autocomplete="new-password" placeholder="${policy ? `密码（至少 ${PWD_MIN_LEN} 位）` : '密码'}" />
                ${policy ? '<div class="wbd-lock-prow"><button class="wbd-lock-btn wbd-lock-gen" data-act="gen" type="button">🎲 随机生成 12 位密码</button></div>' : ''}
                ${opts.withConfirm ? '<input class="wbd-lock-input wbd-lock-input2" type="password" autocomplete="new-password" placeholder="再输一次密码" />' : ''}
                ${policy ? '<div class="wbd-lock-policy"></div>' : ''}
                <div class="wbd-lock-error"></div>
                <div class="wbd-lock-actions">
                    ${opts.showDelete ? '<button class="wbd-lock-btn wbd-lock-danger" data-act="delete">删除这张卡</button>' : ''}
                    <button class="wbd-lock-btn" data-act="cancel">取消</button>
                    <button class="wbd-lock-btn wbd-lock-primary" data-act="ok">${opts.confirmText || '确定'}</button>
                </div>
            </div>`;
        document.body.appendChild(wrap);

        const inp = wrap.querySelector('.wbd-lock-input');
        const inp2 = wrap.querySelector('.wbd-lock-input2');
        const err = wrap.querySelector('.wbd-lock-error');
        const policyBox = wrap.querySelector('.wbd-lock-policy');

        const paintPolicy = () => {
            if (!policyBox) return;
            const st = checkPassword(inp.value);
            const rows = [
                `<div class="wbd-lock-prule ${st.tooShort ? 'bad' : 'ok'}">${st.tooShort ? '○' : '●'} 长度 ≥ ${PWD_MIN_LEN} 位（当前 ${st.len}）</div>`,
                ...st.classes.map((c) => `<div class="wbd-lock-prule ${c.ok ? 'ok' : 'bad'}">${c.ok ? '●' : '○'} ${c.label}</div>`),
                st.hasSpace ? '<div class="wbd-lock-prule bad">○ 不要带空格</div>' : '',
            ];
            policyBox.innerHTML = rows.join('');
            policyBox.classList.toggle('wbd-lock-policy-ok', st.ok);
        };

        const close = (val) => {
            wrap.remove();
            modalOpen = document.querySelector('.wbd-lock-mask') !== null;
            document.removeEventListener('keydown', onKey, true);
            resolve(val);
        };

        const submit = () => {
            const pwd = String(inp?.value || '');
            if (!pwd) {
                err.textContent = '密码不能为空';
                return;
            }
            if (opts.withConfirm) {
                if (policy) {
                    const st = checkPassword(pwd);
                    if (!st.ok) {
                        err.textContent = policyMessage(st);
                        return;
                    }
                } else if (pwd.length < 4) {
                    err.textContent = '密码至少 4 位';
                    return;
                }
                if (pwd !== String(inp2?.value || '')) {
                    err.textContent = '两次输入的密码不一致';
                    return;
                }
            } else if (policy) {
                const st = checkPassword(pwd);
                if (!st.ok) {
                    err.textContent = policyMessage(st);
                    return;
                }
            }
            close({ password: pwd });
        };

        /** 随机生成：直接填满两个框，并切成明文让用户能抄 */
        const doGenerate = () => {
            const gen = generatePassword(12);
            inp.value = gen;
            inp.type = 'text';
            if (inp2) {
                inp2.value = gen;
                inp2.type = 'text';
            }
            if (policyBox) paintPolicy();
            err.textContent = '';
            const hint = wrap.querySelector('.wbd-lock-gen-hint');
            if (hint) hint.remove();
            const h = document.createElement('div');
            h.className = 'wbd-lock-gen-hint';
            h.textContent = '已生成并填入，先抄到记事本 / 密码管理器——密码丢了这张卡就再也解不开。';
            wrap.querySelector('.wbd-lock-prow').after(h);
        };

        const onKey = (e) => {
            if (e.key === 'Escape') {
                e.stopPropagation();
                close(null);
            }
        };
        document.addEventListener('keydown', onKey, true);

        wrap.addEventListener('click', (e) => {
            const btn = e.target.closest('[data-act]');
            if (!btn) {
                if (e.target === wrap) close(null);
                return;
            }
            const act = btn.dataset.act;
            if (act === 'cancel') return close(null);
            if (act === 'delete') return close('delete');
            if (act === 'gen') return doGenerate();
            if (act === 'ok') return submit();
        });

        wrap.querySelectorAll('input').forEach((el) => {
            el.addEventListener('input', () => {
                if (policy) paintPolicy();
            });
            el.addEventListener('keydown', (e) => {
                if (e.key === 'Enter') {
                    e.preventDefault();
                    submit();
                }
            });
        });

        if (policy) paintPolicy();
        setTimeout(() => inp?.focus(), 30);
    });
}

/* ------------------------------------------------------------------ */
/* 加密导出                                                             */
/* ------------------------------------------------------------------ */

function downloadPng(bytes, fileName) {
    const url = URL.createObjectURL(new Blob([bytes], { type: 'image/png' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = fileName;
    document.body.appendChild(a);
    a.click();
    setTimeout(() => {
        URL.revokeObjectURL(url);
        a.remove();
    }, 4000);
}

/* ------------------------------------------------------------------ */
/* 遮罩卡导出（v1.4.0）：导入/聊天全程免密，界面用磨砂罩挡住            */
/* ------------------------------------------------------------------ */

/**
 * 取某张卡导出的 PNG 原始字节。
 * 刻意用 XHR 而不是 fetch：酒馆里别的扩展（工作台、Slash-Runner）会包 window.fetch，
 * 一层套一层时 POST 可能被中途打断（表现为 "Failed to fetch"）。XHR 不进这条链，稳。
 */
function exportPngBytes(avatar) {
    return new Promise((resolve, reject) => {
        let headers = {};
        try { headers = (typeof getRequestHeaders === 'function' ? getRequestHeaders() : {}) || {}; } catch { }
        const xhr = new XMLHttpRequest();
        xhr.open('POST', '/api/characters/export', true);
        xhr.responseType = 'arraybuffer';
        xhr.timeout = 120000;
        for (const k in headers) { try { xhr.setRequestHeader(k, headers[k]); } catch { } }
        xhr.onload = () => {
            if (xhr.status >= 200 && xhr.status < 300) resolve(new Uint8Array(xhr.response));
            else reject(new Error(`HTTP ${xhr.status}`));
        };
        xhr.onerror = () => reject(new Error('导出请求失败（网络或服务端中断）'));
        xhr.ontimeout = () => reject(new Error('导出超时'));
        try {
            xhr.send(JSON.stringify({ format: 'png', avatar_url: avatar }));
        } catch (err) {
            reject(err);
        }
    });
}

async function exportMaskedPng() {
    const ctx = window.SillyTavern.getContext();
    const ch = ctx.characters?.[ctx.characterId];
    if (!ch) {
        toast('warning', '当前没有选中角色，先打开一个角色再导出');
        return;
    }

    const res = await openPasswordModal({
        title: '🔒 遮罩导出角色卡',
        desc: `给「${ch.name}」设置一个密码。\n别人拿到这张卡：导入不用密码、聊天不用密码，但想查看/编辑设定、世界书、正则，所有创作字段都会被磨砂罩挡住，只有输对密码才能揭开。\n密码至少 ${PWD_MIN_LEN} 位，且必须同时含大写字母、小写字母、数字、符号。`,
        confirmText: '遮罩导出',
        withConfirm: true,
        policy: true,
    });
    if (!res || res === 'delete') return;
    const password = res.password;

    try {
        await createOrEditCharacter();
        showBusy('正在打包遮罩卡…');

        const fresh = window.SillyTavern.getContext();
        const avatar = fresh.characters?.[fresh.characterId]?.avatar;
        if (!avatar) {
            toast('error', '导出失败：拿不到角色文件名');
            return;
        }

        const raw = await exportPngBytes(avatar);
        const chunks = parsePng(raw);
        if (!chunks) {
            toast('error', '导出失败：返回的不是有效 PNG');
            return;
        }
        const originalText = readCardText(chunks, 'chara');
        if (!originalText) {
            toast('error', '导出失败：这张卡没有角色数据');
            return;
        }

        hideBusy();
        const lock = await withBusy('正在生成遮罩密码校验…', () => makeMaskLock(password));
        const stub = makeMaskStub(originalText, lock);

        setCardText(chunks, 'chara', JSON.stringify(stub));
        const v3 = JSON.parse(JSON.stringify(stub));
        v3.spec = 'chara_card_v3';
        v3.spec_version = '3.0';
        setCardText(chunks, 'ccv3', JSON.stringify(v3));
        setCardText(chunks, MASK_CHUNK, maskPayload(originalText, lock));

        const fileName = String(avatar).replace(/\.png$/i, '') + '_locked.png';
        downloadPng(encodePng(chunks), fileName);
        toast('success', `已遮罩导出：${fileName}`);
    } catch (err) {
        console.error('[wbd-lock] masked export failed', err);
        toast('error', `遮罩导出失败：${err?.message || err}`);
    } finally {
        hideBusy();
    }
}

/** 遮罩卡的转发：把当前内容重新打成遮罩卡，密码校验沿用作者那把 */
async function exportResendMask() {
    const ch = activeChar();
    const lock = lockOf(ch);
    if (!ch || !lock) {
        toast('warning', '这张卡不是加密卡，直接走普通导出就行');
        return;
    }
    try {
        showBusy('正在打包遮罩卡…');
        const raw = await exportPngBytes(ch.avatar);
        const chunks = parsePng(raw);
        if (!chunks) {
            toast('error', '导出失败：返回的不是有效 PNG');
            return;
        }
        const currentText = readCardText(chunks, 'chara');
        if (!currentText) {
            toast('error', '导出失败：这张卡没有角色数据');
            return;
        }
        const keep = {
            v: 1,
            mode: MASK_MODE,
            kdf: 'pbkdf2-sha256',
            it: lock.it,
            salt: lock.salt,
            ph: lock.ph,
            id: lock.id,
        };
        const stubCard = makeMaskStub(currentText, keep);
        setCardText(chunks, 'chara', JSON.stringify(stubCard));
        const v3 = JSON.parse(JSON.stringify(stubCard));
        v3.spec = 'chara_card_v3';
        v3.spec_version = '3.0';
        setCardText(chunks, 'ccv3', JSON.stringify(v3));
        setCardText(chunks, MASK_CHUNK, maskPayload(currentText, keep));

        const fileName = String(ch.avatar).replace(/\.png$/i, '') + '_locked.png';
        downloadPng(encodePng(chunks), fileName);
        toast('success', '已遮罩转发（密码仍是原作者那把）');
    } catch (err) {
        console.error('[wbd-lock] mask resend failed', err);
        toast('error', `遮罩转发失败：${err?.message || err}`);
    } finally {
        hideBusy();
    }
}

async function exportEncryptedPng() {
    const ctx = window.SillyTavern.getContext();
    const ch = ctx.characters?.[ctx.characterId];
    if (!ch) {
        toast('warning', '当前没有选中角色，先打开一个角色再导出');
        return;
    }

    const res = await openPasswordModal({
        title: '🔒 加密导出角色卡',
        desc: `给「${ch.name}」设置一个密码。\n别人导入这张卡时必须安装插件并输入密码，才能拿到完整设定；没装插件只会看到一句提示。\n密码至少 ${PWD_MIN_LEN} 位，且必须同时含大写字母、小写字母、数字、符号——太弱的密码挡不住暴力破解，等于白加密。`,
        confirmText: '加密导出',
        withConfirm: true,
        policy: true,
    });
    if (!res || res === 'delete') return;

    const password = res.password;

    try {
        // 先保存，保证导出的就是当前编辑后的内容
        await createOrEditCharacter();
        showBusy('正在加密导出…（密钥派生需要几秒，请勿关闭页面）');

        const fresh = window.SillyTavern.getContext();
        const avatar = fresh.characters?.[fresh.characterId]?.avatar;
        if (!avatar) {
            toast('error', '导出失败：拿不到角色文件名');
            return;
        }

        const raw = await exportPngBytes(avatar);
        const chunks = parsePng(raw);
        if (!chunks) {
            toast('error', '导出失败：返回的不是有效 PNG');
            return;
        }

        const originalText = readCardText(chunks, 'chara');
        if (!originalText) {
            toast('error', '导出失败：这张卡没有角色数据');
            return;
        }

        const lock = encryptText(originalText, password);
        const stub = makeStubCard(originalText, lock);

        setCardText(chunks, 'chara', JSON.stringify(stub));
        const v3 = JSON.parse(JSON.stringify(stub));
        v3.spec = 'chara_card_v3';
        v3.spec_version = '3.0';
        setCardText(chunks, 'ccv3', JSON.stringify(v3));

        const out = encodePng(chunks);
        const fileName = String(avatar).replace(/\.png$/i, '') + '_locked.png';

        downloadPng(out, fileName);

        toast('success', `已加密导出：${fileName}`);
    } catch (err) {
        console.error('[wbd-lock] export failed', err);
        toast('error', `加密导出失败：${err?.message || err}`);
    } finally {
        hideBusy();
    }
}

/* ------------------------------------------------------------------ */
/* 加密卡二次转发：密码固定为原作者的，玩家没有输入权限                    */
/* ------------------------------------------------------------------ */

/**
 * 已经解密导入过的加密卡，永远不允许裸导出；唯一出口是「加密转发」。
 *  - 本页用密码解锁过 → 用同一把密码把当前内容重新加密（玩家改过设定也能带上）
 *  - 没解锁过 → 直接复用卡里原有的密文块，原样再发一次，密码仍是原作者的
 */
async function exportResend() {
    const ch = activeChar();
    if (!ch) {
        toast('warning', '当前没有选中角色，先打开一个角色再导出');
        return;
    }
    const lock = lockOf(ch);
    if (!lock) {
        toast('warning', '这张卡不是加密卡，直接走普通导出就行');
        return;
    }

    try {
        showBusy('正在打包加密卡…');
        const raw = await exportPngBytes(ch.avatar);
        const chunks = parsePng(raw);
        if (!chunks) {
            toast('error', '导出失败：返回的不是有效 PNG');
            return;
        }

        const pwd = pwdCache.get(ch.avatar);
        let shareLock = lockOnly(lock);
        if (pwd) {
            const currentText = readCardText(chunks, 'chara');
            if (currentText) {
                hideBusy();
                shareLock = await withBusy('正在用原作者密码重新加密…', () => encryptText(currentText, pwd));
            }
        }

        const stub = makeStubFromLock(String(ch.name).replace(/^🔒\s*/, ''), shareLock);
        setCardText(chunks, 'chara', JSON.stringify(stub));
        const v3 = JSON.parse(JSON.stringify(stub));
        v3.spec = 'chara_card_v3';
        v3.spec_version = '3.0';
        setCardText(chunks, 'ccv3', JSON.stringify(v3));

        const fileName = String(ch.avatar).replace(/\.png$/i, '') + '_locked.png';
        downloadPng(encodePng(chunks), fileName);
        toast(
            'success',
            pwd ? '已加密转发（沿用原作者密码，改过的设定一并带上）' : '已按原样加密转发（密码仍为原作者密码）',
        );
    } catch (err) {
        console.error('[wbd-lock] resend failed', err);
        toast('error', `加密转发失败：${err?.message || err}`);
    } finally {
        hideBusy();
    }
}

/* ------------------------------------------------------------------ */
/* 导入拦截：先解密再交给酒馆                                           */
/* ------------------------------------------------------------------ */

function fakeResponse(body, status = 200) {
    return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

/**
 * 导入时的处理（乙案：导入不问密码）
 *  - 普通卡 → 原样放行
 *  - 加密壳卡 → 把提示语换成「装了插件的人」那一版，安静导入，等第一次点开这张卡再要密码
 */
async function prepareImportFile(file) {
    if (!/\.png$/i.test(file.name)) return file;

    const chunks = parsePng(new Uint8Array(await file.arrayBuffer()));
    if (!chunks) return file;

    // ① 遮罩卡：明文就藏在自定义 chunk 里，导入这一步不需要密码
    const masked = readMaskCard(chunks);
    if (masked) {
        let plain;
        try {
            plain = JSON.parse(masked.plainText);
        } catch {
            return file;
        }
        plain.data = plain.data || {};
        plain.data.extensions = plain.data.extensions || {};
        // 去掉壳卡标记：导入后就是一张正常的明文卡，靠磨砂罩挡创作内容
        const cleanLock = { ...masked.lock };
        delete cleanLock.stub;
        plain.data.extensions[LOCK_KEY] = cleanLock;
        const text = JSON.stringify(plain);

        setCardText(chunks, 'chara', text);
        const v3 = JSON.parse(text);
        v3.spec = 'chara_card_v3';
        v3.spec_version = '3.0';
        setCardText(chunks, 'ccv3', JSON.stringify(v3));
        removeCardText(chunks, MASK_CHUNK);

        return new File([encodePng(chunks)], file.name, { type: 'image/png' });
    }

    const text = readCardText(chunks, 'ccv3') || readCardText(chunks, 'chara');
    if (!text) return file;

    let card;
    try {
        card = JSON.parse(text);
    } catch {
        return file;
    }

    const lock = lockOf(card);
    if (!lock || !lock.stub) return file; // 普通卡 / 已经解过密的卡：直接放行

    card.data = card.data || {};
    card.data.description = CARD_MSG_INSTALLED;
    card.data.first_mes = CARD_MSG_INSTALLED;
    card.data.creator_notes = `🔒 该卡由 wbd-character-lock 加密。点开这张卡并输入作者密码即可解锁。`;

    const stubText = JSON.stringify(card);
    setCardText(chunks, 'chara', stubText);
    const v3 = JSON.parse(stubText);
    v3.spec = 'chara_card_v3';
    v3.spec_version = '3.0';
    setCardText(chunks, 'ccv3', JSON.stringify(v3));

    return new File([encodePng(chunks)], file.name, { type: 'image/png' });
}

let fetchPatched = false;
/** 上一次解锁时的解密耗时 */
let lastDecryptMs = 0;

function patchFetch() {
    if (fetchPatched) return;
    fetchPatched = true;
    const orig = window.fetch.bind(window);

    window.fetch = async function (input, init) {
        try {
            const url = typeof input === 'string' ? input : (input && input.url) || '';
            if (/\/api\/characters\/import(\?|$)/.test(url) && init && init.body instanceof FormData) {
                const file = init.body.get('avatar');
                if (file instanceof File) {
                    const prepared = await prepareImportFile(file);
                    if (prepared !== file) {
                        init.body.set('avatar', prepared, prepared.name);
                        showBusy('正在导入加密卡…（第一次点开这张卡时再输密码）');
                        const tUp = performance.now();
                        try {
                            return await orig(input, init);
                        } finally {
                            hideBusy();
                            window.__wbdLastImport = {
                                decryptMs: lastDecryptMs,
                                uploadMs: Math.round(performance.now() - tUp),
                                at: Date.now(),
                            };
                        }
                    }
                }
            }
        } catch (err) {
            console.error('[wbd-lock] import hook failed', err);
        }
        return orig(input, init);
    };
}

/* ------------------------------------------------------------------ */
/* 编辑加锁                                                             */
/* ------------------------------------------------------------------ */

const unlocked = new Set();
/** 本页解锁时用过的密码，二次加密转发时复用它（密码永远是原作者的） */
const pwdCache = new Map();

function activeChar() {
    const ctx = window.SillyTavern.getContext();
    return ctx.characters?.[ctx.characterId] || null;
}

function isLockedNow() {
    const ch = activeChar();
    const lock = lockOf(ch);
    if (!lock) return null;
    // 遮罩卡走「磨砂罩」那条线，不拦编辑面板
    if (lock.mode === MASK_MODE) return null;
    if (unlocked.has(ch.avatar)) return null;
    return { ch, lock };
}

/** 这张卡是不是「还没解锁过的壳卡」（乙案里第一次点开时才要密码） */
function isStubChar(ch) {
    const lock = lockOf(ch);
    return !!(lock && lock.stub);
}

/**
 * 把解密出来的完整卡写回酒馆那张 PNG（图不动，只换文本块）。
 * 酒馆的 /api/characters/edit 在没有上传新图时就是原地重写 chara 数据。
 */
async function persistPlainCard(ch, real) {
    const d = real.data || {};
    const ext = d.extensions || {};
    const depth = ext.depth_prompt || {};
    const body = {
        avatar_url: ch.avatar,
        ch_name: d.name || real.name || String(ch.name || '').replace(/^🔒\s*/, ''),
        chat: ch.chat || '',
        description: d.description || '',
        personality: d.personality || '',
        scenario: d.scenario || '',
        first_mes: d.first_mes || '',
        mes_example: d.mes_example || '',
        creator_notes: d.creator_notes || '',
        system_prompt: d.system_prompt || '',
        post_history_instructions: d.post_history_instructions || '',
        tags: Array.isArray(d.tags) ? d.tags : [],
        creator: d.creator || '',
        character_version: d.character_version || '',
        alternate_greetings: Array.isArray(d.alternate_greetings) ? d.alternate_greetings : [],
        extensions: JSON.stringify(ext),
        world: ext.world || '',
        talkativeness: ext.talkativeness ?? 0.5,
        fav: String(ext.fav === true),
        depth_prompt_prompt: depth.prompt || '',
        depth_prompt_depth: depth.depth ?? 4,
        depth_prompt_role: depth.role || 'system',
        json_data: JSON.stringify(real),
    };
    const resp = await fetch('/api/characters/edit', {
        method: 'POST',
        headers: getRequestHeaders(),
        body: JSON.stringify(body),
    });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
}

/**
 * 乙案主流程：第一次用这张卡 → 要密码 → 解密 → 写回明文 → 之后聊天免密、设定仍上锁
 * @returns {Promise<boolean>} 是否解锁成功
 */
async function unlockAndPersist(ch, lock) {
    if (!ch || !lock || !lock.stub) return false;

    const name = String(ch.name || '').replace(/^🔒\s*/, '');
    const res = await openPasswordModal({
        title: '该卡已加密，请输入作者密码',
        desc: `「${name}」还没有解锁。\n输入密码后就能正常聊天、查看设定；密码由原作者保管，插件不会保存它。\n解锁只在当前页面有效，刷新后设定会重新上锁。`,
        confirmText: '解锁这张卡',
        showDelete: true,
    });
    if (res === null) return false;
    if (res === 'delete') {
        if (confirm(`确定删除「${name}」？聊天记录会一起删除。`)) deleteCharacterByAvatar(ch.avatar);
        return false;
    }

    const t0 = performance.now();
    const plain = await withBusy('正在解密角色卡…（密钥派生需要几秒）', () => decryptText(lock, res.password));
    lastDecryptMs = Math.round(performance.now() - t0);
    if (plain === null) {
        toast('error', '密码错误，这张卡还没解开');
        return false;
    }

    let real;
    try {
        real = JSON.parse(plain);
    } catch {
        toast('error', '解密后的数据损坏，无法解锁');
        return false;
    }

    real.data = real.data || {};
    real.data.extensions = real.data.extensions || {};
    real.data.extensions[LOCK_KEY] = lockOnly(lock);

    try {
        await withBusy('正在把角色卡写回酒馆…', () => persistPlainCard(ch, real));
    } catch (err) {
        console.error('[wbd-lock] persist failed', err);
        toast('error', `写回角色卡失败：${err?.message || err}`);
        return false;
    }

    unlocked.add(ch.avatar);
    pwdCache.set(ch.avatar, res.password);
    toast('success', `「${name}」已解锁，现在可以直接开聊`);

    const ctx = window.SillyTavern.getContext();
    await ctx.getCharacters();
    const idx = ctx.characters.findIndex((c) => c.avatar === ch.avatar);
    if (idx >= 0) await ctx.selectCharacterById(idx);
    return true;
}

function buildLockPanel(container) {
    const panel = document.createElement('div');
    panel.id = 'wbd-lock-panel';
    panel.className = 'wbd-lock-panel';
    panel.innerHTML = `
        <div class="wbd-lock-panel-icon">🔒</div>
        <div class="wbd-lock-panel-title">该卡已加密，请输入密码解锁编辑权限</div>
        <div class="wbd-lock-panel-desc">聊天不需要密码，可以直接开新会话。<br>解锁只在当前页面有效，刷新后重新上锁。</div>
        <input id="wbd-lock-panel-input" class="wbd-lock-input" type="password" placeholder="密码" />
        <div class="wbd-lock-error" id="wbd-lock-panel-error"></div>
        <div class="wbd-lock-actions">
            <button class="wbd-lock-btn wbd-lock-danger" id="wbd-lock-panel-del">删除这张卡</button>
            <button class="wbd-lock-btn wbd-lock-primary" id="wbd-lock-panel-ok">解锁编辑</button>
        </div>`;
    container.appendChild(panel);
    return panel;
}

async function deleteCharacterByAvatar(avatar) {
    try {
        const resp = await fetch('/api/characters/delete', {
            method: 'POST',
            headers: getRequestHeaders(),
            body: JSON.stringify({ avatar_url: avatar, delete_chats: true }),
        });
        if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
        toast('success', '角色卡已删除');
        setTimeout(() => location.reload(), 400);
        return true;
    } catch (err) {
        toast('error', `删除失败：${err?.message || err}`);
        return false;
    }
}

/**
 * 接管一次「打开编辑」的动作
 * @param {boolean} viaClick true=点按钮时拦（先要密码再打开）；false=面板已开时兜底遮盖
 */
function guardEditorOpen(viaClick) {
    const hit = isLockedNow();
    if (!hit) return false;
    const { ch, lock } = hit;

    // 壳卡：还没解锁过，先走「解密写回」那条路
    // 只有用户真的点了「编辑」按钮（viaClick）才要密码；酒馆自己刷新面板时不要弹
    if (lock.stub) {
        if (viaClick && !modalOpen) unlockAndPersist(ch, lock);
        return true;
    }

    if (viaClick) {
        // 先把可能已经出现的编辑面板盖住，确保同一时刻只有一个密码入口
        const gate = document.getElementById('rm_ch_create_block');
        if (gate) gate.classList.add('wbd-locked');
        const oldPanel = document.getElementById('wbd-lock-panel');
        if (oldPanel) oldPanel.remove();

        openPasswordModal({
            title: '该卡已加密，请输入密码解锁编辑权限',
            desc: `角色：${ch.name}\n聊天不需要密码，可以直接开新会话。`,
            confirmText: '解锁编辑',
            showDelete: true,
        }).then(async (res) => {
            const block = document.getElementById('rm_ch_create_block');
            if (res === null) {
                // 取消：如果酒馆已经把编辑面板开出来了，就换成内嵌解锁面板，别留一片空白
                if (block && block.classList.contains('wbd-locked')) {
                    buildPanelInto(block, ch, lock);
                }
                return;
            }
            if (res === 'delete') {
                if (confirm(`确定删除「${ch.name}」？聊天记录会一起删除。`)) deleteCharacterByAvatar(ch.avatar);
                return;
            }
            if ((await withBusy('正在校验密码…', () => decryptText(lock, res.password))) === null) {
                toast('error', '密码错误');
                if (block && block.classList.contains('wbd-locked')) {
                    buildPanelInto(block, ch, lock);
                }
                return;
            }
            unlocked.add(ch.avatar);
            pwdCache.set(ch.avatar, res.password);
            if (block) block.classList.remove('wbd-locked');
            const p = document.getElementById('wbd-lock-panel');
            if (p) p.remove();
            select_selected_character(window.SillyTavern.getContext().characterId);
        });
        return true;
    }

    // 兜底：面板已开、字段已灌进 DOM，用遮罩盖住
    const block = document.getElementById('rm_ch_create_block');
    if (!block) return false;
    block.classList.add('wbd-locked');
    // 密码弹窗正开着就不要再长第二个密码框，避免出现两个输入框
    if (modalOpen) {
        const old = document.getElementById('wbd-lock-panel');
        if (old) old.remove();
        return true;
    }
    buildPanelInto(block, ch, lock);
    return true;
}

/** 在编辑面板里塞一个内嵌解锁面板 */
function buildPanelInto(block, ch, lock) {
    block.classList.add('wbd-locked');
    const old = document.getElementById('wbd-lock-panel');
    if (old) old.remove();
    const panel = buildLockPanel(block);

    const input = panel.querySelector('#wbd-lock-panel-input');
    const err = panel.querySelector('#wbd-lock-panel-error');
    const submit = async () => {
        const pwd = String(input.value || '');
        if (!pwd) {
            err.textContent = '请输入密码';
            return;
        }
        if ((await withBusy('正在校验密码…', () => decryptText(lock, pwd))) === null) {
            err.textContent = '密码错误';
            return;
        }
        unlocked.add(ch.avatar);
        pwdCache.set(ch.avatar, pwd);
        block.classList.remove('wbd-locked');
        panel.remove();
        toast('success', '已解锁编辑（本次页面有效）');
        select_selected_character(window.SillyTavern.getContext().characterId);
    };
    panel.querySelector('#wbd-lock-panel-ok').addEventListener('click', submit);
    input.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
            e.preventDefault();
            submit();
        }
    });
    panel.querySelector('#wbd-lock-panel-del').addEventListener('click', () => {
        if (confirm(`确定删除「${ch.name}」？聊天记录会一起删除。`)) deleteCharacterByAvatar(ch.avatar);
    });
    setTimeout(() => input.focus(), 60);
    return true;
}

/* ------------------------------------------------------------------ */
/* 磨砂罩（v1.4.0）                                                     */
/*   遮罩卡：导入、聊天全程免密；所有创作字段默认盖一层磨砂幕布，        */
/*   点幕布输作者密码才揭开（本页有效，刷新后重新盖上）。                */
/* ------------------------------------------------------------------ */

/** 本页已经输密码揭开的遮罩卡 */
const maskRevealed = new Set();

function isMaskCard(ch) {
    const lock = lockOf(ch);
    return !!(lock && lock.mode === MASK_MODE && !lock.stub);
}

function maskNeeded(ch) {
    return !!ch && isMaskCard(ch) && !maskRevealed.has(ch.avatar);
}

function clearMasks() {
    document.querySelectorAll('.wbd-mask').forEach((m) => {
        try {
            m.__ro?.disconnect();
        } catch {
            /* ignore */
        }
        m.__sync = null;
        m.remove();
    });
    document.querySelectorAll('*').forEach((el) => {
        if (el.__wbdMask && !el.__wbdMask.isConnected) {
            delete el.__wbdMask;
            if (el.parentElement?.dataset?.wbdRel) {
                el.parentElement.style.position = '';
                delete el.parentElement.dataset.wbdRel;
            }
        }
    });
}

/** 给一个输入控件盖一层幕布，尺寸跟着控件走（拉长也跟着变） */
function attachMask(el) {
    if (!el || el.offsetWidth < 6 || el.offsetHeight < 6) return;
    if (el.__wbdMask && el.__wbdMask.isConnected) {
        el.__wbdMask.__sync?.();
        return;
    }
    const host = el.parentElement;
    if (!host) return;
    if (getComputedStyle(host).position === 'static') {
        host.style.position = 'relative';
        host.dataset.wbdRel = '1';
    }
    const m = document.createElement('div');
    m.className = 'wbd-mask';
    m.innerHTML = '<span class="wbd-mask-text">已加密，无法查看详情</span>';
    host.appendChild(m);

    const sync = () => {
        if (!m.isConnected || !el.isConnected) return;
        const hr = host.getBoundingClientRect();
        const er = el.getBoundingClientRect();
        m.style.left = `${Math.round(er.left - hr.left)}px`;
        m.style.top = `${Math.round(er.top - hr.top)}px`;
        m.style.width = `${Math.round(er.width)}px`;
        m.style.height = `${Math.round(er.height)}px`;
    };
    m.__sync = sync;
    el.__wbdMask = m;
    sync();
    if (window.ResizeObserver) {
        m.__ro = new ResizeObserver(sync);
        m.__ro.observe(el);
    }
}

/** 会盖罩的创作字段（ST 1.19 + 工作台改造后的 id；找不到就跳过） */
const MASK_FIELD_IDS = [
    'description_textarea',
    'personality_textarea',
    'scenario_pole',
    'scenario_textarea',
    'mes_example_textarea',
    'creator_notes_textarea',
    'system_prompt_textarea',
    'post_history_instructions_textarea',
    'tags_textarea',
    'tagInput',
    'firstmessage_textarea',
    'alternate_greetings',
    'mf_wincss_textarea',
    'mf_theater_textarea',
    'character_name_pole',
    'avatar_div',
    'avatar_controls',
    'mf-regex-wrap',
];

function applyMasks() {
    const ctx = window.SillyTavern.getContext();
    const ch = ctx.characters?.[ctx.characterId];
    if (!maskNeeded(ch)) {
        if (document.querySelector('.wbd-mask')) clearMasks();
        return;
    }
    // 编辑面板里能点的输入控件：描述/开场白/窗口美化/HTML开场这些在 #rm_ch_create_block，
    // personality / scenario / 示例对话 / 系统提示 / 作者注释不在它里面（ST 用 form 属性远程关联），
    // 所以再按字段 id 逐个补一遍。
    const scope = document.getElementById('rm_ch_create_block');
    if (scope) {
        scope.querySelectorAll('textarea, input[type="text"], input[type="search"], [contenteditable="true"], .text_pole').forEach(attachMask);
    }
    for (const id of MASK_FIELD_IDS) {
        const el = document.getElementById(id);
        if (el) attachMask(el);
    }
    const renameInput = document.querySelector('#mf-rename-row .mf-rename-input');
    if (renameInput) attachMask(renameInput);
    document.querySelectorAll('.wbd-mask').forEach((m) => m.__sync?.());
}

let maskModalBusy = false;
async function askMaskPassword(ch, lock) {
    if (!ch || !lock || maskModalBusy) return false;
    maskModalBusy = true;
    try {
        const res = await openPasswordModal({
            title: '已加密，无法查看详情',
            desc: `「${String(ch.name).replace(/^🔒\s*/, '')}」的作者把创作部分锁起来了。\n输入作者密码就能查看本页的设定、开场白、世界书、正则；刷新页面后会重新上锁。`,
            confirmText: '解锁查看',
        });
        if (!res || res === 'delete') return false;
        const ok = await withBusy('正在校验密码…', () => verifyMaskPassword(lock, res.password));
        if (!ok) {
            toast('error', '密码错误');
            return false;
        }
        maskRevealed.add(ch.avatar);
        clearMasks();
        toast('success', '已解锁，本页内可以直接查看和编辑');
        return true;
    } finally {
        maskModalBusy = false;
    }
}

function bindMaskLayer() {
    // 点幕布 → 输密码
    document.addEventListener(
        'click',
        (e) => {
            const m = e.target.closest('.wbd-mask');
            if (!m) return;
            e.preventDefault();
            e.stopImmediatePropagation();
            e.stopPropagation();
            const ch = activeChar();
            if (!maskNeeded(ch)) {
                clearMasks();
                return;
            }
            askMaskPassword(ch, lockOf(ch));
        },
        true,
    );

    // 世界书这类弹窗式入口：没揭罩就先要密码，密码对了再放行
    document.addEventListener(
        'click',
        (e) => {
            const ch = activeChar();
            if (!maskNeeded(ch)) return;
            const btn = e.target.closest('#world_button, #chat_lorebook_button');
            if (!btn) return;
            e.preventDefault();
            e.stopImmediatePropagation();
            e.stopPropagation();
            const target = btn;
            askMaskPassword(ch, lockOf(ch)).then((ok) => {
                if (ok) setTimeout(() => target.click(), 30);
            });
        },
        true,
    );

    // 展开高级定义、切换页签之类的 DOM 变化，补盖新出现的字段
    if (window.MutationObserver) {
        let t = null;
        const obs = new MutationObserver(() => {
            if (t) return;
            t = setTimeout(() => {
                t = null;
                applyMasks();
            }, 120);
        });
        obs.observe(document.body, { childList: true, subtree: true });
    }
}

function bindEditorGuards() {
    document.addEventListener(
        'click',
        (e) => {
            if (!e.target.closest('#rm_button_selected_ch') && !e.target.closest('#advanced_div')) return;
            if (guardEditorOpen(true)) {
                // 酒馆自己的 click 处理器也挂在 document 上，stopPropagation 拦不住它，
                // 必须 stopImmediatePropagation，否则编辑面板会先在密码框后面开一次
                e.stopImmediatePropagation();
                e.stopPropagation();
                e.preventDefault();
            }
        },
        true,
    );

    eventSource.on(event_types.CHARACTER_EDITOR_OPENED, () => {
        if (isLockedNow()) {
            guardEditorOpen(false);
            return;
        }
        const block = document.getElementById('rm_ch_create_block');
        if (block) block.classList.remove('wbd-locked');
        const p = document.getElementById('wbd-lock-panel');
        if (p) p.remove();
    });
}

/**
 * 角色列表里点一张加密壳卡：先把密码要了、把卡解开，再让它正常进卡
 */
function bindCardListGuard() {
    // 刷新页面时酒馆会「自动恢复上次选中的角色」，那不是用户点开的，不该弹密码框
    let lastGesture = 0;
    const markGesture = () => { lastGesture = Date.now(); };
    for (const evt of ['pointerdown', 'keydown', 'touchstart']) {
        document.addEventListener(evt, markGesture, true);
    }

    document.addEventListener(
        'click',
        (e) => {
            const cardEl = e.target.closest('#rm_print_characters_block .character_select');
            if (!cardEl) return;
            const id = Number(cardEl.getAttribute('data-chid'));
            if (!Number.isInteger(id) || id < 0) return;
            const ctx = window.SillyTavern.getContext();
            const ch = ctx.characters?.[id];
            if (!isStubChar(ch)) return;
            e.preventDefault();
            e.stopImmediatePropagation();
            e.stopPropagation();
            if (!modalOpen) unlockAndPersist(ch, lockOf(ch));
        },
        true,
    );

    // 兜底：不管从哪条路把壳卡选中了（含刷新后自动选中），都要先解锁
    eventSource.on(event_types.CHARACTER_SELECTED, () => {
        setTimeout(() => {
            // 页面加载自动恢复选中（没有用户手势）时不弹，免得每次刷新都被密码框拦一下
            if (Date.now() - lastGesture > 2500) return;
            const ch = activeChar();
            if (!isStubChar(ch) || modalOpen) return;
            unlockAndPersist(ch, lockOf(ch));
        }, 350);
    });
}

/* ------------------------------------------------------------------ */
/* 导出菜单里插一项                                                     */
/* ------------------------------------------------------------------ */

const EXPORT_ITEM_ID = 'wbd-export-encrypted';
const MASK_ITEM_ID = 'wbd-export-masked';

/** 当前选中的是不是「加密卡」（解密导入过的、带编辑锁的那种） */
function lockedChar() {
    const ch = activeChar();
    const lock = lockOf(ch);
    if (!ch || !lock || lock.stub) return null;
    return { ch, lock };
}

function bindExportMenu() {
    const popup = document.getElementById('export_format_popup');
    if (!popup) return;
    // 加密卡只有「转发」这两条出口，标签跟着卡片状态走
    const locked = !!lockedChar();

    let maskItem = document.getElementById(MASK_ITEM_ID);
    if (!maskItem) {
        maskItem = document.createElement('div');
        maskItem.id = MASK_ITEM_ID;
        maskItem.className = 'export_format list-group-item';
        popup.insertBefore(maskItem, popup.firstChild);
    }
    maskItem.dataset.wbdExport = locked ? 'mask-resend' : 'mask-export';
    maskItem.textContent = locked ? '🔒 遮罩转发（导入免密，沿用作者遮罩）' : '🔒 遮罩导出（导入/聊天免密）';
    maskItem.title = '导入不用密码、聊天不用密码；设定/世界书/正则会被磨砂罩挡住，输作者密码才能看';

    let item = document.getElementById(EXPORT_ITEM_ID);
    if (!item) {
        item = document.createElement('div');
        item.id = EXPORT_ITEM_ID;
        item.className = 'export_format list-group-item';
        popup.appendChild(item);
    }
    item.dataset.wbdExport = locked ? 'resend' : 'encrypt';
    item.textContent = locked ? '🔒 加密转发（沿用原作者密码）' : '🔒 加密导出 PNG（高强度）';
    item.title = '没密码就打不开：第一次点开这张卡必须输作者密码才能聊天';

    // 已经是遮罩卡：只留「遮罩转发」，不再提供加密转发
    const cur = activeChar();
    maskItem.style.display = locked && !isMaskCard(cur) ? 'none' : '';
    item.style.display = locked && isMaskCard(cur) ? 'none' : '';
}

function bindExportClick() {
    document.addEventListener(
        'click',
        (e) => {
            const item = e.target.closest('.export_format');
            if (!item) return;

            if (item.dataset.wbdExport === 'mask-export' || item.dataset.wbdExport === 'mask-resend') {
                e.preventDefault();
                e.stopPropagation();
                const popup = document.getElementById('export_format_popup');
                if (popup) popup.style.display = 'none';
                if (lockedChar()) exportResendMask();
                else exportMaskedPng();
                return;
            }

            if (item.dataset.wbdExport === 'encrypt' || item.dataset.wbdExport === 'resend') {
                e.preventDefault();
                e.stopPropagation();
                const popup = document.getElementById('export_format_popup');
                if (popup) popup.style.display = 'none';
                if (lockedChar()) exportResend();
                else exportEncryptedPng();
                return;
            }

            // 加密卡一律不准走酒馆原生的任何导出格式（PNG/JSON/…）
            if (!lockedChar()) return;
            e.preventDefault();
            e.stopImmediatePropagation();
            e.stopPropagation();
            const popup = document.getElementById('export_format_popup');
            if (popup) popup.style.display = 'none';
            toast('error', EXPORT_BLOCKED_MSG);
        },
        true,
    );
}

/* ------------------------------------------------------------------ */
/* 导出菜单改成「从按钮下沿向下弹出」                                     */
/*   酒馆默认用 Popper 的 placement:'left'，工作台布局下按钮贴近左边缘，   */
/*   菜单会被挤到屏幕外，所以这里接管定位。                              */
/* ------------------------------------------------------------------ */

function placeExportPopupDown() {
    const btn = document.getElementById('export_button');
    const pop = document.getElementById('export_format_popup');
    if (!btn || !pop) return;
    if (pop.style.display === 'none' || getComputedStyle(pop).display === 'none') return;
    const b = btn.getBoundingClientRect();
    if (!b.width && !b.height) return;

    const w = pop.offsetWidth || 220;
    const h = pop.offsetHeight || 0;
    const pad = 8;
    const x = Math.round(Math.min(Math.max(pad, b.right - w), Math.max(pad, window.innerWidth - w - pad)));
    // 向下：贴着按钮下沿；实在放不下才往上收，保证不冲出屏幕
    const y = Math.round(Math.min(b.bottom + pad, Math.max(pad, window.innerHeight - h - pad)));
    const t = `translate(${x}px, ${y}px)`;

    if (pop.style.position === 'fixed' && pop.style.transform === t) return;
    pop.style.position = 'fixed';
    pop.style.top = '0px';
    pop.style.left = '0px';
    pop.style.right = 'auto';
    pop.style.bottom = 'auto';
    pop.style.margin = '0px';
    pop.style.transform = t;
}

function bindExportPopupPlacement() {
    let queued = false;
    const run = () => {
        queued = false;
        try {
            placeExportPopupDown();
        } catch {
            /* ignore */
        }
    };
    const kick = () => {
        if (queued) return;
        queued = true;
        requestAnimationFrame(run);
        setTimeout(run, 80);
        setTimeout(run, 260);
    };

    document.addEventListener(
        'click',
        (e) => {
            if (e.target.closest('#export_button')) kick();
        },
        true,
    );

    const pop = document.getElementById('export_format_popup');
    if (pop) {
        // 酒馆每次开合都会改 style，跟着重新摆一次；摆好了就不再写，避免自激
        if (window.MutationObserver) {
            new MutationObserver((recs) => {
                for (const r of recs) {
                    if (r.attributeName === 'style') {
                        kick();
                        return;
                    }
                }
            }).observe(pop, { attributes: true, attributeFilter: ['style'] });
        }
        pop.addEventListener('mouseenter', run);
    }

    window.addEventListener('resize', kick);
}

/* ------------------------------------------------------------------ */
/* 扩展面板里的那条「WBD 角色卡加密插件」                                 */
/* ------------------------------------------------------------------ */

const EXT_NAME = 'WBD 角色卡加密插件';
const EXT_VERSION = '1.4.2';

/** 让这条横条紧贴在「WBD 工作台」那条后面（工作台可能比我们晚挂载，所以反复摆位） */
function placeSettingsPanel() {
    const wrap = document.getElementById('wbd-lock-settings');
    if (!wrap) return;
    const wb = document.getElementById('mufy-settings-block');
    if (wb && wb.parentElement) {
        if (wb.nextElementSibling !== wrap) wb.insertAdjacentElement('afterend', wrap);
        return;
    }
    // 工作台还没挂：先待在扩展列表最下面，等它出现再挪过去
    const host = document.getElementById('extensions_settings');
    if (host && wrap.parentElement !== host) host.appendChild(wrap);
}

function mountSettingsPanel() {
    if (document.getElementById('wbd-lock-settings')) {
        placeSettingsPanel();
        return;
    }
    if (!document.getElementById('extensions_settings')) return;

    const wrap = document.createElement('div');
    wrap.id = 'wbd-lock-settings';
    wrap.className = 'wbd-lock-settings';
    wrap.innerHTML = `
        <div class="inline-drawer">
            <div class="inline-drawer-toggle inline-drawer-header">
                <b>${EXT_NAME}</b>
                <span class="wbd-lock-ver">v${EXT_VERSION}</span>
                <div class="inline-drawer-icon fa-solid fa-circle-chevron-down down"></div>
            </div>
            <div class="inline-drawer-content" style="display:none">
                <div class="wbd-lock-intro">
                    给角色卡上一把锁，两种锁随你挑：
                </div>
                <ul class="wbd-lock-list">
                    <li><b>遮罩卡</b>：导入、聊天都不用密码，一切照常玩；只要进角色详情 / 编辑，所有设定字段就被一层半透明磨砂罩盖住，正中写着「已加密，无法查看详情」，输对作者密码才能在本页揭开，刷新重新上锁。</li>
                    <li><b>加密卡</b>：高强度加密，卡里没有明文；第一次点开要输一次作者密码，之后聊天免密。</li>
                    <li>两种卡都<b>不允许裸导出</b>，玩家只能按原作者的密码继续转发，传不出裸设定。</li>
                </ul>
                <div class="wbd-lock-hint">v${EXT_VERSION} · willbedark</div>
            </div>
        </div>`;
    document.getElementById('extensions_settings').appendChild(wrap);
    placeSettingsPanel();
}

/* ------------------------------------------------------------------ */
/* 启动                                                                 */
/* ------------------------------------------------------------------ */

function boot() {
    patchFetch();
    bindEditorGuards();
    bindCardListGuard();
    bindExportClick();
    bindExportPopupPlacement();
    bindMaskLayer();
    mountSettingsPanel();
    if (!document.getElementById('wbd-lock-settings')) {
        let tries = 0;
        const timer = setInterval(() => {
            mountSettingsPanel();
            if (document.getElementById('wbd-lock-settings') || ++tries > 20) clearInterval(timer);
        }, 500);
    }
    // 工作台可能几秒后才往列表里塞自己那条，这里跟着把它俩粘在一起
    let placeTries = 0;
    const placeTimer = setInterval(() => {
        placeSettingsPanel();
        if (document.getElementById('mufy-settings-block') || ++placeTries > 40) clearInterval(placeTimer);
    }, 500);

    const watch = () => {
        bindExportMenu();
        applyMasks();
        if (!isLockedNow()) {
            const block = document.getElementById('rm_ch_create_block');
            if (block) block.classList.remove('wbd-locked');
        }
    };
    watch();
    setInterval(watch, 900);

    eventSource.on(event_types.CHARACTER_PAGE_LOADED, () => setTimeout(watch, 60));
    eventSource.on(event_types.CHARACTER_EDITOR_OPENED, () => setTimeout(applyMasks, 80));

    console.log('[wbd-character-lock] ready');
}

if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot);
} else {
    boot();
}

// 调试入口
window.__wbdCharacterLock = {
    PWD_MIN_LEN,
    checkPassword,
    generatePassword,
    encryptText,
    decryptText,
    parsePng,
    encodePng,
    readCardText,
    setCardText,
    makeStubCard,
    makeStubFromLock,
    exportEncryptedPng,
    exportResend,
    prepareImportFile,
    unlockAndPersist,
    persistPlainCard,
    REPO_URL,
    CARD_MSG,
    CARD_MSG_INSTALLED,
    EXPORT_BLOCKED_MSG,
};
