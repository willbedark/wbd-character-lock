/**
 * wbd-character-lock · UI
 * 独立的 SillyTavern 扩展：角色卡加密导出 / 密码解锁编辑。
 *
 *  - 加密导出：卡 JSON 加密后塞进 PNG 的 chara / ccv3，明面只剩一句提示。
 *  - 无插件导入：只能得到一张「已被加密」的壳卡，拿不到任何设定。
 *  - 有插件导入：解密后完整导入，之后聊天不需要密码。
 *  - 编辑加锁：看/改设定要密码，解锁只在当前页面有效。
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

        const resp = await fetch('/api/characters/export', {
            method: 'POST',
            headers: getRequestHeaders(),
            body: JSON.stringify({ format: 'png', avatar_url: avatar }),
        });
        if (!resp.ok) {
            toast('error', `导出失败：HTTP ${resp.status}`);
            return;
        }

        const chunks = parsePng(new Uint8Array(await resp.arrayBuffer()));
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
        const resp = await fetch('/api/characters/export', {
            method: 'POST',
            headers: getRequestHeaders(),
            body: JSON.stringify({ format: 'png', avatar_url: ch.avatar }),
        });
        if (!resp.ok) {
            toast('error', `导出失败：HTTP ${resp.status}`);
            return;
        }
        const chunks = parsePng(new Uint8Array(await resp.arrayBuffer()));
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
 * 判断上传的 PNG 是不是加密壳卡：
 *  - 不是 → 原样放行
 *  - 是且用户取消/密码错 → 返回 null（调用方给空响应）
 *  - 是且解密成功 → 返回解好密的 File
 */
async function unlockImportFile(file) {
    if (!/\.png$/i.test(file.name)) return file;

    const chunks = parsePng(new Uint8Array(await file.arrayBuffer()));
    if (!chunks) return file;

    const text = readCardText(chunks, 'ccv3') || readCardText(chunks, 'chara');
    if (!text) return file;

    let card;
    try {
        card = JSON.parse(text);
    } catch {
        return file;
    }

    const lock = lockOf(card);
    if (!lock) return file;
    if (!lock.stub) return file; // 已解过密的卡，直接放行

    const res = await openPasswordModal({
        title: '🔒 该角色卡已加密',
        desc: `「${String(card?.data?.name || '').replace(/^🔒\s*/, '')}」需要密码才能导入。\n导入后聊天不需要密码，只有查看/编辑设定时才需要。`,
        confirmText: '解密并导入',
    });
    if (res === null || res === 'delete') return null;

    const t0 = performance.now();
    const plain = await withBusy('正在解密角色卡…（密钥派生需要几秒）', () => decryptText(lock, res.password));
    lastDecryptMs = Math.round(performance.now() - t0);
    if (plain === null) {
        toast('error', '密码错误，无法导入这张角色卡');
        return null;
    }

    let real;
    try {
        real = JSON.parse(plain);
    } catch {
        toast('error', '解密后的数据损坏，无法导入');
        return null;
    }

    real.data = real.data || {};
    real.data.extensions = real.data.extensions || {};
    real.data.extensions[LOCK_KEY] = lockOnly(lock);

    const realText = JSON.stringify(real);
    setCardText(chunks, 'chara', realText);
    const v3 = JSON.parse(realText);
    v3.spec = 'chara_card_v3';
    v3.spec_version = '3.0';
    setCardText(chunks, 'ccv3', JSON.stringify(v3));

    return new File([encodePng(chunks)], file.name, { type: 'image/png' });
}

let fetchPatched = false;
/** 上一次导入各阶段耗时，用来判断慢在哪 */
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
                    const mapped = await unlockImportFile(file);
                    if (mapped === null) {
                        return fakeResponse({});
                    }
                    if (mapped !== file) {
                        init.body.set('avatar', mapped, mapped.name);
                        // 解密完成后就是纯上传，慢也是酒馆/磁盘的事，给用户一句话别以为卡死了
                        showBusy('正在上传角色卡…（酒馆装在 U 盘/慢盘上时，这一步最久）');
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
                    window.__wbdLastImport = { decryptMs: lastDecryptMs, uploadMs: 0, at: Date.now() };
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
    if (!lockOf(ch)) return null;
    if (unlocked.has(ch.avatar)) return null;
    return { ch, lock: lockOf(ch) };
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

/* ------------------------------------------------------------------ */
/* 导出菜单里插一项                                                     */
/* ------------------------------------------------------------------ */

const EXPORT_ITEM_ID = 'wbd-export-encrypted';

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
    let item = document.getElementById(EXPORT_ITEM_ID);
    if (!item) {
        item = document.createElement('div');
        item.id = EXPORT_ITEM_ID;
        item.className = 'export_format list-group-item';
        item.dataset.wbdExport = 'encrypt';
        popup.appendChild(item);
    }
    // 加密卡只有「加密转发」这一条出口，标签跟着卡片状态走
    const locked = !!lockedChar();
    item.textContent = locked ? '🔒 加密转发（沿用原作者密码）' : '🔒 加密导出 PNG';
    item.dataset.wbdExport = locked ? 'resend' : 'encrypt';
}

function bindExportClick() {
    document.addEventListener(
        'click',
        (e) => {
            const item = e.target.closest('.export_format');
            if (!item) return;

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
/* 启动                                                                 */
/* ------------------------------------------------------------------ */

function boot() {
    patchFetch();
    bindEditorGuards();
    bindExportClick();

    const watch = () => {
        bindExportMenu();
        if (!isLockedNow()) {
            const block = document.getElementById('rm_ch_create_block');
            if (block) block.classList.remove('wbd-locked');
        }
    };
    watch();
    setInterval(watch, 1000);

    eventSource.on(event_types.CHARACTER_PAGE_LOADED, () => setTimeout(watch, 60));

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
    unlockImportFile,
    REPO_URL,
    CARD_MSG,
    EXPORT_BLOCKED_MSG,
};
