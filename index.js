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
 * 导入时的处理（乙案：导入不问密码）
 *  - 普通卡 → 原样放行
 *  - 加密壳卡 → 把提示语换成「装了插件的人」那一版，安静导入，等第一次点开这张卡再要密码
 */
async function prepareImportFile(file) {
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
    if (!lockOf(ch)) return null;
    if (unlocked.has(ch.avatar)) return null;
    return { ch, lock: lockOf(ch) };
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
    bindCardListGuard();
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
    prepareImportFile,
    unlockAndPersist,
    persistPlainCard,
    REPO_URL,
    CARD_MSG,
    CARD_MSG_INSTALLED,
    EXPORT_BLOCKED_MSG,
};
