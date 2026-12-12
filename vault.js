/* AES-256-GCM Zero-Plaintext Vault Runtime (PBKDF2-SHA256 200,000 iter) */
(function () {
  'use strict';
  const SKEY = 'epv_rawkey_sh_v1';
  const EAGER_MAX = 2097152;

  function b64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function bytesToB64(bytes) {
    let s = '';
    for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s);
  }
  async function deriveRawKey(password, saltB64, iter) {
    const enc = new TextEncoder();
    const baseKey = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits(
      { name: 'PBKDF2', salt: b64ToBytes(saltB64), iterations: iter, hash: 'SHA-256' },
      baseKey, 256
    );
    return new Uint8Array(bits);
  }
  async function importAesKey(rawBytes) {
    return crypto.subtle.importKey('raw', rawBytes, { name: 'AES-GCM' }, false, ['decrypt']);
  }
  async function decryptArrayBuf(aesKey, buf) {
    const u8 = new Uint8Array(buf);
    const iv = u8.slice(0, 12);
    const ct = u8.slice(12);
    return crypto.subtle.decrypt({ name: 'AES-GCM', iv }, aesKey, ct);
  }
  async function verifyKey(aesKey, checkB64) {
    const pt = await decryptArrayBuf(aesKey, b64ToBytes(checkB64).buffer);
    const txt = new TextDecoder().decode(pt);
    if (txt !== 'EPV1_OK') throw new Error('check mismatch');
  }

  function buildRuntimeScript(basePath, manifest, rawKeyB64, scopeId) {
    const cfg = JSON.stringify({ basePath, manifest, rawKeyB64, scopeId, eagerMax: EAGER_MAX });
    return '<script>\n' +
      '(function(){\n' +
      '  const CFG = ' + cfg + ';\n' +
      '  function b64ToBytes(b){const s=atob(b),u=new Uint8Array(s.length);for(let i=0;i<s.length;i++)u[i]=s.charCodeAt(i);return u;}\n' +
      '  let keyP = crypto.subtle.importKey("raw", b64ToBytes(CFG.rawKeyB64), {name:"AES-GCM"}, false, ["decrypt"]);\n' +
      '  const blobCache = new Map();\n' +
      '  const inflight = new Map();\n' +
      '  function normAsset(u){\n' +
      '    if(!u || /^(https?:|blob:|data:|#|mailto:|javascript:)/i.test(u)) return null;\n' +
      '    let clean = u.split("?")[0].split("#")[0];\n' +
      '    while(clean.startsWith("../") || clean.startsWith("./")) clean = clean.slice(clean.indexOf("/") + 1);\n' +
      '    return CFG.manifest[clean] ? clean : null;\n' +
      '  }\n' +
      '  function epvToast(msg){\n' +
      '    let el = document.getElementById("__epv_toast");\n' +
      '    if(!el){el=document.createElement("div");el.id="__epv_toast";el.style.cssText="position:fixed;bottom:18px;left:50%;transform:translateX(-50%);background:#0f172a;color:#f8fafc;padding:9px 16px;border-radius:999px;font:600 13px/1.3 -apple-system,sans-serif;box-shadow:0 10px 25px rgba(0,0,0,.35);z-index:999999;border:1px solid rgba(255,255,255,.18);transition:opacity .2s;";document.body.appendChild(el);}\n' +
      '    el.textContent = msg; el.style.opacity = "1";\n' +
      '    clearTimeout(el._t); el._t = setTimeout(()=>{el.style.opacity="0";}, 2600);\n' +
      '  }\n' +
      '  async function getBlobUrl(logicalPath, silent){\n' +
      '    if(blobCache.has(logicalPath)) return blobCache.get(logicalPath);\n' +
      '    if(inflight.has(logicalPath)) return inflight.get(logicalPath);\n' +
      '    const info = CFG.manifest[logicalPath];\n' +
      '    if(!info) return null;\n' +
      '    const p = (async()=>{\n' +
      '      if(!silent && info.size > 1500000) epvToast("🔓 암호화 미디어 복호화 중... (" + (info.size/1048576).toFixed(1) + "MB)");\n' +
      '      const res = await fetch(CFG.basePath + info.enc);\n' +
      '      if(!res.ok) throw new Error("HTTP " + res.status);\n' +
      '      const ab = await res.arrayBuffer();\n' +
      '      const u8 = new Uint8Array(ab);\n' +
      '      const key = await keyP;\n' +
      '      const pt = await crypto.subtle.decrypt({name:"AES-GCM", iv:u8.slice(0,12)}, key, u8.slice(12));\n' +
      '      const url = URL.createObjectURL(new Blob([pt], {type: info.mime}));\n' +
      '      blobCache.set(logicalPath, url);\n' +
      '      inflight.delete(logicalPath);\n' +
      '      if(!silent && info.size > 1500000) epvToast("✅ 복호화 완료");\n' +
      '      return url;\n' +
      '    })();\n' +
      '    inflight.set(logicalPath, p);\n' +
      '    return p;\n' +
      '  }\n' +
      '  async function loadVideoEl(vid, logicalPath, autoPlay){\n' +
      '    if(!vid || !logicalPath) return;\n' +
      '    const url = await getBlobUrl(logicalPath, false);\n' +
      '    const srcEl = vid.querySelector("source");\n' +
      '    if(srcEl){ srcEl.setAttribute("src", url); } else { vid.setAttribute("src", url); }\n' +
      '    vid.dataset.epvLoaded = logicalPath;\n' +
      '    vid.load();\n' +
      '    if(autoPlay) vid.play().catch(()=>{});\n' +
      '  }\n' +
      '  function addLockBtn(){\n' +
      '    const b = document.createElement("button");\n' +
      '    b.type = "button";\n' +
      '    b.textContent = "🔒 잠금";\n' +
      '    b.title = "세션 암호 키 삭제 및 즉시 잠금";\n' +
      '    b.style.cssText = "position:fixed;bottom:14px;right:14px;z-index:99999;background:rgba(15,23,42,.88);color:#f8fafc;border:1px solid rgba(255,255,255,.22);border-radius:999px;padding:7px 13px;font:700 12px/1 -apple-system,sans-serif;cursor:pointer;backdrop-filter:blur(6px);box-shadow:0 4px 14px rgba(0,0,0,.25);";\n' +
      '    b.onclick = ()=>{ try{sessionStorage.removeItem("epv_rawkey_" + CFG.scopeId);}catch(_){} location.reload(); };\n' +
      '    document.body.appendChild(b);\n' +
      '  }\n' +
      '  async function hydrate(){\n' +
      '    addLockBtn();\n' +
      '    // 1. Posters & images\n' +
      '    document.querySelectorAll("img[src]").forEach(async img=>{\n' +
      '      const k = normAsset(img.getAttribute("src"));\n' +
      '      if(k){ img.src = await getBlobUrl(k, true); }\n' +
      '    });\n' +
      '    document.querySelectorAll("video[poster]").forEach(async v=>{\n' +
      '      const k = normAsset(v.getAttribute("poster"));\n' +
      '      if(k){ v.setAttribute("poster", await getBlobUrl(k, true)); }\n' +
      '    });\n' +
      '    // 2. Videos: eager if <= eagerMax or single video on page, else lazy on-click/play\n' +
      '    const vids = Array.from(document.querySelectorAll("video"));\n' +
      '    const singleVid = vids.length === 1;\n' +
      '    vids.forEach(vid=>{\n' +
      '      const srcEl = vid.querySelector("source");\n' +
      '      const raw = (srcEl ? srcEl.getAttribute("src") : vid.getAttribute("src")) || "";\n' +
      '      const k = normAsset(raw);\n' +
      '      if(!k) return;\n' +
      '      vid.dataset.epvPending = k;\n' +
      '      if(srcEl) srcEl.removeAttribute("src"); else vid.removeAttribute("src");\n' +
      '      const sz = CFG.manifest[k].size || 0;\n' +
      '      if(singleVid || sz <= CFG.eagerMax){\n' +
      '        loadVideoEl(vid, k, false);\n' +
      '      } else {\n' +
      '        const trigger = async (ev)=>{\n' +
      '          if(vid.dataset.epvLoaded === vid.dataset.epvPending) return;\n' +
      '          ev.preventDefault();\n' +
      '          await loadVideoEl(vid, vid.dataset.epvPending, true);\n' +
      '        };\n' +
      '        vid.addEventListener("play", trigger);\n' +
      '        vid.addEventListener("click", (ev)=>{\n' +
      '          if(!vid.dataset.epvLoaded){ trigger(ev); }\n' +
      '        });\n' +
      '      }\n' +
      '    });\n' +
      '    // 3. Capture voice-switch buttons before page handler\n' +
      '    document.addEventListener("click", async (ev)=>{\n' +
      '      const btn = ev.target.closest("[data-vsw-src]");\n' +
      '      if(btn){\n' +
      '        const k = normAsset(btn.dataset.epvOrigSrc || btn.getAttribute("data-vsw-src"));\n' +
      '        if(k){\n' +
      '          btn.dataset.epvOrigSrc = k;\n' +
      '          if(!blobCache.has(k)){\n' +
      '            ev.preventDefault(); ev.stopImmediatePropagation();\n' +
      '            const url = await getBlobUrl(k, false);\n' +
      '            btn.setAttribute("data-vsw-src", url);\n' +
      '            const vid = document.getElementById(btn.dataset.vswVid);\n' +
      '            if(vid) vid.dataset.epvPending = k;\n' +
      '            btn.click();\n' +
      '            return;\n' +
      '          } else {\n' +
      '            btn.setAttribute("data-vsw-src", blobCache.get(k));\n' +
      '            const vid = document.getElementById(btn.dataset.vswVid);\n' +
      '            if(vid) vid.dataset.epvLoaded = k;\n' +
      '          }\n' +
      '        }\n' +
      '      }\n' +
      '      const a = ev.target.closest("a[href]");\n' +
      '      if(a){\n' +
      '        const k = normAsset(a.getAttribute("href"));\n' +
      '        if(k){\n' +
      '          ev.preventDefault();\n' +
      '          const url = await getBlobUrl(k, false);\n' +
      '          const dl = document.createElement("a");\n' +
      '          dl.href = url;\n' +
      '          dl.download = a.getAttribute("download") || k.split("/").pop();\n' +
      '          document.body.appendChild(dl); dl.click(); dl.remove();\n' +
      '        }\n' +
      '      }\n' +
      '    }, true);\n' +
      '  }\n' +
      '  if(document.readyState === "loading") document.addEventListener("DOMContentLoaded", hydrate);\n' +
      '  else hydrate();\n' +
      '})();\n' +
      '<\/script>';
  }

  async function renderDecryptedPage(pageId, basePath, rawKeyBytes, vaultMeta) {
    const aesKey = await importAesKey(rawKeyBytes);
    await verifyKey(aesKey, vaultMeta.check);
    const [mRes, pRes] = await Promise.all([
      fetch(basePath + 'enc/manifest.enc'),
      fetch(basePath + 'enc/page_' + pageId + '.enc')
    ]);
    if (!mRes.ok || !pRes.ok) throw new Error('암호화 파일 로드 실패');
    const [mBuf, pBuf] = await Promise.all([mRes.arrayBuffer(), pRes.arrayBuffer()]);
    const [mPt, pPt] = await Promise.all([decryptArrayBuf(aesKey, mBuf), decryptArrayBuf(aesKey, pBuf)]);
    const manifest = JSON.parse(new TextDecoder().decode(mPt));
    let html = new TextDecoder().decode(pPt);
    const runtimeTag = buildRuntimeScript(basePath, manifest, bytesToB64(rawKeyBytes), 'sh_v1');
    if (/<\/body>/i.test(html)) html = html.replace(/<\/body>/i, runtimeTag + '</body>');
    else html += runtimeTag;
    document.open();
    document.write(html);
    document.close();
  }

  function showGate(pageId, basePath, vaultMeta) {
    document.body.innerHTML =
      '<div style="min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px;background:#0f172a;font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Malgun Gothic,sans-serif;color:#f8fafc;">' +
        '<form id="epvForm" style="width:100%;max-width:360px;background:#1e293b;border:1px solid #334155;border-radius:16px;padding:28px 24px;box-shadow:0 24px 60px rgba(0,0,0,.45);">' +
          '<div style="font-size:28px;margin-bottom:8px;">🔒</div>' +
          '<h1 style="margin:0 0 6px;font-size:19px;font-weight:700;">Private Encrypted Vault</h1>' +
          '<p style="margin:0 0 18px;font-size:12.5px;color:#94a3b8;line-height:1.5;">AES-256-GCM 암호화 보호 영역입니다.<br>비밀번호를 입력하면 브라우저 내에서 복호화됩니다.</p>' +
          '<input id="epvPw" type="password" autocomplete="current-password" placeholder="비밀번호 입력" required style="width:100%;box-sizing:border-box;padding:12px 14px;border-radius:10px;border:1px solid #475569;background:#0f172a;color:#f8fafc;font-size:15px;outline:none;" />' +
          '<div id="epvErr" style="min-height:20px;margin:8px 0 10px;font-size:12.5px;color:#f87171;"></div>' +
          '<button id="epvBtn" type="submit" style="width:100%;padding:12px;border:none;border-radius:10px;background:#2563eb;color:#fff;font-size:15px;font-weight:700;cursor:pointer;">잠금 해제</button>' +
        '</form>' +
      '</div>';
    const form = document.getElementById('epvForm');
    const pw = document.getElementById('epvPw');
    const err = document.getElementById('epvErr');
    const btn = document.getElementById('epvBtn');
    setTimeout(() => pw.focus(), 50);
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      err.textContent = '';
      btn.disabled = true;
      btn.textContent = '복호화 중...';
      try {
        const rawKey = await deriveRawKey(pw.value, vaultMeta.salt, vaultMeta.iter);
        try { sessionStorage.setItem(SKEY, bytesToB64(rawKey)); } catch (_) {}
        await renderDecryptedPage(pageId, basePath, rawKey, vaultMeta);
      } catch (ex) {
        try { sessionStorage.removeItem(SKEY); } catch (_) {}
        err.textContent = '비밀번호가 올바르지 않습니다.';
        btn.disabled = false;
        btn.textContent = '잠금 해제';
        pw.select();
      }
    });
  }

  window.EPV = {
    boot: async function (pageId, basePath) {
      basePath = basePath || './';
      try {
        const vRes = await fetch(basePath + 'vault.json', { cache: 'no-store' });
        if (!vRes.ok) throw new Error('vault.json 로드 실패');
        const vaultMeta = await vRes.json();
        const saved = sessionStorage.getItem(SKEY);
        if (saved) {
          try {
            await renderDecryptedPage(pageId, basePath, b64ToBytes(saved), vaultMeta);
            return;
          } catch (_) {
            sessionStorage.removeItem(SKEY);
          }
        }
        showGate(pageId, basePath, vaultMeta);
      } catch (ex) {
        document.body.innerHTML = '<div style="padding:40px;color:#f87171;font-family:sans-serif;background:#0f172a;min-height:100vh;">로드 오류: ' + ex.message + '</div>';
      }
    }
  };
})();
