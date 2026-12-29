"use strict";
(() => {
  if (window.top !== window.self) return; // never run inside someone else's frame

  const $ = (id) => document.getElementById(id);
  const meta = (n) => document.querySelector(`meta[name="${n}"]`).content;
  const API = meta("drop-api");
  const SALT = meta("drop-salt");
  const ITERATIONS = 400000; // must match setup.mjs
  const CHUNK = 1024 * 1024;
  const HOUR = 3600000;
  const enc = new TextEncoder();
  const dec = new TextDecoder();
  const iOS = /iPhone|iPad|iPod/.test(navigator.userAgent) || (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1);

  let session = null;   // { key, token, until }
  let version = 0;
  let skew = 0;
  let items = [];
  let polling = false;

  const hex = (b) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
  const unhex = (s) => Uint8Array.from(s.match(/../g), (h) => parseInt(h, 16));
  const b64 = (buf) => {
    const b = new Uint8Array(buf);
    let s = "";
    for (let i = 0; i < b.length; i += 32768) s += String.fromCharCode(...b.subarray(i, i + 32768));
    return btoa(s);
  };
  const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

  /* Keys: the password makes two separate values. One proves the login, the other
     encrypts. Only the first is ever sent. */
  async function derive(password) {
    const base = await crypto.subtle.importKey("raw", enc.encode(password.normalize("NFKC")), "PBKDF2", false, ["deriveBits"]);
    const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-512", salt: unhex(SALT), iterations: ITERATIONS }, base, 512);
    const auth = hex(new Uint8Array(bits, 0, 32));
    const key = await crypto.subtle.importKey("raw", bits.slice(32), "AES-GCM", false, ["encrypt", "decrypt"]);
    return { auth, key };
  }
  async function seal(bytes, label) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: enc.encode(label) }, session.key, bytes);
    const out = new Uint8Array(12 + ct.byteLength);
    out.set(iv);
    out.set(new Uint8Array(ct), 12);
    return out;
  }
  const unseal = (bytes, label) => crypto.subtle.decrypt(
    { name: "AES-GCM", iv: bytes.subarray(0, 12), additionalData: enc.encode(label) }, session.key, bytes.subarray(12));

  /* Stay unlocked across reloads for up to an hour. The stored key can't be exported. */
  const db = () => new Promise((ok, no) => {
    const r = indexedDB.open("drop", 1);
    r.onupgradeneeded = () => r.result.createObjectStore("s");
    r.onsuccess = () => ok(r.result);
    r.onerror = () => no(r.error);
  });
  async function store(mode, fn) {
    try {
      const d = await db();
      return await new Promise((ok, no) => {
        const t = d.transaction("s", mode);
        const r = fn(t.objectStore("s"));
        t.oncomplete = () => { d.close(); ok(r.result); };
        t.onerror = () => { d.close(); no(t.error); };
      });
    } catch { return null; } // private mode: just ask for the password again
  }

  class ApiError extends Error { constructor(status, body) { super(body.error || "Something went wrong"); this.status = status; this.body = body; } }
  async function api(path, opts = {}) {
    const headers = { ...(opts.headers || {}) };
    if (session) headers.Authorization = `Bearer ${session.token}`;
    let res;
    try { res = await fetch(API + path, { ...opts, headers }); }
    catch { throw new ApiError(0, { error: "Can't reach the server. Check your connection." }); }
    if (res.ok) return res;
    const body = await res.json().catch(() => ({}));
    if (res.status === 401 && session) { lock("Locked after an hour. Enter your password again."); }
    throw new ApiError(res.status, body);
  }

  /* Lock and unlock */
  function show(open) {
    $("gate").hidden = open;
    $("room").hidden = !open;
    $("lock").hidden = !open;
    if (!open) $("pw").focus();
  }
  function lock(message = "") {
    session = null; version = 0; items = [];
    store("readwrite", (s) => s.delete("session"));
    $("items").replaceChildren();
    $("text").value = "";
    $("gate-err").textContent = message;
    show(false);
  }
  $("lock").onclick = () => { api("/api/logout", { method: "POST" }).catch(() => {}); lock(); };

  $("login").onsubmit = async (e) => {
    e.preventDefault();
    const btn = $("unlock");
    btn.disabled = true; btn.textContent = "Unlocking"; $("gate-err").textContent = "";
    try {
      const { auth, key } = await derive($("pw").value);
      const { token, ttl } = await (await api("/api/login", { method: "POST", body: JSON.stringify({ auth }) })).json();
      session = { key, token, until: Date.now() + ttl };
      await store("readwrite", (s) => s.put(session, "session"));
      $("pw").value = "";
      show(true);
      refresh();
    } catch (err) {
      const { left, wait } = err.body || {};
      $("gate-err").textContent =
        wait ? `Too many attempts. Try again in ${wait} min.` :
        left !== undefined ? `Wrong password. ${left} ${left === 1 ? "try" : "tries"} left.` : err.message;
      $("pw").select();
    }
    btn.disabled = false; btn.textContent = "Unlock";
  };

  /* List */
  async function refresh() {
    if (!session || polling) return;
    polling = true;
    const mine = session;
    try {
      const res = await api(`/api/items?v=${version}`);
      if (res.status === 200) {
        const data = await res.json();
        const next = await Promise.all(data.items.map(async (it) => {
          const known = items.find((x) => x.id === it.id);
          if (known) return known;
          let info;
          try { info = JSON.parse(dec.decode(await unseal(unb64(it.meta), it.id))); }
          catch { info = { kind: "bad" }; }
          return { id: it.id, chunks: it.chunks, expires: it.expires, info };
        }));
        if (session !== mine) return;
        skew = data.now - Date.now();
        version = data.version;
        items = next;
        render();
      }
      if ($("room-err").dataset.net) say("");
    } catch (err) {
      if (session && err.status === 0) say(err.message, true);
    } finally { polling = false; }
  }
  function say(text, net) {
    $("room-err").textContent = text;
    if (net) $("room-err").dataset.net = "1"; else delete $("room-err").dataset.net;
  }

  const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text !== undefined) n.textContent = text; return n; };
  const size = (n) => n < 1024 ? `${n} B` : n < 1048576 ? `${Math.round(n / 1024)} KB` : `${(n / 1048576).toFixed(1)} MB`;

  // Destructive buttons need a second tap within three seconds.
  function twoTap(btn, run) {
    const label = btn.textContent;
    let timer;
    btn.onclick = async () => {
      if (!btn.classList.contains("sure")) {
        btn.classList.add("sure"); btn.textContent = "Tap to confirm";
        timer = setTimeout(() => { btn.classList.remove("sure"); btn.textContent = label; }, 3000);
        return;
      }
      clearTimeout(timer); btn.classList.remove("sure"); btn.textContent = label; btn.disabled = true;
      try { await run(); await refresh(); } catch (err) { if (session) say(err.message); }
      btn.disabled = false;
    };
  }

  function render() {
    const list = $("items");
    const have = new Map([...list.children].filter((n) => n.dataset.id).map((n) => [n.dataset.id, n]));
    list.replaceChildren(...items.map((it) => have.get(it.id) || build(it)));
    if (!items.length) list.append(el("li", "empty", "Nothing here yet."));
    $("count").textContent = items.length ? `${items.length} ${items.length === 1 ? "item" : "items"}` : "";
    $("clear").hidden = items.length < 2;
    for (const pre of list.querySelectorAll("pre:not([data-m])")) {
      pre.dataset.m = "1";
      if (pre.scrollHeight > pre.clientHeight + 4) { pre.classList.add("long"); pre.parentElement.querySelector(".more").hidden = false; }
    }
    tick();
  }

  function build(it) {
    const { info } = it;
    const li = el("li", info.kind === "text" ? "" : "file");
    li.dataset.id = it.id;
    const row = el("div", "row"), what = el("div", "what"), btns = el("div", "btns");
    const sub = el("div", "sub");
    const time = el("span", "time");
    const del = el("button", "quiet", "Delete");
    twoTap(del, () => api(`/api/items/${it.id}`, { method: "DELETE" }));

    if (info.kind === "text") {
      li.append(el("pre", "", info.text));
      const more = el("button", "quiet more", "Show all");
      more.hidden = true;
      more.onclick = () => { more.textContent = li.querySelector("pre").classList.toggle("open") ? "Show less" : "Show all"; };
      const copy = el("button", "main", "Copy");
      copy.onclick = async () => {
        try { await navigator.clipboard.writeText(info.text); copy.textContent = "Copied"; }
        catch { copy.textContent = "Couldn't copy"; }
        setTimeout(() => { copy.textContent = "Copy"; }, 1500);
      };
      sub.append(time);
      btns.append(more, del, copy);
      btns.style.marginRight = "0";
    } else if (info.kind === "file") {
      if (typeof info.thumb === "string" && info.thumb.startsWith("data:image/jpeg;base64,")) {
        const img = el("img"); img.src = info.thumb; img.alt = ""; row.append(img);
      }
      const name = el("div", "name", info.name); name.title = info.name;
      what.append(name);
      sub.append(`${size(info.size)}, `, time);
      const get = el("button", "main", "Download");
      get.onclick = () => download(it, get);
      btns.append(del, get);
      btns.style.marginRight = "0";
    } else {
      what.append(el("div", "name", "Sent with an older password"));
      sub.append(time);
      btns.append(del);
    }
    what.append(sub);
    row.append(what, btns);
    li.append(row);
    return li;
  }

  function tick() {
    if (!session) return;
    const now = Date.now() + skew;
    let gone = false;
    for (const it of items) {
      const left = it.expires - now;
      if (left <= 0) gone = true;
      const li = document.querySelector(`li[data-id="${it.id}"]`);
      if (!li) continue;
      const s = Math.max(0, Math.ceil(left / 1000));
      li.querySelector(".time").textContent = `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")} left`;
      li.style.setProperty("--left", Math.min(1, Math.max(0, left / HOUR)));
      li.classList.toggle("soon", left < 300000);
    }
    if (gone) { items = items.filter((it) => it.expires > now); render(); }
    if (session && Date.now() > session.until) lock("Locked after an hour. Enter your password again.");
  }

  /* Send */
  const newId = () => hex(crypto.getRandomValues(new Uint8Array(16)));
  const begin = async (id, info, chunks, bytes) => api("/api/items", {
    method: "POST",
    body: JSON.stringify({ id, meta: b64(await seal(enc.encode(JSON.stringify(info)), id)), chunks, size: bytes }),
  });
  async function pool(n, count, fn) {
    let i = 0, failed = false;
    await Promise.all(Array.from({ length: Math.min(n, count) }, async () => {
      while (i < count && !failed) {
        const k = i++;
        try { await fn(k); } catch (e) { failed = true; throw e; }
      }
    }));
  }
  async function retry(fn) {
    for (let t = 0; ; t++) {
      try { return await fn(); }
      catch (e) { if (t >= 3 || !(e.status === 0 || e.status === 503) || !session) throw e; await new Promise((r) => setTimeout(r, 800 * 2 ** t)); }
    }
  }

  async function sendText() {
    const text = $("text").value;
    if (!text.trim()) return;
    if (enc.encode(text).length > 800000) return say("That text is too long. Send it as a file instead.");
    $("send").disabled = true; $("send").textContent = "Sending"; say("");
    try {
      await begin(newId(), { kind: "text", text }, 0, 0);
      if ($("text").value === text) $("text").value = "";
      await refresh();
    } catch (err) { if (session) say(err.message); }
    $("send").textContent = "Send text"; $("send").disabled = !$("text").value.trim();
  }

  async function thumb(file) {
    if (!file.type.startsWith("image/") || file.type === "image/svg+xml") return undefined;
    try {
      const bmp = await createImageBitmap(file);
      const k = 144 / Math.min(bmp.width, bmp.height);
      const c = el("canvas"); c.width = c.height = 144;
      const g = c.getContext("2d");
      g.fillStyle = "#172339"; g.fillRect(0, 0, 144, 144);
      g.drawImage(bmp, (144 - bmp.width * k) / 2, (144 - bmp.height * k) / 2, bmp.width * k, bmp.height * k);
      bmp.close();
      return c.toDataURL("image/jpeg", 0.75);
    } catch { return undefined; }
  }

  async function sendFile(file) {
    if (file.size > 100 * CHUNK) return say(`${file.name} is over 100 MB.`);
    const li = el("li", "up"), row = el("div", "row"), what = el("div", "what"), sub = el("div", "sub", "Encrypting");
    what.append(el("div", "name", file.name), sub); row.append(what); li.append(row);
    $("uploads").append(li); $("uploads").hidden = false;
    const id = newId();
    const count = Math.max(1, Math.ceil(file.size / CHUNK));
    let begun = false;
    try {
      await begin(id, { kind: "file", name: file.name, type: file.type, size: file.size, thumb: await thumb(file) }, count, file.size);
      begun = true;
      let done = 0;
      await pool(3, count, async (n) => {
        const part = new Uint8Array(await file.slice(n * CHUNK, (n + 1) * CHUNK).arrayBuffer());
        const body = await seal(part, `${id}:${n}`);
        await retry(() => api(`/api/items/${id}/${n}`, { method: "PUT", body }));
        done++;
        li.style.setProperty("--left", done / count);
        sub.textContent = `Uploading ${Math.round((done / count) * 100)}%`;
      });
      await retry(() => api(`/api/items/${id}/ready`, { method: "POST" }));
      await refresh();
    } catch (err) {
      if (session) say(`${file.name}: ${err.message || "Couldn't read the file."}`);
      if (begun && session) api(`/api/items/${id}`, { method: "DELETE" }).catch(() => {});
    }
    li.remove();
    $("uploads").hidden = !$("uploads").children.length;
  }
  async function sendFiles(files) {
    say("");
    for (const f of [...files]) { if (!session) return; await sendFile(f); }
  }

  /* Download */
  async function download(it, btn) {
    const { info } = it;
    try {
      if (!it.file) {
        btn.disabled = true;
        const parts = Array(it.chunks);
        let done = 0;
        btn.textContent = "0%";
        await pool(3, it.chunks, async (n) => {
          const buf = await retry(async () => (await api(`/api/items/${it.id}/${n}`)).arrayBuffer());
          parts[n] = await unseal(new Uint8Array(buf), `${it.id}:${n}`);
          btn.textContent = `${Math.round((++done / it.chunks) * 100)}%`;
        });
        // Only plain media keeps its type, so a file can never open as a page on this site.
        const safe = /^(image\/(?!svg)|video\/|audio\/|application\/pdf$)/.test(info.type || "");
        it.file = new File(parts, info.name, { type: safe ? info.type : "application/octet-stream" });
      }
      btn.disabled = false;
      // On iPhone the share sheet is what offers Save Image and Save to Files.
      if (iOS && navigator.canShare && navigator.canShare({ files: [it.file] })) {
        try { await navigator.share({ files: [it.file] }); }
        catch (e) { if (e.name === "NotAllowedError") { btn.textContent = "Tap to save"; return; } if (e.name !== "AbortError") throw e; }
      } else {
        const a = el("a");
        a.href = URL.createObjectURL(it.file); a.download = info.name;
        document.body.append(a); a.click(); a.remove();
        setTimeout(() => URL.revokeObjectURL(a.href), 60000);
      }
      delete it.file;
    } catch (err) {
      delete it.file;
      if (session) say(err.status === undefined ? "That file couldn't be decrypted." : err.message);
    }
    btn.disabled = false; btn.textContent = "Download";
  }

  /* Input */
  $("text").oninput = () => { $("send").disabled = !$("text").value.trim(); };
  $("text").onkeydown = (e) => { if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) { e.preventDefault(); if (!$("send").disabled) sendText(); } };
  $("send").onclick = sendText;
  $("files").onchange = (e) => { const f = [...e.target.files]; e.target.value = ""; sendFiles(f); };
  twoTap($("clear"), () => api("/api/items", { method: "DELETE" }));

  document.addEventListener("paste", (e) => {
    if (!session) return;
    const text = e.clipboardData.getData("text/plain");
    if (e.clipboardData.files.length && !text) { e.preventDefault(); sendFiles(e.clipboardData.files); }
    else if (text && e.target !== $("text")) { e.preventDefault(); $("text").value += text; $("text").oninput(); $("text").focus(); }
  });
  let depth = 0;
  const isFile = (e) => session && e.dataTransfer && [...e.dataTransfer.types].includes("Files");
  addEventListener("dragenter", (e) => { if (isFile(e)) { depth++; $("box").classList.add("over"); } });
  addEventListener("dragleave", (e) => { if (isFile(e) && --depth <= 0) { depth = 0; $("box").classList.remove("over"); } });
  addEventListener("dragover", (e) => { if (e.dataTransfer && [...e.dataTransfer.types].includes("Files")) e.preventDefault(); });
  addEventListener("drop", (e) => {
    if (e.dataTransfer && e.dataTransfer.files.length) e.preventDefault();
    depth = 0; $("box").classList.remove("over");
    if (isFile(e)) sendFiles(e.dataTransfer.files);
  });
  addEventListener("beforeunload", (e) => { if ($("uploads").children.length) e.preventDefault(); });

  setInterval(tick, 1000);
  setInterval(() => { if (!document.hidden) refresh(); }, 4000);
  document.addEventListener("visibilitychange", () => { if (!document.hidden) { tick(); refresh(); } });

  (async () => {
    const saved = await store("readonly", (s) => s.get("session"));
    if (saved && saved.until > Date.now()) { session = saved; show(true); refresh(); }
    else show(false);
  })();
})();
