// rbcpd web interface: browse storage areas, upload by drag and drop,
// download, and follow transfers. No framework, no build step.
"use strict";

const $ = (id) => document.getElementById(id);
const PARALLEL = 4; // chunks in flight per file
let here = "";      // current path: "" (area list) or "area/dir/..."
let canWrite = false;
let me = null;

async function api(method, url, body, raw) {
  const opts = { method, headers: { "x-rbcpd": "1" }, credentials: "same-origin" };
  if (raw !== undefined) {
    opts.body = raw;
    opts.headers["content-type"] = "application/octet-stream";
  } else if (body !== undefined) {
    opts.body = JSON.stringify(body);
    opts.headers["content-type"] = "application/json";
  }
  const res = await fetch(url, opts);
  if (res.status === 401) {
    location.href = "/login?return_to=" + encodeURIComponent(location.pathname + location.hash);
    throw new Error("signed out");
  }
  if (res.status === 204) return null;
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || res.statusText);
  return data;
}

function showError(e) {
  const p = $("error");
  if (!e) { p.hidden = true; return; }
  p.textContent = e.message || String(e);
  p.hidden = false;
}

function fmtSize(n) {
  if (n < 1024) return n + " B";
  const u = ["KiB", "MiB", "GiB", "TiB", "PiB"];
  let i = -1;
  do { n /= 1024; i++; } while (n >= 1024 && i < u.length - 1);
  return n.toFixed(n < 10 ? 2 : n < 100 ? 1 : 0) + " " + u[i];
}

function fmtTime(t) {
  if (!t) return "";
  return new Date(t * 1000).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

function el(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "class") e.className = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v);
  }
  for (const k of kids) if (k !== null && k !== undefined) e.append(k);
  return e;
}

const join = (a, b) => (a ? a + "/" + b : b);

// ------------------------------------------------------------------ browsing

function go(path) {
  location.hash = "#/" + path.split("/").map(encodeURIComponent).join("/");
}

function pathFromHash() {
  return location.hash.replace(/^#\/?/, "").split("/").filter(Boolean).map(decodeURIComponent).join("/");
}

function crumbs() {
  const nav = $("crumbs");
  nav.replaceChildren(el("a", { href: "#/" }, "Storage areas"));
  let acc = "";
  for (const part of here.split("/").filter(Boolean)) {
    acc = join(acc, part);
    const target = acc;
    nav.append(el("span", { class: "sep" }, "/"), el("a", { href: "#", onclick: (ev) => { ev.preventDefault(); go(target); } }, part));
  }
  for (const s of document.querySelectorAll(".here")) s.textContent = here || "AREA";
}

async function load() {
  here = pathFromHash();
  crumbs();
  showError(null);
  const tbody = document.querySelector("#listing tbody");
  try {
    let rows;
    if (!here) {
      const data = await api("GET", "/api/areas");
      canWrite = false;
      rows = data.areas.map((a) => ({ name: a.name, kind: "area", size: 0, mtime: 0, note: a.can_write ? "read & write" : "read only" }));
    } else {
      const data = await api("GET", "/api/list?path=" + encodeURIComponent(here));
      canWrite = data.can_write;
      rows = data.entries;
    }
    $("newfolder").hidden = !canWrite;
    $("pick").hidden = !canWrite;
    $("drop").classList.toggle("writable", canWrite);
    tbody.replaceChildren(...rows.map(row));
    $("empty").hidden = rows.length > 0;
  } catch (e) {
    tbody.replaceChildren();
    $("empty").hidden = true;
    showError(e);
  }
}

function row(e) {
  const path = join(here, e.name);
  let name;
  if (e.kind === "dir" || e.kind === "area") {
    name = el("a", { href: "#", class: "dir", onclick: (ev) => { ev.preventDefault(); go(path); } }, e.name + "/");
  } else if (e.kind === "file") {
    name = el("a", { href: "/api/download?path=" + encodeURIComponent(path), class: "file", download: e.name }, e.name);
  } else {
    name = el("span", { class: "muted", title: "symbolic link (not followed)" }, e.name + " ↪");
  }
  return el("tr", {},
    el("td", {}, name, e.note ? el("span", { class: "tag" }, e.note) : null),
    el("td", { class: "num" }, e.kind === "file" ? fmtSize(e.size) : ""),
    el("td", { class: "muted" }, fmtTime(e.mtime)));
}

async function newFolder() {
  const name = prompt("New folder name");
  if (!name) return;
  if (name.includes("/") || name === "." || name === "..") { showError(new Error("A folder name can't contain / or be . or ..")); return; }
  try {
    await api("POST", "/api/mkdir", { path: join(here, name) });
    load();
  } catch (e) { showError(e); }
}

// ------------------------------------------------------------------ uploads

const queue = [];
let active = 0;
const MAX_FILES = 2; // files uploading at once

function enqueue(files, dir) {
  for (const f of files) {
    const item = { file: f, dest: join(dir, f.relPath || f.name), done: 0, state: "waiting", cancel: false };
    item.li = uploadRow(item);
    $("uploads").prepend(item.li);
    queue.push(item);
  }
  pump();
}

function pump() {
  while (active < MAX_FILES && queue.length) {
    const item = queue.shift();
    active++;
    upload(item).finally(() => { active--; pump(); refreshTransfers(); });
  }
}

function uploadRow(item) {
  item.bar = el("progress", { max: item.file.size || 1, value: 0 });
  item.status = el("span", { class: "muted" }, "waiting");
  item.btn = el("button", { class: "ghost small", onclick: () => { item.cancel = true; } }, "Cancel");
  return el("li", {}, el("div", { class: "jobhead" }, el("strong", {}, item.dest), item.btn), item.bar, item.status);
}

async function upload(item) {
  const f = item.file;
  const started = performance.now();
  try {
    item.state = "uploading";
    const up = await api("POST", "/api/uploads", { path: item.dest, size: f.size, mtime: Math.floor(f.lastModified / 1000) });
    const size = up.chunk_size;
    const todo = up.missing.slice();
    let failed = null;
    const worker = async () => {
      while (todo.length && !failed && !item.cancel) {
        const idx = todo.shift();
        const blob = f.slice(idx * size, Math.min(f.size, (idx + 1) * size));
        let tries = 0;
        for (;;) {
          try {
            await api("PUT", "/api/uploads/" + up.id + "/" + idx, undefined, blob);
            break;
          } catch (e) {
            if (++tries >= 4 || e.message === "signed out") { failed = e; return; }
            await new Promise((r) => setTimeout(r, 500 * tries));
          }
        }
        item.done += blob.size;
        item.bar.value = item.done;
        const secs = (performance.now() - started) / 1000;
        item.status.textContent = fmtSize(item.done) + " of " + fmtSize(f.size) + " · " + fmtSize(item.done / Math.max(secs, 0.001)) + "/s";
      }
    };
    await Promise.all(Array.from({ length: PARALLEL }, worker));
    if (item.cancel) {
      await api("DELETE", "/api/uploads/" + up.id).catch(() => {});
      throw new Error("cancelled");
    }
    if (failed) throw failed;
    item.bar.value = item.bar.max;
    item.status.textContent = "uploaded " + fmtSize(f.size) + " in " + ((performance.now() - started) / 1000).toFixed(1) + " s";
    item.li.classList.add("ok");
    if (item.dest.startsWith(here + "/") || !here) load();
  } catch (e) {
    item.status.textContent = "failed: " + e.message;
    item.li.classList.add("bad");
  } finally {
    item.btn.remove();
    setTimeout(() => item.li.remove(), 15000);
  }
}

// Walk dropped folders (Chrome, Edge, Firefox and Safari support this API).
async function filesFromDrop(dt) {
  const out = [];
  const entries = [...dt.items].map((i) => i.webkitGetAsEntry && i.webkitGetAsEntry()).filter(Boolean);
  if (!entries.length) return [...dt.files];
  const walk = async (entry, prefix) => {
    if (entry.isFile) {
      const f = await new Promise((res, rej) => entry.file(res, rej));
      f.relPath = prefix + f.name;
      out.push(f);
    } else if (entry.isDirectory) {
      const reader = entry.createReader();
      for (;;) {
        const batch = await new Promise((res, rej) => reader.readEntries(res, rej));
        if (!batch.length) break;
        for (const e of batch) await walk(e, prefix + entry.name + "/");
      }
    }
  };
  for (const e of entries) await walk(e, "");
  return out;
}

function setupDrop() {
  const zone = $("drop");
  let depth = 0;
  zone.addEventListener("dragenter", (e) => { if (!canWrite) return; e.preventDefault(); depth++; zone.classList.add("over"); });
  zone.addEventListener("dragover", (e) => { if (canWrite) e.preventDefault(); });
  zone.addEventListener("dragleave", () => { if (--depth <= 0) { depth = 0; zone.classList.remove("over"); } });
  zone.addEventListener("drop", async (e) => {
    e.preventDefault();
    depth = 0;
    zone.classList.remove("over");
    if (!canWrite) return;
    enqueue(await filesFromDrop(e.dataTransfer), here);
  });
  $("files").addEventListener("change", (e) => { enqueue([...e.target.files], here); e.target.value = ""; });
}

// ------------------------------------------------------------------ history

let timer = null;

async function refreshTransfers() {
  clearTimeout(timer);
  try {
    const all = $("all").checked ? "&all=1" : "";
    const data = await api("GET", "/api/transfers?limit=50" + all);
    $("allwrap").hidden = !data.admin;
    $("transfers").replaceChildren(...data.transfers.map(transferRow));
    const running = data.transfers.some((t) => t.status === "running");
    timer = setTimeout(refreshTransfers, running ? 1500 : 10000);
  } catch (e) {
    timer = setTimeout(refreshTransfers, 15000);
  }
}

function transferRow(t) {
  const who = $("all").checked ? t.username + " · " : "";
  const what = [t.area, t.path].filter(Boolean).join("/") || "(nothing)";
  const li = el("li", { class: t.status === "done" ? "ok" : t.status === "running" ? "" : "bad" },
    el("div", { class: "jobhead" }, el("strong", {}, what), el("span", { class: "tag" }, t.kind)));
  if (t.status === "running") {
    li.append(el("progress", { max: t.bytes_total || 1, value: t.bytes_done }));
    li.append(el("span", { class: "muted" }, fmtSize(t.bytes_done) + " of " + fmtSize(t.bytes_total)));
  } else {
    const secs = t.finished ? Math.max(1, t.finished - t.started) : 0;
    let line = who + fmtTime(t.started);
    if (t.status === "done") line += " · " + t.files + " file(s), " + fmtSize(t.bytes_done) + (secs ? " · " + fmtSize(t.bytes_done / secs) + "/s" : "");
    else line += " · " + t.status + (t.error ? ": " + t.error : "");
    li.append(el("span", { class: "muted" }, line));
  }
  if (t.client) li.title = t.client;
  return li;
}

// ------------------------------------------------------------------ start

async function main() {
  for (const s of document.querySelectorAll(".origin")) s.textContent = location.origin;
  me = await api("GET", "/api/me");
  $("whoami").textContent = me.display_name || me.username;
  $("logout").addEventListener("click", async () => {
    await api("POST", "/api/logout").catch(() => {});
    location.href = "/login";
  });
  $("newfolder").addEventListener("click", newFolder);
  $("all").addEventListener("change", refreshTransfers);
  window.addEventListener("hashchange", load);
  window.addEventListener("beforeunload", (e) => { if (active || queue.length) e.preventDefault(); });
  setupDrop();
  load();
  refreshTransfers();
}

main().catch(showError);
