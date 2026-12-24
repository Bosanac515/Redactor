"use strict";
(() => {
const $ = id => document.getElementById(id), all = q => [...document.querySelectorAll(q)];
const preamble = text => "Text in square brackets such as [X0X_HOST_0] or [X0X_IP_PRIV_0_NET0] is a placeholder for redacted data. " +
  "Keep each placeholder exactly as written, with its brackets and the code at its start, and do not guess what it stands for. " +
  "IP placeholders with the same NET number are in the same subnet. Different NET numbers may still overlap." +
  // only when there are any, or the AI starts making its own
  (/_(?:FIRST|LAST|SHORT|FULL|FORM\d+)\]/.test(text) ? " Placeholders ending _FIRST, _LAST, _SHORT, _FULL or _FORM and a number are other forms of the same numbered name." : "") + "\n\n";

/* ---------- talking to the engine ---------- */
// The website replaces this with one that talks to a worker inside the page (web/backend.js).
const backend = globalThis.webBackend || (() => {
  const key = location.hash.slice(1) || sessionStorage.getItem("k") || "";
  if (location.hash) {  // just opened: centre the window on the monitor it is on. Browsers ignore this in an ordinary tab.
    const wide = Math.min(1440, screen.availWidth * .9), high = Math.min(940, screen.availHeight * .9);
    const x = screen.availLeft + (screen.availWidth - wide) / 2, y = screen.availTop + (screen.availHeight - high) / 2;
    if (Math.abs(outerWidth - wide) + Math.abs(outerHeight - high) + Math.abs(screenX - x) + Math.abs(screenY - y) > 40) { resizeTo(wide, high); moveTo(x, y); }
  }
  sessionStorage.setItem("k", key);
  history.replaceState(null, "", "/");
  const headers = { "X-Key": key };
  (async () => {  // the app quits, forgetting everything, when this connection is gone: window closed or crashed
    for (;;) {
      try {
        const reader = (await fetch("/alive", { method: "POST", headers, body: "{}" })).body.getReader();
        while (!(await reader.read()).done);
      } catch { /* reconnect below */ }
      await new Promise(r => setTimeout(r, 1000));
    }
  })();
  return async (action, body, progress) => {
    let res;
    try {
      res = await fetch("/" + action, action === "add" ? { method: "POST", headers: { ...headers, "X-Name": encodeURIComponent(body.name) }, body: body.data }
        : { method: "POST", headers, body: JSON.stringify(body) });
      const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
      let rest = "";
      for (;;) {
        const { value, done } = await reader.read();
        const lines = (rest + (value || "")).split("\n");
        rest = done ? "" : lines.pop();
        for (const line of lines) {
          if (!line) continue;
          const out = JSON.parse(line);
          if (out.error) throw new Error(out.error);
          if ("done" in out) return out.done;
          progress?.(out.at, out.found);
        }
        if (done) throw new TypeError();
      }
    } catch (e) { throw e instanceof TypeError || e.name === "AbortError" ? new Error("Redactor has stopped. Close this window and start it again.") : e; }
  };
})();
async function api(action, body = {}, progress) {
  try { return await backend(action, body, progress); } catch (e) { say(e.message); return null; }
}

function say(text, ok, action) {
  $("msg").textContent = text;
  $("msg").className = ok ? "ok" : "";
  if (action) { const b = el("button", action[0]); b.onclick = action[1]; $("msg").append(b); }
  if (text) for (const e of [document.documentElement, document.querySelector("main")]) e.scrollTo(0, 0);
}
// textContent only: pasted reports often contain live HTML payloads.
function el(tag, text, cls) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (cls) node.className = cls;
  return node;
}
const plural = (n, one, many) => `${n} ${n === 1 ? one : many || one + "s"}`;
const wait = ms => new Promise(r => setTimeout(r, ms));
const calm = matchMedia("(prefers-reduced-motion: reduce)").matches;

/* ---------- state ---------- */
// A file is one thing to check: a text or a picture. A Word file with two pictures becomes three of them.
// state: new (not opened yet), waiting, busy, ready, bad
let files = [], open = null, tabName = "start";
let decided = new Map(), added = [];  // value -> true (hide) / false (keep), shared by all files; and text the user marked
let unsaved = false, openClient = "", names = [], canSave = false;
const terms = () => $("terms").value.split("\n").map(t => t.trim()).filter(Boolean);
const who = () => ({ client: $("client").value, terms: terms(), added });
const mode = () => all("#mode input").find(i => i.checked).value;
let hide_all = false;  // asked for while files were still being checked: holds until they are done
const no_questions = () => hide_all || mode() === "hide" || mode() === "strict";
addEventListener("beforeunload", e => { if (unsaved) e.preventDefault(); });  // closing forgets the token map

function show(name) {
  tabName = name;
  for (const s of all("main > section")) s.hidden = s.id !== name;
  for (const b of all("[data-tab]")) b.setAttribute("aria-selected", b.dataset.tab === name);
  if (name === "review") review();
  if (name === "copy") showSafe();
}
for (const b of all("[data-tab]")) b.onclick = () => { say(""); show(b.dataset.tab); };

/* ---------- saved clients ---------- */
function showClients(c) {
  names = c.names;
  canSave = c.unlocked;
  $("locked").hidden = !c.available || c.unlocked;
  $("unlocked").hidden = $("saving").hidden = !c.unlocked;
  $("pass2").hidden = c.exists;
  $("lockhint").textContent = c.exists ? "Unlock your saved clients." :
    "Optional: save clients in an encrypted file on this computer. Pick a passphrase of 12+ characters. It can't be recovered.";
  if (c.exists && !c.unlocked || c.missing) $("vaultbox").open = true;
  $("whererow").hidden = !c.available;
  $("where").textContent = c.folder || "";
  $("wherestandard").hidden = c.standard;
  if (c.missing) $("lockhint").textContent = "Your saved clients are in a folder that isn't there right now. Plug in that drive, or change the folder.";
  $("unlock").textContent = c.exists ? "Unlock" : "Create";
  $("saved").replaceChildren(new Option("Open a saved client…", ""), ...names.map(n => new Option(n, n)));
  $("saved").value = names.includes(openClient) ? openClient : "";
  $("delete").hidden = !names.includes(openClient);
}
async function folder(body) {
  say("");
  let c = await api("clients_folder", body);
  if (c?.ask) {
    if (!confirm(`${c.ask}\n\nThis folder syncs to the cloud, so a copy of your encrypted client file would leave this computer. Use it anyway?`)) return;
    c = await api("clients_folder", { yes: true });
  }
  if (!c) return;
  if (c.moved === "existing") { openClient = ""; say("That folder already has saved clients, so those are used now. Enter their passphrase.", true); }
  else if (c.moved === "moved") say(`Saved clients are now kept in ${c.folder}`, true);
  showClients(c);
}
$("wherechange").onclick = () => folder({});
$("wherestandard").onclick = () => folder({ standard: true });
$("whereshow").onclick = () => api("clients_show");
$("unlock").onclick = async () => {
  say("");
  if (!$("pass2").hidden && $("pass").value !== $("pass2").value) return say("The two passphrases don't match.");
  const c = await api("clients_unlock", { passphrase: $("pass").value });
  if (c) { $("pass").value = $("pass2").value = ""; showClients(c); }
};
$("pass").onkeydown = $("pass2").onkeydown = e => { if (e.key === "Enter") $("unlock").click(); };
$("saved").onchange = async () => {
  const name = $("saved").value, switching = !!openClient && openClient !== name;
  if (!name) return;
  if (unsaved && !confirm("Open another client? Tokens you haven't saved will be forgotten.")) { $("saved").value = openClient; return; }
  if (switching) forgetFiles();  // one client's files never mix with another's
  const c = await api("clients_open", { name, clear: switching });
  if (!c) return;
  decided = new Map(); added = []; unsaved = false; openClient = name;
  $("client").value = name;
  $("terms").value = c.terms.join("\n");
  $("keepfiles").checked = c.keep;
  $("delete").hidden = false;
  for (const f of c.files) if (!files.some(x => x.file === f.id)) files.push({ file: f.id, name: f.name, bytes: f.size, state: "new" });
  recheck();
};
let saving = Promise.resolve();
async function saveClient() {
  const name = $("client").value.trim();
  const c = await (saving = saving.then(() => api("clients_save", { name, terms: terms(), keep: $("keepfiles").checked })));
  if (!c) return false;
  openClient = name;
  unsaved = false;
  showClients(c);
  return true;
}
$("save").onclick = async () => { say(""); if (await saveClient()) say(`Saved ${openClient}, including its token map${$("keepfiles").checked ? " and files" : ""}.`, true); };
$("keepfiles").onchange = () => { if (openClient) saveClient(); };
$("delete").onclick = async () => {
  if (!confirm(`Delete ${openClient}, its token map and any files kept with it? Old AI answers can no longer be restored.`)) return;
  const gone = openClient;
  openClient = "";
  const c = await api("clients_delete", { name: gone });
  if (c) showClients(c);
};
// Work done for an open client is saved as you go.
const keepUp = async () => { unsaved = true; if (canSave && openClient && openClient === $("client").value.trim()) await saveClient(); };

/* ---------- adding files ---------- */
const KNOWN = new Set($("file").accept.split(",").map(e => e.slice(1)));
const PICTURE = /\.(png|jpe?g|bmp|webp|gif|tiff?)$/i;
async function walk(entry, out) {  // a dropped folder, with everything in it
  if (entry.isFile) return out.push(await new Promise((ok, no) => entry.file(f => ok(Object.assign(f, { path: entry.fullPath.slice(1) })), no)));
  const reader = entry.createReader();
  for (let batch; (batch = await new Promise((ok, no) => reader.readEntries(ok, no))).length;) for (const e of batch) await walk(e, out);
}
async function take(list) {
  say("");
  const good = list.filter(f => KNOWN.has((f.name.split(".").pop() || "").toLowerCase()) || /^image\//.test(f.type) || f.pasted);
  const rows = good.map(f => ({ name: f.path || f.webkitRelativePath || f.name || "picture.png", bytes: f.size, state: "sending", blob: f }));
  const notes = [], skipped = list.length - good.length, fresh = files.length === 0;
  if (skipped) notes.push(`${plural(skipped, "file")} skipped: use Word (.docx), PDF, pictures or text files.`);
  files.push(...rows);
  draw();
  let again = 0;
  const send = rows.slice();
  await Promise.all([0, 1, 2, 3].map(async () => {
    for (let row; (row = send.shift());) {
      try {
        if (!row.blob.size) throw new Error("That file is empty.");
        const out = await backend("add", { name: row.name, data: row.blob });
        if (files.some(f => f !== row && f.file === out.id)) { files.splice(files.indexOf(row), 1); again++; continue; }
        Object.assign(row, { file: out.id, state: "new" });
      } catch (e) { Object.assign(row, { state: "bad", note: e.message }); }
      row.blob = null;
      draw();
      pump();
    }
  }));
  if (again) notes.push(`${plural(again, "file")} already in the list.`);
  if (notes.length) say(notes.join("\n"), true);
  draw();
  if (rows.length && (fresh || rows.length === 1)) { follow = true; show("review"); }
  if (openClient && $("keepfiles").checked) keepUp();
  settle();
}
$("choose").onclick = () => $("file").click();
$("choosefolder").onclick = () => $("folder").click();
$("file").onchange = $("folder").onchange = e => { const list = [...e.target.files]; e.target.value = ""; take(list); };
addEventListener("dragover", e => { e.preventDefault(); document.body.classList.add("over"); });
addEventListener("dragleave", e => { if (!e.relatedTarget) document.body.classList.remove("over"); });
addEventListener("drop", async e => {
  e.preventDefault();
  document.body.classList.remove("over");
  const entries = [...e.dataTransfer.items].map(i => i.webkitGetAsEntry?.()).filter(Boolean), out = [];
  if (!entries.length) return take([...e.dataTransfer.files]);
  for (const entry of entries) await walk(entry, out);
  take(out);
});
addEventListener("paste", e => {
  const list = [...e.clipboardData.files];
  if (list.length && !e.clipboardData.getData("text/plain")) { e.preventDefault(); take(list.map(f => new File([f], `Pasted picture ${++pasted}.png`, { type: f.type }))); }
});
let pasted = 0;
$("scan").onclick = () => {
  const text = $("input").value;
  if (!text.trim()) return say("Paste some text or add a file first.");
  $("input").value = "";
  take([new File([text], `Pasted text ${++pasted}.txt`, { type: "text/plain" })]);
};
$("sample").onclick = async () => {  // made up, so anyone can try the whole round trip
  if (!$("client").value) $("client").value = "Bluepeak Logistics";
  take(await globalThis.webDemo || [new File([`Bluepeak Logistics internal test notes

Tester logged in to BPL-DC01.corp.bluepeaklogistics.com (10.40.1.10) as BLUEPEAK\\dana.whitfield.
Password: Harvest2026!
Dana Whitfield (dana.whitfield@bluepeaklogistics.com, 515-555-0142) confirmed the account is in Domain Admins.
The same host accepts SMB connections from 10.40.7.23 without signing.
`], "made-up example.txt", { type: "text/plain" })]);
};
function forgetFiles() {
  for (const f of files) dropUrls(f);
  files = []; open = null; follow = hide_all = false; total = 0; started = 0; last_run = null; checked.clear();
  draw();
}
const dropUrls = f => { if (f.url) URL.revokeObjectURL(f.url); if (f.safeUrl) URL.revokeObjectURL(f.safeUrl); };
function removeFile(f) {
  dropUrls(f);
  const at = files.indexOf(f);
  files.splice(at, 1);
  if (f.id) api("remove", { ids: [f.id] }); else if (f.file) api("drop", { id: f.file });
  if (open === f) { open = files[at] || files[at - 1] || null; if (tabName !== "start") show(tabName); }
  draw();
}

/* ---------- the queue: one file at a time, the one on screen first ---------- */
let running = 0, lanes = 1, follow = false, total = 0, began = 0;
const pace = { text: 0.25, picture: 2.5 };  // seconds per 10,000 characters and per megapixel, measured as it goes
const cost = f => f.state === "bad" || f.state === "ready" ? 0
  : f.kind === "text" ? 0.05 + pace.text * f.size / 1e4 : f.kind === "picture" ? (f.read ? 0.2 : 0.3 + pace.picture * f.size / 1e6)
  : PICTURE.test(f.name) ? 0.3 + pace.picture : 0.2 + pace.text * Math.min(f.bytes, 4e5) / 1e4;
const needs = f => f.state === "new" || f.state === "waiting";
const working = () => running > 0 || files.some(f => needs(f) || f.state === "busy" || f.state === "sending");
const left = () => {
  const rest = files.map(f => cost(f) * (f.state === "busy" ? 1 - (f.at || 0) : 1));
  return Math.max(0, ...rest, rest.reduce((a, b) => a + b, 0) / lanes);
};

async function pump() {
  const f = open && needs(open) ? open : files.find(needs);
  if (running >= lanes || !f) return;
  if (!running++) { began = performance.now(); started ||= began; }
  f.at = 0;
  const was = f.state;
  f.state = "busy";
  if (follow && open?.state !== "busy" && !watch?.moving) open = f;
  if (open === f && tabName === "review") review();
  draw();
  pump();  // fill the other lanes
  try { await (was === "new" ? unpack(f) : check(f)); }
  catch (e) { if (files.includes(f)) Object.assign(f, { state: "bad", note: e.message }); if (open === f && tabName === "review") review(); }
  running--;
  if (files.some(needs)) return pump();
  if (running) return draw();
  if (await told_late() || files.some(needs)) return pump();
  if (no_questions() && unfinished().length) {  // only now, when everything is known
    running++;
    await finishAll(unfinished());
    running--;
    if (await told_late() || files.some(needs)) return pump();
    if (running) return draw();
  }
  if (follow) { follow = false; const f = files.find(x => pending(x)) || files.find(x => x.state === "ready"); if (f && f !== open) pick(f); if (no_questions() && open?.safe) show("copy"); }
  hide_all = false;
  total = 0;
  settle();
  draw();
}
async function told_late() {  // a later file gave away something an earlier one still shows
  const late = (await api("stale"))?.ids || [], again = files.filter(x => late.includes(x.id) && x.state === "ready" && !x.hand);
  for (const x of again) { x.state = "waiting"; x.safe = null; }
  return again.length;
}
// How long the last batch took. Numbers only, so it is safe to share.
let started = 0, last_run = null;
const checked = new Set();
function settle() {
  if (!started || running || files.some(f => needs(f) || f.state === "sending")) return;
  const seconds = (performance.now() - started) / 1000, mine = [...checked].filter(f => files.includes(f) && f.state === "ready");
  started = 0;
  checked.clear();
  if (!mine.length) return;
  const spots = mine.reduce((n, f) => n + (f.kind === "text" ? f.items.reduce((m, i) => m + (i.look ? 0 : i.count), 0) : f.boxes.filter(b => b.hide || b.drawn).length), 0);
  const pictures = mine.filter(f => f.kind === "picture").length;
  last_run = { time: `${seconds < 10 ? seconds.toFixed(1) : Math.round(seconds)} s`,
               line: [plural(mine.length, "file"), pictures && plural(pictures, "picture"), plural(spots, "sensitive spot") + " found"].filter(Boolean).join(" \u00b7 ") };
  $("stattime").textContent = last_run.time;
  $("statline").textContent = last_run.line;
}
$("share").onclick = () => {
  const c = document.createElement("canvas"), g = c.getContext("2d");
  const color = name => getComputedStyle(document.documentElement).getPropertyValue("--" + name).trim();
  const text = (words, y, size, fill, weight = 400) => { g.fillStyle = color(fill); g.font = `${weight} ${size}px "Segoe UI", system-ui, sans-serif`; g.fillText(words, 600, y, 1100); };
  c.width = 1200; c.height = 630; g.textAlign = "center";
  g.fillStyle = color("bg"); g.fillRect(0, 0, 1200, 630);
  g.fillStyle = color("card"); g.beginPath(); g.roundRect(40, 40, 1120, 550, 32); g.fill();
  g.strokeStyle = color("accent"); g.lineWidth = 4; g.stroke();
  text("REDACTOR", 130, 36, "mute", 700);
  g.shadowColor = color("accent"); g.shadowBlur = 40; text(last_run.time, 340, 210, "accent", 800); g.shadowBlur = 0;
  text(last_run.line, 440, 40, "ink", 600);
  text("Checked on my own computer. No cloud.", 525, 32, "mute");
  c.toBlob(async blob => {
    try { await navigator.clipboard.write([new ClipboardItem({ "image/png": blob })]); say("Speed card copied. It holds numbers only: no file names, no client data.", true); }
    catch { download(blob, "redactor-speed.png"); }
  });
};
setInterval(() => started && draw(), 100);
async function unpack(f) {
  const out = await backend("open", { id: f.file, pages: !!f.pages }, at => { f.at = at * 0.5; draw(); });
  const parts = out.parts.map(p => ({ ...p, file: f.file, state: "waiting", hand: mode() === "hand" || !!f.pages, page: !!f.pages, marks: new Map(), undo: [], redo: [],
                                      pdf: /\.pdf$/i.test(f.name) && p.kind === "text", note: "" }));
  const at = files.indexOf(f);
  if (at < 0) return api("drop", { id: f.file });
  files.splice(at, 1, ...parts);
  if (parts[0] && out.notes.length) parts[0].note = out.notes.join("\n");
  if (open === f) { open = parts[0] || null; if (tabName === "review") review(); }
}
async function check(f) {
  const start = performance.now(), secrets = who(), seen = !!(f.read || f.items);
  if (f.hand && f.kind === "picture") {  // nothing to look for: straight to the editor
    f.boxes ||= [];
    f.state = "ready";
    if (open === f && tabName === "review") review();
    return;
  }
  const out = await backend("scan", { id: f.id, ...secrets }, (at, found) => {
    f.at = at;
    if (open === f && tabName === "review") live(f, at, found);
    draw();
  });
  const spent = (performance.now() - start) / 1000, k = f.kind === "text" ? f.size / 1e4 : f.size / 1e6;
  if (!seen && k > 0.02) pace[f.kind] = 0.5 * pace[f.kind] + 0.5 * Math.min(spent / k, 60);
  f.at = 1;
  if (!files.includes(f)) return;
  checked.add(f);
  if (f.kind === "text") {
    f.items = out.items; f.segments = out.segments; f.built = null;
    for (const item of f.items) item.nodes = [];
    f.items.sort((a, b) => waiting(f, b) - waiting(f, a) || a.look - b.look);
    f.cursor = 0;
  } else {
    const drawn = (f.boxes || []).filter(b => b.drawn);
    for (const b of out.boxes) {
      const mine = f.marks.get(b.box.join());  // what the user did to this box before
      b.style = mine !== undefined ? mine : (decided.has(b.value) ? decided.get(b.value) : b.hide) ? $("style").value : null;
    }
    f.boxes = [...out.boxes, ...drawn];
    f.read = true;
    f.fresh = true;
  }
  f.safe = null;
  f.state = "ready";
  if (open === f && tabName === "review") {  // the show may finish, but nothing waits for it: timers crawl while the window is behind another one
    if (f.kind === "text" && watch?.f === f && !calm) liveDone(f).then(() => { if (watch?.f === f) review(); });
    else review();
  }
}
// Something changed that affects every file, such as the client name. Only the slow part, reading, is never repeated.
let timer = 0;
function recheck(soon) {
  clearTimeout(timer);
  timer = setTimeout(() => {
    for (const f of files) if (f.state === "ready" && !(f.hand && f.kind === "picture")) { f.state = "waiting"; f.safe = null; }
    draw(); pump();
  }, soon ? 900 : 0);
}
$("client").oninput = $("terms").oninput = () => recheck(true);

/* ---------- the list on the right ---------- */
const hidden = (f, item) => f.hand ? f.marks.get(item.value) === true : decided.has(item.value) ? decided.get(item.value) : !item.kept && !item.look;
const waiting = (f, item) => !f.hand && !item.sure && !item.kept && !item.look && !decided.has(item.value);
const pending = f => f.state === "ready" && !f.hand && f.kind === "text" && !f.safe ? f.items.filter(i => waiting(f, i)).length : 0;
const span = s => s < 1.5 ? "a second" : s < 55 ? `${Math.round(s < 12 ? s : s / 5) * (s < 12 ? 1 : 5)} seconds` : plural(Math.round(s / 60), "minute");
function status(f) {
  if (f.state === "bad") return [f.note, "bad"];
  if (f.state === "sending") return ["Adding…", ""];
  if (needs(f)) return ["Waiting", ""];
  if (f.state === "busy") return [f.kind ? `Checking ${Math.round(100 * (f.at || 0))}%` : "Opening…", ""];
  if (f.safe) return ["Safe copy ready", "ok"];
  if (f.covering) return ["Covering…", ""];
  if (f.hand) return ["Redact by hand", ""];
  const found = f.kind === "text" ? f.items.filter(i => !i.look).length : f.boxes.filter(b => b.hide || b.drawn).length, ask = pending(f);
  return [!found ? "Nothing found. Look it over" : ask ? `Ready to check: ${plural(ask, "guess", "guesses")}` : `Ready: ${found} found`, !found || ask ? "ask" : ""];
}
let drawing = 0;
function draw() { drawing ||= requestAnimationFrame(() => { drawing = 0; drawNow(); }); }
function drawNow() {
  const box = $("files"), old = new Map([...box.children].map(n => [n.file, n]));
  const nodes = files.map(f => {
    let row = old.get(f);
    if (!row) {
      row = el("div");
      row.file = f;
      const main = el("button", undefined, "file"), x = el("button", "\u00d7", "x"), bar = el("div", undefined, "bar");
      bar.append(el("i"));
      main.append(el("span", f.name, "name"), el("span", "", "state"), bar);
      main.title = f.name;
      main.onclick = () => { follow = false; say(""); pick(f); };
      x.setAttribute("aria-label", `Remove ${f.name}`);
      x.onclick = () => removeFile(f);
      row.append(main, x);
    }
    const [text, cls] = status(f), state = row.querySelector(".state"), bar = row.querySelector(".bar");
    if (state.textContent !== text) state.textContent = text;
    state.className = "state " + cls;
    bar.hidden = f.state !== "busy";
    bar.firstChild.style.width = 100 * (f.at || 0) + "%";
    row.firstChild.setAttribute("aria-current", f === open);
    return row;
  });
  if (nodes.length !== box.children.length || nodes.some((n, i) => box.children[i] !== n)) box.replaceChildren(...nodes);

  const busy = working(), rest = left(), ready = files.filter(f => f.state === "ready").length;
  $("overall").hidden = !busy;
  if (busy) {
    const past = (performance.now() - began) / 1000 || 0, share = running ? Math.min(0.99, past / (past + rest)) : 0;
    total = Math.max(total, share);  // never runs backwards
    $("overall").firstElementChild.style.width = 100 * total + "%";
    $("eta").textContent = `${ready} of ${files.length} checked, about ${span(rest)} left` + (started ? ` \u00b7 ${((performance.now() - started) / 1000).toFixed(1)} s so far` : "");
    document.title = `${Math.round(100 * total)}% \u00b7 Redactor`;
  } else {
    const ask = files.filter(f => pending(f)).length, done = files.filter(f => f.safe).length;
    $("eta").textContent = !files.length ? "Nothing added yet." : done === files.length ? `All ${plural(done, "safe copy", "safe copies")} ready.`
      : ask ? `${plural(files.length, "file")} checked. ${ask} ${ask === 1 ? "has" : "have"} guesses to look at.` : `${plural(files.length, "file")} ready.`;
    document.title = files.length ? "\u2713 Ready \u00b7 Redactor" : "Redactor";
  }
  $("stat").hidden = busy || !last_run || !files.length;
  $("finish").hidden = !files.length;
  const todo = files.filter(f => f.state === "ready" && !f.safe && !f.hand), guesses = todo.reduce((n, f) => n + pending(f), 0);
  const safe = files.some(f => f.safe);
  $("finishall").parentElement.hidden = !todo.length && !busy;
  $("finishall").disabled = busy ? no_questions() || mode() === "hand" : !todo.length;
  $("finishall").textContent = busy ? (no_questions() ? "Hiding everything as files finish…" : "Hide everything, don't ask")
    : guesses ? `Hide all ${guesses} guesses${files.length > 1 ? " in every file" : ""}` : `Make ${files.length > 1 ? "all safe copies" : "the safe copy"}`;
  $("finishhint").textContent = busy && no_questions() ? "Safe copies appear by themselves." : "Covers every file at once. You can still change anything afterwards.";
  $("copyall").parentElement.hidden = !safe;
  $("copyall").classList.toggle("primary", safe && !todo.length);
  all('[data-tab="review"]')[0].textContent = "2. Review" + (guesses ? ` \u00b7 ${guesses}` : "");
  $("intro").hidden = files.length > 0;
  document.body.classList.toggle("empty", !files.length);
  $("copyall").disabled = !files.some(f => f.kind === "text" && f.safe);
  $("saveall").disabled = !files.some(f => f.safe);
}
setInterval(() => { if (running) draw(); }, 400);
function pick(f) {
  open = f;
  if (needs(f)) pump();
  show(tabName === "copy" && f.safe ? "copy" : "review");
  draw();
}

/* ---------- watching a check live ---------- */
let watch = null;  // {f, at, queue, node}
function live(f, at, found) {
  if (watch?.f !== f) review();
  if (!watch || !found) return;
  if (f.kind === "picture") {
    for (const b of found) { const n = el("div", undefined, "line"); place(n, b, f); $("stage").append(n); }
    $("picstate").textContent = `Reading the picture… ${Math.round(100 * at)}%`;
    return;
  }
  $("progress").textContent = `Checking… ${Math.round(100 * at)}%`;
  let pos = watch.done;
  for (const [s, e, type] of found) if (s >= pos) { watch.queue.push([s, e, type]); pos = e; }
  watch.done = pos;
  watch.until = Math.round(f.text.length * Math.min(1, at / 0.7));
  if (!watch.moving) step();
}
// Shows the real findings in reading order. It never holds the check up: it catches up within a second.
function step() {
  const w = watch;
  if (!w || w.f.kind !== "text") return;
  w.moving = true;
  const now = performance.now(), share = Math.min(1, (now - w.since + 16) / w.time), goal = calm ? w.until : Math.min(w.until, w.pos + Math.ceil((w.until - w.pos) * share) + 6);
  const bits = [];
  while (w.queue.length && w.queue[0][0] <= goal) {
    const [s, e, type] = w.queue.shift();
    if (s < w.pos) continue;
    const mark = el("mark", w.f.text.slice(s, e), "live");
    setTimeout(() => { mark.textContent = type; mark.className = "chip"; }, 260);
    bits.push(document.createTextNode(w.f.text.slice(w.pos, s)), mark);
    w.pos = e;
  }
  if (goal > w.pos) { bits.push(document.createTextNode(w.f.text.slice(w.pos, goal))); w.pos = goal; }
  w.beam.before(...bits);
  w.rest.textContent = w.f.text.slice(w.pos);
  if (w.beam.offsetTop > $("doc").scrollTop + $("doc").clientHeight - 60) $("doc").scrollTop = w.beam.offsetTop - $("doc").clientHeight / 2;
  if (w.pos < w.until) requestAnimationFrame(step); else { w.moving = false; w.arrived?.(); }
}
async function liveDone(f) {
  watch.until = f.text.length;
  if (watch.pos < watch.until) { const end = new Promise(r => { watch.arrived = r; }); if (!watch.moving) step(); await Promise.race([end, wait(1200)]); }
  await wait(300);
}

/* ---------- review ---------- */
function review() {
  const f = open;
  $("nothing").hidden = !!f;
  $("textview").hidden = f?.kind !== "text";
  $("picview").hidden = f?.kind !== "picture";
  if (!f) return;
  for (const t of all(".title")) { t.textContent = f.name; t.title = f.name; }
  for (const h of all(".hand")) h.checked = !!f.hand;
  if (!f.kind) {
    $("nothing").hidden = false;
    $("nothing").textContent = f.state === "bad" ? `${f.name}: ${f.note}` : `Opening ${f.name}…`;
    return;
  }
  if (f.note) { say(f.note, f.state !== "bad"); f.note = f.state === "bad" ? f.note : ""; }
  watch = null;
  if (f.kind === "picture") return reviewPicture(f);
  $("pages").hidden = !f.pdf || files.some(x => x.file === f.file && (x.page || x.pages));
  const ready = f.state === "ready";
  for (const b of all("#textview aside button, #textview aside input, #textview .head button, #textview .head input")) b.disabled = !ready;
  if (!ready) {
    const beam = el("div", undefined, "beam"), rest = el("span", f.text, "todo");
    $("doc").className = "";
    $("doc").replaceChildren(beam, rest);
    $("doc").scrollTop = 0;
    $("list").replaceChildren();
    $("current").replaceChildren();
    $("progress").textContent = f.state === "bad" ? f.note : f.state === "busy" ? "Checking… you can switch to another file meanwhile." : "Waiting for its turn…";
    watch = { f, beam, rest, pos: 0, done: 0, until: 0, queue: [], since: performance.now(), time: 700 };
    return;
  }
  fillText(f);
  refresh();
}
function fillText(f) {
  const byId = new Map(f.items.map(item => [item.id, item]));
  for (const item of f.items) item.nodes = [];
  $("doc").replaceChildren(...f.segments.map(([text, id]) => {
    if (id === null) return document.createTextNode(text);
    const item = byId.get(id), mark = el("mark", text);
    mark.real = text;
    item.nodes.push(mark);
    mark.onclick = () => { if (String(getSelection())) return; const at = listed(f).indexOf(item); if (at >= 0) { f.cursor = at; refresh(); } };
    return mark;
  }));
}
const listed = f => f.items.filter(item => f.hand ? f.marks.has(item.value) || $("second").checked : !item.look || $("second").checked || hidden(f, item));
function refresh() {
  const f = open;
  if (f?.kind !== "text" || f.state !== "ready") return;
  const rows = listed(f), set = new Set(rows), chips = $("chips").checked;
  f.cursor = Math.max(0, Math.min(f.cursor || 0, rows.length - 1));
  const current = rows[f.cursor];
  $("doc").className = chips ? "chips" : "";
  for (const item of f.items) {
    const hide = hidden(f, item), cls = !set.has(item) ? "off" : waiting(f, item) ? "guess" : hide ? "" : item.look || f.hand ? "look" : "kept";
    for (const mark of item.nodes) {
      mark.className = cls + (item === current ? " now" : "");
      const text = chips && (hide || cls === "guess") ? item.type : mark.real;
      if (mark.textContent !== text) mark.textContent = text;
    }
  }
  const ask = pending(f), unusual = f.items.filter(i => i.look && !hidden(f, i)).length, n = f.items.filter(i => hidden(f, i)).length;
  $("progress").textContent = f.hand ? `By hand: ${plural(n, "thing")} hidden. Select text and press H.`
    : ask ? `${plural(ask, "guess", "guesses")} to review`
    : unusual && !$("second").checked ? `All checked. ${plural(unusual, "unusual thing is", "unusual things are")} still visible: turn on Show unusual terms to go through them.`
    : f.items.length ? "All checked. Make the safe copy when ready." : "Nothing found. Read it yourself before sharing.";
  $("unusual").textContent = `(${unusual})`;
  $("lookrow").querySelector("span").firstChild.textContent = f.hand ? "Show suggestions " : "Show unusual terms still visible ";
  $("lookrow").hidden = !unusual && !$("second").checked;
  $("lookall").hidden = f.hand || !$("second").checked || !unusual;
  $("rest").hidden = f.hand || !ask;
  $("restall").hidden = f.hand || files.reduce((n, x) => n + pending(x), 0) <= ask;
  $("current").replaceChildren(...(current ? [el("p", current.value.slice(0, 300), "value"),
    el("small", `${current.type} · ${current.reason} · appears ${current.count}× · ${
      waiting(f, current) ? "will be hidden unless you keep it" : hidden(f, current) ? "hidden" : "visible"}`)] : []));
  $("list").replaceChildren(...rows.slice(0, 1500).map((item, i) => {
    const row = el("button");
    row.append(el("span", item.value, "value"), el("small", waiting(f, item) ? "?" : hidden(f, item) ? "hide" : "visible"));
    row.title = item.value;
    row.setAttribute("aria-current", i === f.cursor);
    row.onclick = () => { f.cursor = i; refresh(); };
    return row;
  }));
  $("build").hidden = ask > 0;  // one main button at a time
  $("yes").classList.toggle("primary", ask > 0);
  $("buildhint").hidden = !ask;
  $("yes").disabled = $("no").disabled = !current;
  history_(f);
  $("doc").querySelector(".now")?.scrollIntoView({ block: "nearest" });
  $("list").querySelector('[aria-current="true"]')?.scrollIntoView({ block: "nearest" });
  draw();
}
// Undo and redo keep whole snapshots: the decisions for a text, the boxes for a picture.
const snap = f => f.kind === "text" ? { decided: new Map(decided), marks: new Map(f.marks) } : { marks: new Map(f.marks), boxes: f.boxes.map(b => ({ ...b })) };
function remember(f) { f.undo.push(snap(f)); f.redo = []; if (f.undo.length > 200) f.undo.shift(); }
function travel(back) {
  const f = open, from = back ? f?.undo : f?.redo;
  if (tabName !== "review" || f?.state !== "ready" || !from.length) return;
  (back ? f.redo : f.undo).push(snap(f));
  const s = from.pop();
  f.marks = s.marks;
  if (f.kind === "text") { decided = s.decided; outdated(null); refresh(); } else { f.boxes = s.boxes; f.chosen = null; stale(f); drawBoxes(); }
}
const history_ = f => { for (const b of all(".undo")) b.disabled = !f.undo.length; for (const b of all(".redo")) b.disabled = !f.redo.length; };
for (const b of all(".undo")) b.onclick = () => travel(true);
for (const b of all(".redo")) b.onclick = () => travel(false);

// Any change to decisions makes finished copies outdated, so they can't be shared by mistake.
const stale = f => { f.safe = null; draw(); };
function outdated(values) { for (const f of files) if (f.kind === "text" && f.safe && !f.hand && (!values || f.items.some(i => values.includes(i.value)))) stale(f); }
function set(f, values, hide) {
  if (f.hand) { for (const v of values) f.marks.set(v, hide); stale(f); }
  else { for (const v of values) decided.set(v, hide); outdated(values); stale(f); }
}
function decide(hide) {
  const f = open, item = f?.state === "ready" && listed(f)[f.cursor];
  if (!item) return;
  remember(f);
  set(f, [item.value], hide);
  const todo = i => waiting(f, i) || $("second").checked && !f.hand && i.look && !decided.has(i.value);
  const after = listed(f), next = after.findIndex((i, n) => n > f.cursor && todo(i));
  f.cursor = next >= 0 ? next : Math.max(after.findIndex(todo), 0);
  refresh();
}
async function hideText(f, values) {
  remember(f);
  set(f, values, true);
  const fresh = values.filter(v => !f.items.some(i => i.value === v));
  if (!fresh.length) return refresh();
  added.push(...fresh);  // look for it in every file from now on
  for (const x of files) if (x !== f && x.state === "ready" && !(x.hand && x.kind === "picture")) { x.state = "waiting"; x.safe = null; }
  f.state = "waiting";
  const top = $("doc").scrollTop;
  await quick(f);
  $("doc").scrollTop = top;
  pump();
}
async function quick(f) {  // check again without the show
  const out = await api("scan", { id: f.id, ...who() });
  if (!out) return;
  Object.assign(f, { items: out.items, segments: out.segments, state: "ready", safe: null });
  f.items.sort((a, b) => waiting(f, b) - waiting(f, a) || a.look - b.look);
  if (open === f && tabName === "review") review();
}
function addSelection() {
  const value = String(getSelection()).trim();
  if (!open?.items) return;
  if (!value) return say("Select some text in the document first.");
  say("");
  getSelection().removeAllRanges();
  hideText(open, [value]);
}
function move(by) { const f = open, n = f?.items && f.state === "ready" ? listed(f).length : 0; if (n) { f.cursor = (f.cursor + by + n) % n; refresh(); } }
$("yes").onclick = () => decide(true);
$("no").onclick = () => decide(false);
$("prev").onclick = () => move(-1);
$("next").onclick = () => move(1);
$("add").onclick = addSelection;
$("chips").onchange = refresh;
$("pages").onclick = () => {  // every page of the PDF as a picture, to mark up and save as a new PDF
  const f = { file: open.file, name: open.name, bytes: 0, state: "new", pages: true };
  files.splice(files.indexOf(open) + 1, 0, f);
  pick(f);
};
$("second").onchange = () => {
  const f = open;
  if ($("second").checked) f.cursor = Math.max(listed(f).findIndex(i => waiting(f, i) || i.look && !decided.has(i.value)), 0);
  refresh();
};
$("rest").onclick = () => { remember(open); set(open, open.items.filter(i => waiting(open, i)).map(i => i.value), true); refresh(); };
$("hidelook").onclick = () => { remember(open); set(open, open.items.filter(i => i.look && !decided.has(i.value)).map(i => i.value), true); refresh(); };
for (const h of all(".hand")) h.onchange = () => {
  const f = open;
  f.hand = h.checked;
  f.undo = []; f.redo = [];
  f.marks = new Map();
  if (f.kind === "picture") for (const b of f.boxes) if (!b.drawn) b.style = !f.hand && b.hide ? $("style").value : null;
  stale(f);
  if (!f.hand && f.kind === "picture" && !f.read) { f.state = "waiting"; pump(); }  // it was added without a check
  review();
};
addEventListener("keydown", e => {
  if (tabName !== "review" || /^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName) && e.target.type !== "checkbox") return;
  const k = e.key.toLowerCase();
  if ((e.ctrlKey || e.metaKey) && (k === "z" || k === "y")) { e.preventDefault(); return travel(k === "z" && !e.shiftKey); }
  if (e.ctrlKey || e.metaKey || e.altKey) return;
  const action = (open?.kind === "picture" ? { l: () => tool("label"), b: () => tool("blur"), k: () => tool("black"), s: () => tool("show"),
                                               delete: () => restyle(null), backspace: () => restyle(null) }
    : { y: () => decide(true), n: () => decide(false), h: addSelection, arrowleft: () => move(-1), arrowright: () => move(1) })[k];
  if (action) { e.preventDefault(); action(); }
});

/* ---------- making safe copies ---------- */
async function finish(f, auto) {
  for (let round = 0; ; round++) {
    let out;
    const items = f.items || [], strict = auto && mode() === "strict";
    if (f.kind === "text") {
      const visible = items.filter(i => !i.look && !hidden(f, i) || f.hand && !hidden(f, i)).map(i => i.value);
      const extra = items.filter(i => i.look && (hidden(f, i) || strict && !decided.has(i.value))).map(i => i.value);
      out = await api("build", { id: f.id, ...who(), visible, extra, by_hand: !!f.hand });
    } else {
      const covers = f.boxes.filter(b => b.style).map(({ box, value, type, style, text }) => ({ box, value: value || null, type: type || "CUSTOM", style, text: text || "" }));
      const visible = f.boxes.filter(b => !b.style && b.value).map(b => b.value);
      out = await api("build", { id: f.id, ...who(), covers, visible, by_hand: !!f.hand });
    }
    if (!out) return false;
    f.leaks = out.leaks;
    if (f.kind === "text" && out.safe !== null) f.safe = out.safe;
    if (f.kind === "picture" && out.png) {
      if (f.safeUrl) URL.revokeObjectURL(f.safeUrl);
      f.safe = fromBase64(out.png, "image/png");
      f.safeUrl = URL.createObjectURL(f.safe);
    }
    draw();
    if (f.safe) { await keepUp(); return true; }
    if (!auto || f.kind === "picture" || round === 3) return false;
    const more = out.leaks.map(l => l.replace(/ \(base64\)$/, ""));  // what the last check still found is hidden too
    for (const v of more) { decided.set(v, true); added.push(v); }
    await quick(f);
  }
}
$("build").onclick = async () => {
  const f = open;
  say("");
  if (await finish(f)) { show("copy"); return; }
  if (f.leaks?.length) say("Not made, because these would still leak:\n" + f.leaks.join("\n"), false,
    ["Hide these too", async () => { say(""); await hideText(f, f.leaks.map(l => l.replace(/ \(base64\)$/, ""))); }]);
};
$("makepic").onclick = async () => {
  const f = open;
  say("");
  $("makepic").disabled = true;
  $("picstate").textContent = "Covering, then reading the result to check it…";
  const ok = await finish(f);
  if (open !== f || tabName !== "review") return;
  if (ok) return show("copy");
  reviewPicture(f);
  if (f.leaks?.length) say("Not made, because this can still be read. Cover it, then try again:\n" + f.leaks.join("\n"));
};
const unfinished = () => files.filter(f => f.state === "ready" && !f.safe && !f.hand);
async function finishAll(list) {  // as many at once as the limits allow. Returns how many couldn't be finished
  let stuck = 0;
  const lane = async () => {
    for (let f; f = list.shift();) {
      f.covering = true;
      draw();
      if (f.kind === "text") for (const i of f.items) if (waiting(f, i)) decided.set(i.value, true);
      if (!await finish(f, true)) stuck++;
      f.covering = false;
    }
  };
  await Promise.all(Array.from({ length: lanes }, lane));
  if (stuck) say(`${plural(stuck, "file")} couldn't be finished. Open ${stuck === 1 ? "it" : "them"} to see why.`);
  return stuck;
}
$("finishall").onclick = async () => {
  say("");
  if (working()) { hide_all = true; return draw(); }  // happens by itself when the checks are done
  const todo = unfinished(), first = todo[0];
  $("finishall").disabled = true;
  const stuck = await finishAll(todo);
  if (await told_late()) { hide_all = true; return pump(); }
  if (tabName === "review") review();
  if (first && !stuck) { if (!open?.safe) open = first; show("copy"); }
  draw();
};
$("restall").onclick = () => $("finishall").click();

$("backreview").onclick = () => show("review");
const fromBase64 = (text, type) => new Blob([Uint8Array.from(atob(text), c => c.charCodeAt(0))], { type });
function showSafe() {
  const f = open;
  $("nosafe").hidden = !!f?.safe;
  $("safetext").hidden = !f?.safe || f.kind !== "text";
  $("safepicture").hidden = !f?.safe || f.kind !== "picture";
  $("copied").textContent = $("piccopied").textContent = "";
  $("safe").replaceChildren();
  if (!f?.safe) return;
  for (const t of all(".title")) t.textContent = f.name;
  if (f.kind === "text") $("safe").append(...(preamble(f.safe) + f.safe).split(/(\[[A-Z][A-Z0-9_]*\])/).map((part, i) => i % 2 ? el("mark", part) : part));
  if (f.kind === "picture") { $("safe-pic").src = f.safeUrl; $("savepdf").hidden = !f.page; }
  if (f.hand && f.leaks?.length) say("Made as you marked it. This can still be read:\n" + f.leaks.slice(0, 12).join("\n"));
}
$("docopy").onclick = async () => {
  try { await navigator.clipboard.writeText($("safe").textContent); $("copied").textContent = "Copied. Paste it into your AI chat."; }
  catch { getSelection().selectAllChildren($("safe")); $("copied").textContent = "Press Ctrl+C to copy the selected text."; }
};
$("copypic").onclick = async () => {
  try { await navigator.clipboard.write([new ClipboardItem({ "image/png": open.safe })]); $("piccopied").textContent = "Copied. Paste it into your AI chat."; }
  catch { $("piccopied").textContent = "Copying isn't available here. Use Save picture."; }
};
function download(blob, name) {
  const a = el("a"), url = URL.createObjectURL(blob);
  a.href = url; a.download = name; a.click();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}
const safeName = f => "safe " + f.name.split("/").pop().replace(/\.[^., ]*(?=$|, )/, "").replace(/[^\w .,()-]/g, "_") + (f.kind === "text" ? ".txt" : ".png");
const safeBlob = f => f.kind === "text" ? new Blob([preamble(f.safe) + f.safe], { type: "text/plain" }) : f.safe;
$("savetext").onclick = $("savepic").onclick = () => download(safeBlob(open), safeName(open));
$("savepdf").onclick = async () => {
  const pages = files.filter(f => f.file === open.file && f.page), rest = pages.filter(f => !f.safe);
  if (rest.length && !confirm(`${plural(rest.length, "page isn't", "pages aren't")} finished and will be left out. Save anyway?`)) return;
  const out = await api("pdf", { ids: pages.filter(f => f.safe).map(f => f.id) });
  if (out) download(fromBase64(out.pdf, "application/pdf"), safeName(open).replace(/, page.*/, ".pdf"));
};
$("copyall").onclick = async () => {
  const done = files.filter(f => f.kind === "text" && f.safe);
  const text = done.map((f, i) => done.length > 1 ? `--- File ${i + 1} ---\n${f.safe}` : f.safe).join("\n\n");
  try { await navigator.clipboard.writeText(preamble(text) + text);  say(`Copied ${plural(done.length, "text")}. Paste into your AI chat.`, true); }
  catch { say("Copying isn't available here."); }
};
$("saveall").onclick = async () => {
  const done = files.filter(f => f.safe), used = new Set();
  const name = f => { let n = safeName(f), i = 2; while (used.has(n.toLowerCase())) n = safeName(f).replace(/(\.\w+)$/, ` ${i++}$1`); used.add(n.toLowerCase()); return n; };
  if (globalThis.showDirectoryPicker) {
    let folder;
    try { folder = await showDirectoryPicker({ mode: "readwrite" }); } catch { return; }
    try {
      for (const f of done) { const w = await (await folder.getFileHandle(name(f), { create: true })).createWritable(); await w.write(safeBlob(f)); await w.close(); }
      return say(`Saved ${plural(done.length, "safe copy", "safe copies")} in ${folder.name}.`, true);
    } catch { return say("That folder can't be written to. Pick another one."); }
  }
  for (const f of done) { download(safeBlob(f), name(f)); await wait(250); }
};

/* ---------- pictures ---------- */
let brush = "label";
function tool(name) { brush = name; for (const b of all("[data-tool]")) b.setAttribute("aria-pressed", b.dataset.tool === name); }
for (const b of all("[data-tool]")) b.onclick = () => tool(b.dataset.tool);
async function reviewPicture(f) {
  const ready = f.state === "ready";
  for (const b of all("#picview button, #picview select, #picview .head input")) b.disabled = !ready;
  watch = ready ? null : { f };
  for (const n of [...$("stage").children]) if (n !== $("pic")) n.remove();
  if (!f.url) {
    $("pic").hidden = true;
    $("picstate").textContent = "Loading the picture…";
    const out = await api("image", { id: f.id });
    if (!out) return;
    f.url = URL.createObjectURL(fromBase64(out.png, "image/png"));
    if (open !== f) return;
  }
  $("pic").hidden = false;
  if ($("pic").src !== f.url) $("pic").src = f.url;
  size();
  if (f.state !== "ready") {
    if (!$("stage").querySelector(".beam")) $("stage").append(el("div", undefined, "beam"));
    $("picstate").textContent = f.state === "bad" ? f.note : f.state === "busy" ? "Reading the picture…" : "Waiting for its turn…";
    return;
  }
  drawBoxes();
}
function size() {
  const z = +$("zoom").value;
  $("stage").classList.toggle("big", z > 0);
  $("pic").style.width = z && open ? open.width * z + "px" : "";
}
$("zoom").onchange = () => { size(); drawBoxes(); };
function place(node, [x0, y0, x1, y1], f) {
  Object.assign(node.style, { left: 100 * x0 / f.width + "%", top: 100 * y0 / f.height + "%", width: 100 * (x1 - x0) / f.width + "%", height: 100 * (y1 - y0) / f.height + "%" });
}
function drawBoxes() {
  const f = open;
  if (f?.kind !== "picture" || f.state !== "ready") return;
  const scale = ($("pic").clientWidth || f.width) / f.width, pop = f.fresh && !calm;
  f.fresh = false;
  $("stage").replaceChildren($("pic"), ...f.boxes.map((box, i) => {
    const b = el("button", undefined, (box.style || "") + (box === f.chosen ? " now" : "") + (pop && box.style ? " pop" : ""));
    if (pop) b.style.animationDelay = Math.min(i * 12, 700) + "ms";
    if (box.style === "label") { b.textContent = box.text || box.type || "HIDDEN"; b.style.fontSize = Math.max(6, Math.min(13, (box.box[3] - box.box[1]) * scale * 0.55)) + "px"; }
    b.title = `${box.value || "Hidden area"} (${box.reason})`;
    b.setAttribute("aria-label", b.title);
    b.setAttribute("aria-pressed", !!box.style);
    place(b, box.box, f);
    b.onclick = () => { if (!moved) { remember(f); f.chosen = box; apply(f, box, brush === "show" || box.style === brush ? null : brush); drawBoxes(); } };
    return b;
  }));
  const n = f.boxes.filter(b => b.style).length;
  $("picstate").textContent = f.hand ? `By hand: ${plural(n, "area")} covered` : `${plural(n, "area")} will be covered`;
  const c = f.chosen && f.boxes.includes(f.chosen) ? f.chosen : null;
  $("boxinfo").replaceChildren();
  if (c?.style) {
    $("boxinfo").append(el("p", c.value || "Area you drew", "value"));
    const row = el("div", undefined, "row");
    for (const [s, t] of [["label", "Label"], ["blur", "Blur"], ["black", "Black"], [null, "Uncover"]]) {
      const b = el("button", t, "small" + (c.style === s ? " primary" : ""));
      b.onclick = () => restyle(s);
      row.append(b);
    }
    $("boxinfo").append(row);
    if (c.style === "label" && !c.value) {
      const input = el("input");
      input.placeholder = "Text on the label, e.g. LOGO";
      input.value = c.text || "";
      input.setAttribute("aria-label", "Text on the label");
      input.onchange = () => { remember(f); c.text = input.value.toUpperCase().replace(/[^A-Z0-9_-]+/g, "_").slice(0, 24); stale(f); drawBoxes(); };
      $("boxinfo").append(input);
    }
  }
  history_(f);
}
function apply(f, box, style) {
  if (box.drawn && !style) f.boxes = f.boxes.filter(b => b !== box);
  else { box.style = style; if (!box.drawn) f.marks.set(box.box.join(), style); }
  stale(f);
}
function restyle(style) { const f = open; if (f?.chosen) { remember(f); apply(f, f.chosen, style); drawBoxes(); } }
$("style").onchange = () => {
  const s = $("style").value;
  savePrefs();
  if (s !== "show") tool(s);
  for (const f of files) if (f.kind === "picture" && f.boxes && !f.hand) { remember(f); for (const b of f.boxes) if (b.style && b.hide) { b.style = s; f.marks.delete(b.box.join()); } stale(f); }
  drawBoxes();
};
$("clearall").onclick = () => { const f = open; remember(f); for (const b of f.boxes) if (!b.drawn) apply(f, b, null); f.boxes = f.boxes.filter(b => !b.drawn); drawBoxes(); };
let from = null, draft = null, moved = false;
const spot = e => {
  const r = $("pic").getBoundingClientRect(), c = v => Math.max(0, Math.min(v, 1));
  return [c((e.clientX - r.left) / r.width) * open.width, c((e.clientY - r.top) / r.height) * open.height];
};
const area = (a, b) => [Math.min(a[0], b[0]), Math.min(a[1], b[1]), Math.max(a[0], b[0]), Math.max(a[1], b[1])].map(Math.round);
$("stage").onpointerdown = e => { if (e.button === 0 && open?.state === "ready") { from = { at: spot(e), x: e.clientX, y: e.clientY, f: open }; moved = false; } };
addEventListener("pointermove", e => {
  if (!from || !moved && Math.hypot(e.clientX - from.x, e.clientY - from.y) < 5) return;
  if (!moved) { moved = true; draft = el("button", undefined, "draft"); $("stage").append(draft); }
  place(draft, area(from.at, spot(e)), from.f);
});
addEventListener("pointerup", e => {
  if (from && moved && from.f === open) {
    const f = open, [x0, y0, x1, y1] = area(from.at, spot(e));
    if (x1 - x0 > 2 && y1 - y0 > 2) {
      remember(f);
      if (brush === "show") {  // uncover everything whose middle is inside
        for (const b of f.boxes.slice()) { const x = (b.box[0] + b.box[2]) / 2, y = (b.box[1] + b.box[3]) / 2; if (b.style && x > x0 && x < x1 && y > y0 && y < y1) apply(f, b, null); }
      } else { f.chosen = { box: [x0, y0, x1, y1], value: null, type: null, reason: "you drew this", style: brush, drawn: true }; f.boxes.push(f.chosen); stale(f); }
    }
    drawBoxes();
    setTimeout(() => { moved = false; });  // after the click event that ends a drag
  }
  from = null;
});

/* ---------- restore ---------- */
$("dorestore").onclick = async () => {
  say("");
  const out = await api("restore", { text: $("reply").value });
  if (!out) return;
  $("real").value = out.text;
  $("copyreal").disabled = !out.text;
  $("realcopied").textContent = "";
  const made_up = out.unknown.filter(t => !out.other.includes(t));
  say([out.other.length && "Not filled in, because the code at the start is missing or from another safe copy. Is this answer from an earlier run or another client? " + out.other.join(" "),
       made_up.length && "Left as they are, because Redactor never made them (the AI invented or changed them): " + made_up.join(" "),
       out.loose.length && "Filled in, but check these, because the AI dropped the brackets or used only part of a name: " + out.loose.join(" ")].filter(Boolean).join("\n\n"));
};
$("copyreal").onclick = async () => {
  const text = $("real").value;
  try {
    const kept_out = (await api("copy", { text }))?.done;  // on Windows the app can keep it out of the clipboard history
    if (!kept_out) await navigator.clipboard.writeText(text);
    $("realcopied").textContent = "Copied, with the real client data in it." + (kept_out ? " It stays out of the Windows clipboard history." : "");
  } catch { $("real").select(); $("realcopied").textContent = "Press Ctrl+C to copy."; }
};
$("mapsave").onclick = async () => {
  say("");
  const out = await api("export", { passphrase: $("mappass").value });
  if (!out) return;
  download(new Blob([out.file]), "token-map.vault");
  unsaved = false;
};
$("mapload").onclick = () => $("mapfile").click();
$("mapfile").onchange = async () => {
  const file = $("mapfile").files[0];
  say("");
  if (file && await api("load", { file: await file.text(), passphrase: $("mappass").value })) {
    decided = new Map(); added = []; unsaved = false;
    recheck();
    say("Token map loaded.", true);
  }
  $("mapfile").value = "";
};
$("wipe").onclick = async () => {
  if ((unsaved || files.length) && !confirm("Forget all files, tokens and decisions? Unsaved tokens can't be restored.")) return;
  if (await api("wipe")) clearPage();
};
function clearPage() {  // nothing of the client may stay behind, not even in the tabs you can't see
  forgetFiles();
  watch = null;
  decided = new Map(); added = []; unsaved = false; pasted = 0; openClient = "";
  for (const id of ["client", "terms", "input", "reply", "real", "pass", "pass2", "mappass", "saved"]) $(id).value = "";
  for (const id of ["doc", "list", "current", "boxinfo", "safe", "realcopied"]) $(id).replaceChildren();
  $("copyreal").disabled = true;
  $("stage").replaceChildren($("pic"));
  for (const id of ["pic", "safe-pic"]) $(id).removeAttribute("src");
  for (const t of all(".title")) { t.textContent = ""; t.title = ""; }
  $("delete").hidden = true;
  say("");
  show("start");
  drawNow();  // a minimised window has no next frame, and would keep showing the file names
}

/* ---------- lock ---------- */
const LOCK_AFTER = 15 * 60 * 1000;
let used = Date.now(), warned = false;
async function idle(active) {
  const quiet = Date.now() - used;
  if ($("autolock").checked && !running && quiet > LOCK_AFTER) {  // checked before counting this as use: the laptop may just have woken up
    used = Infinity;
    warned = false;
    await saving;
    for (const d of all("dialog")) d.close();
    clearPage();
    await api("wipe", { lock: true });
    const c = await api("clients");
    if (c) showClients(c);
    used = Date.now();
    say("Locked after 15 minutes without use. Files and placeholders were cleared.", true);
    const saved = !!c?.exists;
    $("locktext").textContent = saved
      ? "Your files and placeholders were cleared. Your saved clients are safe. Enter their passphrase (the one you made under Client) to get them back."
      : "Your files and placeholders were cleared, and nothing was saved, so add your files again. To keep your work next time, make a passphrase under Client and save the client.";
    $("lockpass").hidden = $("lockunlock").hidden = !saved;
    $("lockclose").textContent = saved ? "Not now" : "OK";
    $("lockerr").textContent = "";
    $("lockbox").showModal();
  } else if ((active || running) && used !== Infinity) {
    used = Date.now();
    if (warned) { warned = false; say(""); }
  } else if ($("autolock").checked && !warned && quiet > LOCK_AFTER - 60000) {
    warned = true;
    say("Locking in 1 minute. Move the mouse to stay.", true);
  }
}
$("lockunlock").onclick = async () => {
  try {
    showClients(await backend("clients_unlock", { passphrase: $("lockpass").value }));
  } catch (e) { $("lockerr").textContent = e.message; return; }
  $("lockpass").value = "";
  $("lockbox").close();
  say("Unlocked. Pick your client under Client to carry on.", true);
  $("saved").focus();
};
$("lockpass").onkeydown = e => { if (e.key === "Enter") $("lockunlock").click(); };
$("lockclose").onclick = () => $("lockbox").close();
$("lockbox").onclose = () => { $("lockpass").value = ""; };

/* ---------- themes ---------- */
const TOKENS = { bg: "Background", card: "Panels", ink: "Text", mute: "Quiet text", line: "Borders", accent: "Buttons", on: "Button text", hide: "Hidden",
  guess: "Check it", keep: "Kept", look: "Unusual", bad: "Warning text", badbg: "Warning box", good: "Success", cover: "Cover labels" };
const palette = (dark, list) => ({ dark, colors: Object.fromEntries(Object.keys(TOKENS).map((k, i) => [k, "#" + list.split(" ")[i]])) });
const THEMES = {
  light: palette(false, "f4f6f9 ffffff 111827 4b5563 cbd5e1 1d4ed8 ffffff ccfbf1 fde68a e2e8f0 e9d5ff b91c1c fee2e2 047857 0f172a"),
  dark: palette(true, "0b0f17 141a24 f1f5f9 94a3b8 2a3446 60a5fa 0b0f17 114e4b 5e420a 2e3a4d 3f2969 fca5a5 451219 4ade80 1e3a5f"),
  neon: palette(true, "07080f 101220 eeffff 93a8c7 2b3052 00f0ff 07080f 06524f 664300 282e4a 58156b ff5c8a 3d0a1e 39ff9c 2b1055"),
  midnight: palette(true, "0b1220 121b2e dbe4f5 93a1bd 25324d 7aa2ff 0a1024 1d4a3a 5e4a12 27324a 233f6e ff9b93 3b1e22 72d8a4 2c3a5e"),
  paper: palette(false, "f6f1e7 fffdf7 2b2620 6b6256 e2d9c8 9a4d1c ffffff cfe6c4 ffe08a ebe5d8 d5e3f5 a52a1e fbe8e2 2f6b35 3a332a"),
  contrast: palette(true, "000000 0a0a0a ffffff d6d6d6 a3a3a3 ffd400 000000 004b5a 6b3a00 383838 5e0066 ff6b6b 3b0000 52ff86 000000"),
};
const NAMES = { system: "Match Windows", light: "Light", dark: "Dark", neon: "Neon", midnight: "Midnight", paper: "Paper", contrast: "High contrast", custom: "Yours" };
let theme = "system", custom = null;
const isTheme = t => !!t && typeof t.dark === "boolean" && !!t.colors && Object.keys(t.colors).length === 15 && Object.keys(TOKENS).every(k => /^#[0-9a-f]{6}$/i.test(t.colors[k]));
const current = () => Object.fromEntries(Object.keys(TOKENS).map(k => [k, getComputedStyle(document.documentElement).getPropertyValue("--" + k).trim()]));
const light = hex => { const [r, g, b] = [1, 3, 5].map(i => parseInt(hex.slice(i, i + 2), 16) / 255).map(v => v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4); return 0.2126 * r + 0.7152 * g + 0.0722 * b; };
const contrast = (a, b) => (Math.max(light(a), light(b)) + 0.05) / (Math.min(light(a), light(b)) + 0.05);
function applyTheme() {
  const t = theme === "custom" ? custom : THEMES[theme], root = document.documentElement;
  for (const k of Object.keys(TOKENS)) t ? root.style.setProperty("--" + k, t.colors[k]) : root.style.removeProperty("--" + k);
  root.style.colorScheme = t ? (t.dark ? "dark" : "light") : "";
  root.dataset.theme = t ? theme : "";
  const c = current();
  $("themewarn").textContent = contrast(c.ink, c.card) < 4.5 || contrast(c.ink, c.hide) < 3 || contrast(c.ink, c.guess) < 3 ? "Some text is hard to read with these colours."
    : contrast("#ffffff", c.cover) < 3 ? "Cover labels are white, so pick a darker cover colour." : "";
  for (const b of $("swatches").children) b.setAttribute("aria-pressed", b.dataset.name === theme);
  for (const i of all("#pickers input")) i.value = c[i.name];
}
function swatches() {
  $("swatches").replaceChildren(...Object.keys(NAMES).filter(n => n !== "custom" || custom).map(name => {
    const b = el("button"), t = name === "custom" ? custom : THEMES[name];
    b.dataset.name = name;
    b.append(el("span", NAMES[name]), ...(t ? ["bg", "accent", "hide", "guess"].map(k => { const dot = el("i"); dot.style.background = t.colors[k]; return dot; }) : []));
    b.onclick = () => { theme = name; applyTheme(); savePrefs(); };
    return b;
  }));
}
function useCustom(t) {
  custom = { dark: t.dark, colors: { ...t.colors } };
  theme = "custom";
  swatches();
  applyTheme();
}
for (const [k, label] of Object.entries(TOKENS)) {
  const row = el("label"), input = el("input");
  input.type = "color";
  input.name = k;
  row.append(input, el("span", label));
  $("pickers").append(row);
  input.oninput = () => { const colors = { ...current(), [k]: input.value }; useCustom({ dark: light(colors.bg) < 0.2, colors }); };
  input.onchange = () => savePrefs();
}
$("themeuse").onclick = () => {
  const raw = $("themejson").value;
  let t;
  try { t = JSON.parse(raw.slice(raw.indexOf("{"), raw.lastIndexOf("}") + 1)); } catch { t = null; }
  if (!isTheme(t)) return ($("themewarn").textContent = "That isn't a theme. It needs dark (true or false) and all 15 colours like #1a2b3c.");
  useCustom(t);
  savePrefs();
};
$("themecopy").onclick = () => { $("themejson").value = JSON.stringify({ dark: light(current().bg) < 0.2, colors: current() }); $("themejson").select(); };
$("themes").onclick = () => { swatches(); applyTheme(); $("themebox").showModal(); };
$("themeclose").onclick = () => $("themebox").close();

for (const type of ["pointermove", "pointerdown", "keydown", "wheel"]) addEventListener(type, () => idle(true), { capture: true, passive: true });
setInterval(idle, 5000);

/* ---------- settings ---------- */
let meter = 0, last = null, sliding = false;
function showLimits(l) {
  lanes = l.lanes;
  const gb = mb => (mb / 1000).toFixed(1) + " GB", files_ = `Up to ${plural(l.lanes, "file")} at the same time.`;
  $("ram").max = Math.max(1, Math.floor(l.total / 1000));
  if (!sliding) { $("ram").value = Math.round(l.ram / 1000); $("cpu").value = l.cpu; $("gpu").value = l.gpu; labels(); }
  const past = last && l.used.clock - last.clock, share = k => past > 0 ? Math.max(0, Math.min(100, Math.round(100 * (l.used[k] - last[k]) / past))) + "%" : "0%";
  $("ramnow").textContent = `Using ${gb(l.used.ram)} now. ${files_}`;
  $("cpunow").textContent = `Using ${share("cpu")} now, of ${l.cores} threads.`;
  $("gpunow").textContent = l.gpu ? `Busy ${share("gpu")} of the time now.` : "Off. Turning it on runs a short test first.";
  last = l.used;
  if (l.note) $("limitnote").textContent = l.note;
}
const labels = () => { $("ramout").value = $("ram").value + " GB"; $("cpuout").value = $("cpu").value + "%"; $("gpuout").value = +$("gpu").value ? $("gpu").value + "%" : "off"; };
for (const id of ["ram", "cpu", "gpu"]) {
  $(id).oninput = () => { sliding = true; labels(); };
  $(id).onchange = async () => {
    $("limitnote").textContent = id === "gpu" && +$("gpu").value ? "Testing the graphics card…" : "";
    const l = await api("limits", { save: { [id]: +$(id).value * (id === "ram" ? 1000 : 1) } });
    $("limitnote").textContent = "";
    sliding = false;
    if (l) { showLimits(l); pump(); }
  };
}
$("limits").onclick = () => {
  $("limitnote").textContent = "";
  $("limitbox").showModal();
  const look = async () => { const l = await api("limits"); if (l) showLimits(l); };
  look();
  meter = setInterval(look, 1000);
};
$("limitbox").onclose = () => clearInterval(meter);
$("limitclose").onclick = () => $("limitbox").close();
const savePrefs = () => api("prefs", { save: { mode: mode(), style: $("style").value, lock: $("autolock").checked ? "on" : "", theme, ...custom && { custom } } });
$("mode").onchange = $("autolock").onchange = savePrefs;
(async () => {
  const p = await api("prefs");
  for (const i of all("#mode input")) if (i.value === p?.mode) i.checked = true;
  $("autolock").checked = !!p?.lock;
  if (isTheme(p?.custom)) custom = p.custom;
  if (p?.theme in NAMES && (p.theme !== "custom" || custom)) theme = p.theme;
  applyTheme();
  if (p?.style) { $("style").value = p.style; tool(p.style); }
  const c = await api("clients");
  if (c) showClients(c);
  const l = await api("limits");  // the website has none: there the browser decides
  $("limits").hidden = !l;
  if (l) showLimits(l);
  draw();
})();
})();
