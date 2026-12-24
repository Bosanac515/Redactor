// The website's connection to the engine. Loads everything, checks it, cuts the page off from the network, then starts a worker.
const ASSETS = "__ASSETS__";  // [name, size, sha256] of each file, filled in by build.py
globalThis.webBackend = (() => {
  // over plain http the browser withholds what is needed to check the files, and anyone on the way could change them
  if (!isSecureContext) { location.replace(location.href.replace(/^http:/, "https:")); document.documentElement.remove(); throw new Error("Moving to https."); }
  if (window.top !== window.self) { document.documentElement.remove(); throw new Error("Not inside another page."); }
  if (window.opener) window.opener = null;
  const jobs = new Map();
  let worker, count = 0, failed = false;
  const note = (text, bad) => { if (failed) return; failed = !!bad; const n = document.getElementById("notice"); n.hidden = false; if (n.textContent !== text) n.textContent = text; n.className = bad ? "bad" : ""; };

  async function get([name, size, sum], got) {
    const url = `assets/${name}.gz?${sum.slice(0, 12)}`, kept = await caches.open("redactor").catch(() => null);
    let res = await kept?.match(url), fresh = !res;
    if (!res) {
      res = await fetch(url);
      if (!res.ok) throw new Error(`${name} could not be loaded`);
    }
    const parts = [], reader = res.body.getReader();
    for (let r; !(r = await reader.read()).done;) { parts.push(r.value); got(r.value.length); }
    const packed = new Blob(parts), hash = [...new Uint8Array(await crypto.subtle.digest("SHA-256", await packed.arrayBuffer()))].map(b => b.toString(16).padStart(2, "0")).join("");
    if (hash !== sum) { await kept?.delete(url); throw new Error(`${name} was changed or damaged on the way`); }
    if (fresh) kept?.put(url, new Response(packed)).catch(() => {});
    return new Response(packed.stream().pipeThrough(new DecompressionStream("gzip"))).arrayBuffer();
  }

  const ready = (async () => {
    const total = ASSETS.reduce((sum, a) => sum + a[1], 0);
    let done = 0;
    note("Getting ready…");  // now, so the page doesn't jump down when the first file arrives
    const got = n => { done += n; note(`Getting ready: ${Math.round(100 * done / total)}% of ${Math.round(total / 1e6)} MB. You can already add files.`); };
    const load = demo => ASSETS.filter(a => a[0].startsWith("demo_") === demo).map(async a => [a[0], await get(a, got)]);
    // made-up files for the sample button. They come along now, because nothing can be loaded later.
    globalThis.webDemo = Promise.all(load(true)).then(all => all.map(([name, data]) => new File([data], name.slice(5).replaceAll("_", " ")))).catch(() => null);
    const files = Object.fromEntries(await Promise.all(load(false)));
    await globalThis.webDemo;
    // From here on the browser itself refuses every connection this page or its worker tries to make.
    const lock = document.createElement("meta");
    lock.httpEquiv = "Content-Security-Policy";
    lock.content = "connect-src 'none'; img-src blob:; font-src 'none'; frame-src 'none'; object-src 'none'; media-src 'none'";
    document.head.append(lock);
    let open = true;
    try { await fetch("index.html", { cache: "no-store" }); } catch { open = false; }
    if (open) throw new Error("this browser can't cut the page off from the network");
    note("Starting…");
    worker = new Worker(URL.createObjectURL(new Blob([files["worker.js"]], { type: "text/javascript" })), { type: "module" });
    delete files["worker.js"];
    await new Promise((ok, no) => {
      worker.onerror = e => no(new Error(e.message || "the engine could not start"));
      worker.onmessage = ({ data }) => {
        if (data.ready) return ok();
        if (data.broken) return no(new Error(data.error));
        const job = jobs.get(data.id);
        if (data.at) return job.progress?.(...JSON.parse(data.at));
        jobs.delete(data.id);
        "done" in data ? job.ok(JSON.parse(data.done)) : job.no(new Error(data.error));
      };
      worker.postMessage({ files }, Object.values(files));
    });
    note("Ready. Your files stay in this tab: the browser now blocks every connection this page tries to make. You can even go offline.");
  })();
  ready.catch(e => note(`Redactor can't start: ${e.message}. Reload to try again.`, true));

  return async (action, body, progress) => {
    if (action === "prefs") {
      try { if (body.save) localStorage.setItem("redactor", JSON.stringify(body.save)); return JSON.parse(localStorage.getItem("redactor")) || {}; } catch { return {}; }
    }
    if (action === "limits") return null;
    if (action === "clients") return { available: false, exists: false, unlocked: false, names: [] };
    await ready;
    const data = action === "add" ? await body.data.arrayBuffer() : null;
    return new Promise((ok, no) => {
      const id = ++count;
      jobs.set(id, { ok, no, progress });
      worker.postMessage({ id, action, body: JSON.stringify(data ? { name: body.name } : body), data }, data ? [data] : []);
    });
  };
})();
