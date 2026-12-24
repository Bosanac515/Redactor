// The website's connection to the engine. Loads everything, checks it, cuts the page off from the network, then starts a worker.
const ASSETS = [["worker.js", 286596, "a607abf60a72405abf85001ba7b66a54153da273a234c35e3ba809c837adcf72"], ["pyodide.asm.wasm", 3533632, "3a3c87d17d9ef1355bd7f84ddfc9348b0dbb4d33acc3ff01079992482561234f"], ["python_stdlib.zip", 2503616, "edcbf6aa9c73f12f2dfc897954a02758555e27ef8dc5a13f3108fcfa0d30a623"], ["pyodide-lock.json", 124, "ec4b8b54ebdb6e9a2b52d6fb124bfc1622f4b42257281784003c401f23dd656a"], ["ort.wasm", 3798999, "c7c5cae3d83ad05f86531e09c1d63902468c6c2d1896fc99c9583313a6e64bad"], ["app.zip", 17477300, "ede5bba037247da063e363087b458cdd90dd49c7e205fdef17643f1c1c47abdc"], ["find.onnx", 3602567, "2c7610571220d5d852bb317e43178c5acf5259e78f2e5117b49bfa96b3622349"], ["read.onnx", 9301697, "6fdc5500699d1aee86021e0595a6f7ace16f4e0aba3791ca65c66a1d2f986c9b"]];  // [name, size, sha256] of each file, filled in by build.py
globalThis.webBackend = (() => {
  // over plain http the browser withholds what is needed to check the files, and anyone on the way could change them
  if (!isSecureContext) { location.replace(location.href.replace(/^http:/, "https:")); document.documentElement.remove(); throw new Error("Moving to https."); }
  if (window.top !== window.self) { document.documentElement.remove(); throw new Error("Not inside another page."); }
  if (window.opener) window.opener = null;
  const jobs = new Map();
  let worker, count = 0, failed = false;
  const note = (text, bad) => { if (failed) return; failed = !!bad; const n = document.getElementById("notice"); n.hidden = false; n.textContent = text; n.className = bad ? "bad" : ""; };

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
    const got = n => { done += n; note(`Getting ready: ${Math.round(100 * done / total)}% of ${Math.round(total / 1e6)} MB. You can already add files.`); };
    const files = Object.fromEntries(await Promise.all(ASSETS.map(async a => [a[0], await get(a, got)])));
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
