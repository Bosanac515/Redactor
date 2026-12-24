// Runs the engine off the page's main thread. It gets everything it needs handed over and has no network access.
import { loadPyodide } from "pyodide";
import createPyodideModule from "pyodide/pyodide.asm.mjs";
import * as ort from "onnxruntime-web/wasm";
import { scrypt } from "@noble/hashes/scrypt.js";
import { gcm } from "@noble/ciphers/aes.js";

const files = {};  // filled by the first message
self.fetch = async url => {
  const name = String(url).split("/").pop(), data = files[name];
  if (!data) throw new TypeError("No network access");
  return new Response(data, { headers: { "Content-Type": name.endsWith(".wasm") ? "application/wasm" : "application/octet-stream" } });
};
for (const name of ["XMLHttpRequest", "WebSocket", "EventSource", "WebTransport", "importScripts"]) self[name] = undefined;

self.redactorCrypto = {
  derive: (pass, salt) => scrypt(new TextEncoder().encode(pass), salt, { N: 2 ** 17, r: 8, p: 1, dkLen: 32 }),
  encrypt: (key, nonce, data) => gcm(key, nonce).encrypt(data),
  decrypt: (key, nonce, data) => gcm(key, nonce).decrypt(data),
};

let start;
async function load() {
  const python = await loadPyodide({
    indexURL: "https://memory.invalid/", createPyodideModule, stdLibURL: "https://memory.invalid/python_stdlib.zip",
    lockFileContents: files["pyodide-lock.json"] ? new TextDecoder().decode(files["pyodide-lock.json"]) : undefined, checkAPIVersion: false,
  });
  python.unpackArchive(files["app.zip"], "zip", { extractDir: "/app" });
  delete files["app.zip"];
  python.runPython("import sys; sys.path[:0] = ['/app', '/app/lib']");
  start = python.pyimport("bridge").start;
  python.runPython("import engine; engine.model_spans('Warm up.')");
}

const networks = {};
async function network(name) {
  if (!networks[name]) {
    ort.env.wasm.numThreads = 1;  // more need headers that GitHub Pages can't send
    ort.env.wasm.wasmBinary = files["ort.wasm"];
    ort.env.logLevel = "error";
    networks[name] = ort.InferenceSession.create(new Uint8Array(files[name + ".onnx"]), { executionProviders: ["wasm"], graphOptimizationLevel: "all" });
  }
  return networks[name];
}

async function decode(bytes) {
  const picture = await createImageBitmap(new Blob([bytes]));  // follows the rotation stored in photos
  if (picture.width * picture.height > 4e7) throw new Error("too large");
  const canvas = new OffscreenCanvas(picture.width, picture.height), pen = canvas.getContext("2d", { willReadFrequently: true });
  pen.fillStyle = "#fff";  // see-through pixels can hide text: flatten onto white
  pen.fillRect(0, 0, picture.width, picture.height);
  pen.drawImage(picture, 0, 0);
  return pen.getImageData(0, 0, picture.width, picture.height);
}

async function work({ id, action, body, data }) {
  const job = start(action, body, data ? new Uint8Array(data) : null);
  try {
    for (;;) {
      const [kind, a, b, c] = job.step();
      if (kind === "done") return postMessage({ id, done: a });
      if (kind === "at") postMessage({ id, at: a });
      else try {
        if (kind === "run") {
          const out = await (await network(a)).run({ x: new ort.Tensor("float32", c, b) }), parts = [];
          for (const name in out) {
            const t = out[name];
            parts.push(t.type === "int64" ? Int32Array.from(t.data, Number) : t.data, [...t.dims]);
          }
          job.outputs(parts);
        } else {
          const picture = await decode(a);
          job.picture(picture.data, picture.width, picture.height);
        }
      } catch { job.failed(); }
      await new Promise(next => setTimeout(next));  // let other requests in between
    }
  } finally { job.destroy(); }
}

onmessage = async ({ data: message }) => {
  try {
    if (message.files) { Object.assign(files, message.files); await load(); return postMessage({ ready: true }); }
    await work(message);
  } catch (e) {
    // Python's ValueErrors are written for the user. Of anything else only the kind is shown, never the data.
    const text = /ValueError: (.*)\s*$/.exec(e.message || "")?.[1];
    postMessage({ id: message.id, error: text || `Internal error (${e.type || e.name}). Nothing was copied.`, broken: !!message.files });
  }
};
