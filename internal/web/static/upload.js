// Sends large forms with files in parts, because Cloudflare refuses a request
// over 100 MB (parts.go). Used by the panel's pages and by phpMyAdmin, where
// it is loaded as hpanel-upload.js. Small forms are sent as usual.
(function () {
  "use strict";
  const PART = 8 * 1024 * 1024, TRIES = 6;
  const tool = location.pathname.match(/^\/dbadmin\/[^/]+\//);
  const url = tool ? tool[0] + "hpanel-upload-parts" : "/upload-parts";
  const wait = (ms) => new Promise((r) => setTimeout(r, ms));

  // The body the browser would send (multipart/form-data). Files stay on the
  // disk until their part is read.
  function encode(data) {
    const boundary = "----hpanel" + Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, "0")).join("");
    const esc = (s) => s.replace(/\r\n|\r|\n/g, "%0D%0A").replace(/"/g, "%22");
    const out = [];
    for (const [k, v] of data) {
      const head = "--" + boundary + '\r\nContent-Disposition: form-data; name="' + esc(k) + '"';
      if (typeof v === "string") out.push(head + "\r\n\r\n" + v.replace(/\r\n|\r|\n/g, "\r\n") + "\r\n");
      else out.push(head + '; filename="' + esc(v.name) + '"\r\nContent-Type: ' + (v.type || "application/octet-stream") + "\r\n\r\n", v, "\r\n");
    }
    out.push("--" + boundary + "--\r\n");
    return { blob: new Blob(out), type: "multipart/form-data; boundary=" + boundary };
  }

  // One request, tried again when the connection or Cloudflare fails. What
  // the panel itself refuses is final.
  async function send(query, body, headers) {
    for (let n = 1; ; n++) {
      let err;
      try {
        const r = await fetch(url + "?" + new URLSearchParams(query), { method: "POST", body, headers, redirect: "manual", credentials: "same-origin" });
        if (r.type === "opaqueredirect") throw Object.assign(new Error("Sesiunea a expirat, autentifică-te din nou."), { final: true });
        const text = (await r.text()).trim();
        if (r.ok) return text;
        err = new Error(r.status < 500 && text.length < 300 && !text.startsWith("<") ? text : "Serverul a răspuns cu " + r.status + ".");
        err.final = r.status < 500 && r.status !== 408 && r.status !== 429;
      } catch (e) {
        err = e.final ? e : new Error("Conexiunea s-a întrerupt.");
        err.final = e.final;
      }
      if (err.final || n >= TRIES) throw err;
      await wait(Math.min(1000 * 2 ** (n - 1), 15000));
    }
  }

  function status(form) {
    let box = form.querySelector("[data-upload-status]");
    if (!box) {
      box = document.createElement("div");
      box.className = "upload-status";
      box.dataset.uploadStatus = "";
      box.append(document.createElement("progress"), document.createElement("span"));
      box.lastChild.setAttribute("role", "status");
      (form.querySelector(".dialog-body") || form).append(box);
    }
    return (text, done, size) => {
      box.firstChild.hidden = done === undefined;
      if (done !== undefined) { box.firstChild.max = size; box.firstChild.value = done; }
      box.lastChild.textContent = text;
    };
  }

  const leaving = (e) => { e.preventDefault(); };

  async function upload(form, submitter, data) {
    const say = status(form), target = form.getAttribute("target");
    const action = new URL((submitter && submitter.getAttribute("formaction")) || form.getAttribute("action") || location.href, location.href);
    const headers = { "X-HPanel-Parts": "1" };
    if (data.get("csrf")) headers["X-CSRF"] = data.get("csrf");
    const buttons = Array.from(form.elements).filter((b) => (b.type === "submit" || b.type === "file") && !b.disabled);
    buttons.forEach((b) => { b.disabled = true; });
    window.addEventListener("beforeunload", leaving);
    try {
      const { blob, type } = encode(data), mb = (n) => (n / 1048576).toFixed(0);
      say("Se pregătește…", 0, blob.size);
      const id = await send({ size: blob.size, type }, null, headers);
      for (let off = 0; off < blob.size; off += PART) {
        say("Se încarcă: " + mb(off) + " din " + mb(blob.size) + " MB (" + Math.floor(off * 100 / blob.size) + "%)", off, blob.size);
        let part;
        try { part = await blob.slice(off, off + PART).arrayBuffer(); } catch (e) {
          throw new Error("Fișierul nu mai poate fi citit de pe calculator. Alege-l din nou.");
        }
        await send({ id, off }, part, { ...headers, "Content-Type": "application/octet-stream" });
      }
      say("Încărcat. Serverul prelucrează fișierul, nu închide pagina…", blob.size, blob.size);
      action.searchParams.set("hp_body", id);
      const f = document.createElement("form");
      f.method = "post"; f.action = action.href; f.hidden = true;
      if (target) f.target = target;
      document.body.append(f);
      window.removeEventListener("beforeunload", leaving);
      HTMLFormElement.prototype.submit.call(f);
    } catch (e) {
      window.removeEventListener("beforeunload", leaving);
      say("Încărcarea a eșuat: " + e.message);
      // app.js marks the button as busy.
      buttons.forEach((b) => { b.disabled = false; b.classList.remove("busy"); });
    }
  }

  // On window: after the page's own handlers, which may refuse the form.
  window.addEventListener("submit", (e) => {
    const form = e.target;
    if (e.defaultPrevented || !(form instanceof HTMLFormElement) || !form.querySelector("input[type=file]")) return;
    const data = new FormData(form), files = Array.from(data.values()).filter((v) => v instanceof File);
    if (files.reduce((n, f) => n + f.size, 0) <= PART) return;
    if (e.submitter && e.submitter.name) data.append(e.submitter.name, e.submitter.value);
    e.preventDefault();
    upload(form, e.submitter, data);
  });
})();
