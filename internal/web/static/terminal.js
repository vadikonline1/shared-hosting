// Web terminal: xterm.js <-> WebSocket <-> panel <-> hpanel-term (root),
// which runs the shell as the site's own user, shut in the site directory.
(function () {
  "use strict";
  const box = document.getElementById("term");
  if (!box) return;
  const status = document.getElementById("term-status");
  const T = window.Terminal.Terminal || window.Terminal;
  const F = window.FitAddon && (window.FitAddon.FitAddon || window.FitAddon);
  const term = new T({ cursorBlink: true, fontFamily: '"Fira Code", ui-monospace, monospace', fontSize: 14, scrollback: 5000,
    theme: { background: "#0b1220", foreground: "#e2e8f0" } });
  const fit = F ? new F() : null;
  if (fit) term.loadAddon(fit);
  term.open(box);
  if (fit) fit.fit();
  const proto = location.protocol === "https:" ? "wss:" : "ws:";
  const ws = new WebSocket(proto + "//" + location.host + box.dataset.ws);
  ws.binaryType = "arraybuffer";
  const enc = new TextEncoder();
  function send(kind, text) { if (ws.readyState === 1) ws.send(kind + text); }
  function resize() { if (fit) fit.fit(); send("r", term.cols + "," + term.rows); }
  ws.onopen = () => { status.textContent = "conectat"; status.className = "badge on"; resize(); term.focus(); };
  ws.onmessage = (e) => { term.write(typeof e.data === "string" ? e.data : new Uint8Array(e.data)); };
  ws.onclose = (e) => {
    status.textContent = "deconectat"; status.className = "badge";
    term.write("\r\n\x1b[33m[sesiune închisă" + (e.reason ? ": " + e.reason : "") + "]\x1b[0m\r\n");
  };
  term.onData((d) => send("d", d));
  window.addEventListener("resize", resize);
  void enc;
})();
