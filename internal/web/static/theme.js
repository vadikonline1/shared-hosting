// Applies the saved (or the system's) colour theme and the menu's place
// before the page paints.
(function () {
  var t = null;
  try { t = localStorage.getItem("hp-theme"); } catch (e) {}
  if (t !== "dark" && t !== "light") {
    t = window.matchMedia && matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  }
  document.documentElement.setAttribute("data-theme", t);

  // The main menu: data-nav is left, right or top; data-nav-mini is the
  // narrow, icons-only column (a menu at the top has no such form).
  function read(k) { try { return localStorage.getItem(k); } catch (e) { return null; } }
  function write(k, v) { try { localStorage.setItem(k, v); } catch (e) {} }
  var root = document.documentElement;
  var nav = window.hpNav = {
    pos: read("hp-nav"), mini: read("hp-nav-mini") === "1",
    apply: function () {
      if (nav.pos !== "right" && nav.pos !== "top") nav.pos = "left";
      root.setAttribute("data-nav", nav.pos);
      root.toggleAttribute("data-nav-mini", nav.mini && nav.pos !== "top");
    },
    save: function () { write("hp-nav", nav.pos); write("hp-nav-mini", nav.mini ? "1" : "0"); nav.apply(); }
  };
  nav.apply();

  // Some warnings were closed during this login: none paints until app.js has
  // told them from the others.
  try {
    var closed = JSON.parse(read("hp-closed"));
    if (closed && closed.login === root.getAttribute("data-login")) {
      root.setAttribute("data-closing", "");
      window.addEventListener("load", function () { root.removeAttribute("data-closing"); });
    }
  } catch (e) {}
})();
