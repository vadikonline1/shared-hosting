// hpanel UI behaviour. Everything works without it; this only adds comfort.
(function () {
  "use strict";
  const $ = (s, el) => (el || document).querySelector(s);
  const $$ = (s, el) => Array.from((el || document).querySelectorAll(s));

  // Shows only the fields that belong to the selected kind (site type,
  // backup destination, DNS record). The control is a select or radios named
  // "kind", or a select with data-kind.
  function syncKinds(form) {
    const ctl = form.querySelector("input[name=kind]:checked, select[name=kind], select[data-kind]");
    if (!ctl) return;
    $$("[data-kinds]", form).forEach((el) => {
      const on = el.dataset.kinds.split(" ").includes(ctl.value);
      el.hidden = !on;
      // Hidden fields must not block submission with "required".
      $$("input,select,textarea", el).forEach((f) => { f.disabled = !on && f.dataset.keep !== "1"; });
    });
  }

  // Tabs inside one page: links to #panel ids; the hash picks the panel so
  // redirects such as /sites/1#mail land on the right tab.
  function syncTabs() {
    const panels = $$("[data-tab]");
    if (!panels.length) return;
    const ids = panels.map((p) => p.id);
    let cur = location.hash.slice(1);
    if (!ids.includes(cur)) cur = ids[0];
    panels.forEach((p) => { p.hidden = p.id !== cur; });
    $$(".tabs a, .sitenav a").forEach((a) => {
      if (a.pathname !== location.pathname || !a.hash) return;
      if (a.hash === "#" + cur) a.setAttribute("aria-current", "page");
      else a.removeAttribute("aria-current");
    });
  }

  // Names the current section on the closed menu of a site.
  function syncSiteNav() {
    $$(".sitenav").forEach((n) => {
      const a = $("a[aria-current]", n);
      const name = a ? a.textContent.trim() : "";
      $$(".grp", n).forEach((g) => {
        const cur = $(".grp-cur", g), on = !!a && g.contains(a);
        cur.textContent = on ? name : "";
        cur.hidden = !on;
      });
      if (a) $(".sitenav-cur", n).textContent = name;
    });
  }

  // Closes every open drop-down except the one that holds el.
  function closeMenus(el) {
    $$(".grp.open, .sitenav.open").forEach((m) => {
      if (el && m.contains(el)) return;
      m.classList.remove("open");
      $("button[aria-expanded]", m).setAttribute("aria-expanded", "false");
    });
    $$("details.more[open]").forEach((d) => { if (!el || !d.contains(el)) d.open = false; });
  }

  // Warnings closed by the user stay hidden until the next login. This browser
  // keeps a hash of each one's text, with the login they were closed in. A
  // warning whose text changes (a new failure) shows again.
  const loginMark = document.documentElement.dataset.login;
  function closedAlerts() {
    try {
      const c = JSON.parse(localStorage.getItem("hp-closed"));
      if (c && c.login === loginMark && Array.isArray(c.ids)) return c.ids;
    } catch (e) {}
    return [];
  }
  // Names a warning: data-close-id where it is the same on every page, else
  // the page (with its domain, when it has several) and the text.
  function alertID(el) {
    const host = new URLSearchParams(location.search).get("host") || "";
    const t = el.dataset.closeId || location.pathname + "|" + host + "|" + el.textContent.replace(/\s+/g, " ").trim();
    let a = 5381, b = 52711;
    for (let i = 0; i < t.length; i++) {
      a = Math.imul(a, 33) ^ t.charCodeAt(i);
      b = Math.imul(b, 31) ^ t.charCodeAt(i);
    }
    return (a >>> 0).toString(36) + "-" + (b >>> 0).toString(36);
  }
  // Not for progress, warnings in dialogs, nor those marked data-keep: they
  // stand in place of the content or warn about the form next to them.
  function closableAlerts(root) {
    if (!loginMark) return;
    const closed = closedAlerts();
    $$(".alert:not([data-poll]):not([data-keep])", root).forEach((el) => {
      if (el.closest("dialog") || $(".x", el)) return;
      const id = alertID(el);
      if (closed.includes(id)) { el.hidden = true; return; }
      const b = document.createElement("button");
      b.type = "button"; b.className = "x";
      b.title = "Închide până la următoarea logare";
      b.setAttribute("aria-label", b.title);
      b.innerHTML = '<svg class="i i-sm"><use href="/static/icons.svg#x"/></svg>';
      b.addEventListener("click", () => {
        // Read again: another tab may have closed others.
        const ids = closedAlerts().filter((x) => x !== id).concat(id).slice(-200);
        try { localStorage.setItem("hp-closed", JSON.stringify({ login: loginMark, ids })); } catch (e) {}
        el.hidden = true;
      });
      el.append(b);
    });
  }

  function setTheme(t) {
    document.documentElement.setAttribute("data-theme", t);
    try { localStorage.setItem("hp-theme", t); } catch (e) {}
  }

  document.addEventListener("DOMContentLoaded", () => {
    closableAlerts();
    document.documentElement.removeAttribute("data-closing");

    $$("form").forEach((f) => {
      if (!f.querySelector("[data-kinds]")) return;
      f.addEventListener("change", (e) => { if (e.target.name === "kind" || "kind" in e.target.dataset) syncKinds(f); });
      syncKinds(f);
    });

    syncTabs();
    syncSiteNav();
    // Only pages with tab panels jump to the top; elsewhere a #link is a
    // normal anchor and must keep its scroll position.
    window.addEventListener("hashchange", () => {
      if (!$$("[data-tab]").length) return;
      syncTabs();
      syncSiteNav();
      window.scrollTo({ top: 0 });
    });

    // Dialogs: <button data-open="id"> opens <dialog id>, [data-close] closes.
    // Inputs with data-fill="x" get the data-x of the button that opened it,
    // elements with data-fill-text="x" get it as text, and a form with
    // data-fill-action is sent to its data-action.
    $$("[data-open]").forEach((b) => b.addEventListener("click", () => {
      const d = document.getElementById(b.dataset.open);
      if (!d || !d.showModal) return;
      $$("[data-fill]", d).forEach((i) => { i.value = b.dataset[i.dataset.fill] || ""; });
      $$("[data-fill-text]", d).forEach((i) => { i.textContent = b.dataset[i.dataset.fillText] || ""; });
      $$("form[data-fill-action]", d).forEach((f) => { f.action = b.dataset.action; });
      d.showModal();
      const f = $("input:not([type=hidden]):not([type=radio])", d);
      if (!f) return;
      f.focus();
      // A filled in file name: select it without the extension.
      if (f.dataset.fill === "name") { const dot = f.value.lastIndexOf("."); f.setSelectionRange(0, dot > 0 ? dot : f.value.length); }
    }));
    $$("dialog").forEach((d) => {
      d.addEventListener("click", (e) => { if (e.target === d) d.close(); });
      $$("[data-close]", d).forEach((b) => b.addEventListener("click", () => d.close()));
    });
    // One the server asks for (?edit=): open, over the row it is about, and
    // not again on reload once closed.
    $$("dialog[data-show]").forEach((d) => {
      if (!d.showModal || d.closest("[hidden]")) return;
      d.addEventListener("close", () => history.replaceState(null, "", location.pathname + location.hash));
      d.showModal();
      // Once the browser is done with the #link, which scrolls and takes the focus.
      window.addEventListener("load", () => setTimeout(() => {
        const row = $("tr.editing"), f = $("[autofocus]", d);
        if (row) row.scrollIntoView({ block: "center" });
        if (f && d.open) f.focus();
      }));
    });
    if (location.hash === "#new") { const d = $("#new-site"); if (d && d.showModal) d.showModal(); }

    // Checkboxes of a list: "select all", and buttons that need a selection.
    $$("[data-needs-check]").forEach((b) => {
      const id = b.dataset.needsCheck, all = $('[data-check-all="' + id + '"]');
      const boxes = $$('input[type=checkbox][form="' + id + '"]');
      const sync = () => {
        const n = boxes.filter((x) => x.checked).length;
        b.disabled = !n;
        $("[data-check-count]", b).textContent = n ? "(" + n + ")" : "";
        if (all) { all.checked = n === boxes.length; all.indeterminate = n > 0 && n < boxes.length; }
      };
      boxes.forEach((x) => x.addEventListener("change", sync));
      if (all) all.addEventListener("change", () => { // Rows that the filter hides are not picked.
      boxes.forEach((x) => { x.checked = all.checked && !x.closest("[hidden]"); }); sync(); });
      window.addEventListener("pageshow", sync); // the browser may restore them
      sync();
    });

    // Forms with data-checks="id" are sent with what is checked for the form id.
    $$("form[data-checks]").forEach((f) => f.addEventListener("formdata", (e) => {
      $$('input[type=checkbox][form="' + f.dataset.checks + '"]').forEach((x) => { if (x.checked) e.formData.append(x.name, x.value); });
    }));

    // Directory picker: buttons that go up or into a directory and fill the
    // text field before them.
    $$("[data-dirs]").forEach((box) => {
      const input = $("input[name=to]", box.closest("form"));
      let last = 0;
      const load = async (dir) => {
        const turn = ++last;
        let j;
        try {
          const r = await fetch(box.dataset.dirs + "?p=" + encodeURIComponent(dir));
          if (!r.ok) throw new Error();
          j = await r.json();
        } catch { if (turn === last) box.replaceChildren(); return; }
        if (turn !== last) return;
        const go = (label, to, icon) => {
          const b = document.createElement("button");
          b.type = "button"; b.className = "ghost sm";
          b.innerHTML = '<svg><use href="/static/icons.svg#' + icon + '"/></svg>';
          b.append(label);
          b.addEventListener("click", () => { input.value = to === "." ? "" : to; load(to); });
          return b;
        };
        const up = j.dir === "." ? [] : [go("Sus", j.dir.includes("/") ? j.dir.slice(0, j.dir.lastIndexOf("/")) : ".", "arrow-up")];
        box.replaceChildren(...up, ...j.dirs.map((d) => go(d, j.dir === "." ? d : j.dir + "/" + d, "folder")));
      };
      input.addEventListener("change", () => load(input.value));
      $$('[data-open="' + box.closest("dialog").id + '"]').forEach((b) => b.addEventListener("click", () => load(input.value)));
    });

    // Theme toggle.
    $$("[data-theme-toggle]").forEach((b) => b.addEventListener("click", () => {
      setTheme(document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark");
    }));

    // Main menu: a drawer on small screens; on large ones the same button
    // narrows it to icons, and it can sit left, right or at the top.
    const body = document.body, nav = window.hpNav;
    const small = window.matchMedia("(max-width:960px)");
    const menuBtn = $(".menu-btn");
    const syncNav = () => {
      const open = small.matches ? body.classList.contains("nav-open") : !nav.mini;
      const mini = document.documentElement.hasAttribute("data-nav-mini") && !small.matches;
      if (menuBtn) {
        menuBtn.setAttribute("aria-expanded", String(open));
        menuBtn.title = small.matches ? "Meniu" : open ? "Restrânge meniul" : "Extinde meniul";
        menuBtn.setAttribute("aria-label", menuBtn.title);
      }
      $$(".nav a").forEach((a) => { if (mini) a.title = $(".t", a).textContent; else a.removeAttribute("title"); });
      $$("[data-nav-pos]").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.navPos === nav.pos)));
    };
    const setNav = () => { nav.save(); syncNav(); window.dispatchEvent(new Event("resize")); };
    $$("[data-nav-toggle]").forEach((b) => b.addEventListener("click", () => {
      if (small.matches) { body.classList.toggle("nav-open"); syncNav(); } else { nav.mini = !nav.mini; setNav(); }
    }));
    $$("[data-nav-pos]").forEach((b) => b.addEventListener("click", () => { nav.pos = b.dataset.navPos; setNav(); }));
    small.addEventListener("change", () => { body.classList.remove("nav-open"); closeMenus(); syncNav(); });
    syncNav();

    // Drop-down groups of the menus.
    $$(".grp-btn, .sitenav-toggle").forEach((b) => b.addEventListener("click", () => {
      const open = b.parentElement.classList.toggle("open");
      b.setAttribute("aria-expanded", String(open));
    }));
    document.addEventListener("click", (e) => closeMenus(e.target.closest(".sitenav a, .nav a") ? null : e.target));
    document.addEventListener("focusin", (e) => closeMenus(e.target));
    document.addEventListener("keydown", (e) => {
      if (e.key !== "Escape") return;
      const m = $(".grp.open, .sitenav.open, details.more[open]");
      if (m && m.contains(document.activeElement)) $("button, summary", m).focus();
      closeMenus();
      if (body.classList.contains("nav-open")) { body.classList.remove("nav-open"); syncNav(); menuBtn.focus(); }
    });

    // Dismissible alerts.
    $$(".flash .x").forEach((b) => b.addEventListener("click", () => b.closest(".flash").remove()));

    // Client-side filter of a table or list: <input data-filter="#id">.
    $$("[data-filter]").forEach((inp) => {
      const rows = $$(inp.dataset.filter + " [data-row]");
      const empty = $(inp.dataset.filter + " [data-none]");
      inp.addEventListener("input", () => {
        const q = inp.value.trim().toLowerCase();
        let shown = 0;
        rows.forEach((r) => { const on = r.textContent.toLowerCase().includes(q); r.hidden = !on; if (on) shown++; });
        if (empty) empty.hidden = shown > 0;
      });
    });

    // Progress of a background job: <div data-poll="url"><span data-step>.
    $$("[data-poll]").forEach((el) => {
      const ask = () => fetch(el.dataset.poll).then((r) => r.json()).then((j) => {
        if (!j.running) { location.reload(); return; }
        $("[data-step]", el).textContent = j.step;
        const out = $("#poll-output");
        if (out && j.output) { out.textContent = j.output; out.hidden = false; out.scrollTop = out.scrollHeight; }
        setTimeout(ask, 2000);
      }).catch(() => setTimeout(ask, 10000));
      setTimeout(ask, 1500);
    });

    // Live logs: asks for the lines added after those on the page, only while
    // the page is visible and never before the last answer came. Docker's
    // logs (data-slow) cost more, so they are asked for less often.
    $$("[data-live]").forEach((bar) => {
      const badge = $(".badge", bar), btn = $("button", bar), max = +bar.dataset.max;
      let on = true;
      const say = (text, cls) => { if (badge.textContent !== text) badge.textContent = text; badge.className = "badge " + cls; };
      const atEnd = (p) => p.scrollHeight - p.scrollTop - p.clientHeight < 24;
      const draw = (p, lines) => p.append(...lines.map((l) => l + "\n"));
      const split = (t) => (t ? t.split("\n") : []);
      // How many of the new last lines are already shown.
      const shown = (old, now) => {
        for (let k = Math.min(old.length, now.length); k > 0; k--) {
          let i = 0;
          while (i < k && old[old.length - k + i] === now[i]) i++;
          if (i === k) return k;
        }
        return 0;
      };
      const update = (p, j) => {
        if (j.pos === p.dataset.pos) return;
        p.dataset.pos = j.pos;
        const end = atEnd(p);
        let add = split(j.text);
        if (j.reset) {
          const k = shown(Array.from(p.childNodes, (n) => n.data.slice(0, -1)), add);
          if (k) add = add.slice(k); else p.replaceChildren();
        }
        draw(p, add);
        // While older lines are being read nothing moves under the reader,
        // up to a limit.
        const keep = end ? max : max * 10;
        while (p.childNodes.length > keep) p.firstChild.remove();
        if (end) p.scrollTop = p.scrollHeight;
      };
      const logs = $$("[data-log]");
      logs.forEach((p) => {
        const lines = split(p.textContent);
        p.replaceChildren();
        draw(p, lines);
        p.scrollTop = p.scrollHeight;
      });

      const follow = (list, every) => {
        if (!list.length) return () => {};
        let timer = 0, busy = false, fails = 0;
        const ask = async () => {
          clearTimeout(timer);
          if (busy || !on || document.hidden) return;
          busy = true;
          try {
            const q = new URLSearchParams(list.map((p) => [p.dataset.log, p.dataset.pos]));
            const r = await fetch(bar.dataset.live + "&" + q, { redirect: "manual", signal: AbortSignal.timeout(30000) });
            // Logged out, or the address must be confirmed again.
            if (r.type === "opaqueredirect" || r.status === 401 || r.status === 403 || r.status === 404) {
              on = false;
              say("Oprit: reîncarcă pagina", "warn");
              btn.hidden = true;
              return;
            }
            if (!r.ok) throw new Error(r.status);
            const j = await r.json();
            if (!on) return;
            list.forEach((p) => {
              const l = j[p.dataset.log];
              if (!l) return;
              update(p, l);
              if (!l.size) return;
              const card = p.closest(".card"), size = $("[data-size]", card), get = $("a[hidden]", card);
              if (size) size.textContent = ", " + l.size;
              if (get) get.hidden = false;
            });
            fails = 0;
            say("Live", "on");
          } catch (e) {
            fails++;
            if (on) say("Fără legătură, reîncerc", "warn");
          } finally {
            busy = false;
            if (on) timer = setTimeout(ask, Math.min(every * 2 ** fails, 30000));
          }
        };
        timer = setTimeout(ask, every);
        return ask;
      };
      const asks = [
        follow(logs.filter((p) => !("slow" in p.dataset)), 2000),
        follow(logs.filter((p) => "slow" in p.dataset), 5000),
      ];
      const resume = () => asks.forEach((ask) => ask());
      document.addEventListener("visibilitychange", resume);
      btn.addEventListener("click", () => {
        on = !on;
        say(on ? "Live" : "Oprit", on ? "on" : "");
        $("span", btn).textContent = on ? "Oprește" : "Pornește";
        $("use", btn).setAttribute("href", "/static/icons.svg#" + (on ? "stop" : "play"));
        if (on) resume();
      });
      bar.hidden = false;
    });

    // A part of another page that is slow to build:
    // <div data-load="/page" data-part="#id">. The link inside stays if it fails.
    $$("[data-load]").forEach((el) => {
      const wait = $("[data-wait]", el);
      if (wait) wait.hidden = false;
      fetch(el.dataset.load, { redirect: "error" }).then((r) => {
        if (!r.ok) throw new Error(r.status);
        return r.text();
      }).then((t) => {
        const part = new DOMParser().parseFromString(t, "text/html").querySelector(el.dataset.part);
        if (!part) throw new Error("no part");
        el.replaceChildren(document.adoptNode(part));
        closableAlerts(el);
      }).catch(() => { if (wait) wait.hidden = true; });
    });

    // Git form: fields per source, and the archives of the newest release.
    $$(".git-form").forEach((form) => {
      const mode = form.elements.mode, pick = form.elements.variant, say = $("[data-found]", form), find = $("[data-find]", form);
      const show = () => $$("[data-mode]", form).forEach((el) => { el.hidden = el.dataset.mode !== mode.value; });

      // What is typed but not saved stays in this tab (never the token), so a
      // refused save or a reload loses nothing.
      const key = "hp-git:" + form.getAttribute("action"), names = ["url", "mode", "branch", "variant", "target", "keep", "interval"];
      const read = () => Object.fromEntries(names.map((n) => [n, form.elements[n].value]));
      const store = (v) => { try { v ? sessionStorage.setItem(key, JSON.stringify(v)) : sessionStorage.removeItem(key); } catch (e) {} };
      const saved = JSON.stringify(read()), deploy = $("[data-git-deploy]", form.closest("section"));
      const mark = () => {
        const v = read(), dirty = JSON.stringify(v) !== saved;
        store(dirty ? v : null);
        $("[data-dirty]", form).hidden = $("[data-undo]", form).hidden = !dirty;
        if (deploy) deploy.disabled = dirty;
      };
      let draft = null;
      try { draft = JSON.parse(sessionStorage.getItem(key)); } catch (e) {}
      if (draft && !(draft.sent && $(".flash.ok"))) { // sent and accepted: saved
        names.forEach((n) => {
          const el = form.elements[n], was = el.value;
          if (typeof draft[n] !== "string") return;
          if (n === "variant" && draft[n] && !Array.from(el.options).some((o) => o.value === draft[n])) el.add(new Option(draft[n], draft[n]));
          el.value = draft[n];
          if (el.tagName === "SELECT" && el.selectedIndex < 0) el.value = was; // no longer offered
        });
      }
      mark();
      form.addEventListener("input", mark);
      form.addEventListener("change", mark);
      form.addEventListener("submit", () => store({ ...read(), sent: true }));
      $("[data-undo]", form).addEventListener("click", () => { store(null); location.reload(); });
      mode.addEventListener("change", () => { show(); if (mode.value === "release" && form.elements.url.value) find.click(); });
      show();
      const search = async (choose) => {
        find.disabled = true;
        say.textContent = "Se caută…";
        try {
          const r = await fetch(form.dataset.variants, { method: "POST", body: new URLSearchParams(new FormData(form)), redirect: "error" });
          if (!r.ok) throw new Error();
          const j = await r.json(), list = j.variants || [], was = pick.value;
          if (j.error) { say.textContent = j.error; return; }
          if (!list.length) { say.textContent = "Release-urile nu au arhive atașate: se ia codul sursă."; return; }
          const all = list.map((v) => new Option(v.name + " (" + v.from + ")", v.name));
          if (was && !list.some((v) => v.name === was)) all.push(new Option(was, was));
          pick.replaceChildren(pick.options[0], ...all);
          pick.value = was;
          if (choose && !was && list.length === 1) pick.value = list[0].name;
          mark();
          say.textContent = "Găsite: " + list.map((v) => v.name).join(", ") + (choose && list.length === 1 && !was ? ". Am ales-o; salvează." : ". Alege una și salvează.");
        } catch { say.textContent = "Lista nu a putut fi citită. Încearcă din nou."; } finally { find.disabled = false; }
      };
      find.addEventListener("click", () => { if (form.elements.url.reportValidity()) search(true); });
      // A release saved without an archive: show what there is to choose, once
      // the form is on the screen.
      if (mode.value === "release" && !pick.value && form.elements.url.value) {
        const seen = new IntersectionObserver((es) => {
          if (es.some((e) => e.isIntersecting)) { seen.disconnect(); search(false); }
        });
        seen.observe(find);
      }
    });

    // Copy buttons: <button data-copy="text"><span>label</span></button>.
    $$("[data-copy]").forEach((b) => b.addEventListener("click", () => {
      if (!navigator.clipboard) return;
      navigator.clipboard.writeText(b.dataset.copy).then(() => {
        const label = $("span", b);
        if (!label || b.classList.contains("copied")) return;
        const t = label.textContent;
        label.textContent = "Copiat";
        b.classList.add("copied");
        setTimeout(() => { label.textContent = t; b.classList.remove("copied"); }, 1500);
      });
    }));

    // Generated passwords, in the format of genPassword in mail.go:
    // <button data-newpass="id of the field">, <button data-copyfrom="id">.
    const newPassword = () => {
      const chars = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
      let out = "";
      while (out.length < 16) {
        crypto.getRandomValues(new Uint8Array(32)).forEach((b) => {
          if (b < chars.length * 4 && out.length < 16) out += chars[b % chars.length];
        });
      }
      return out.match(/.{4}/g).join("-");
    };
    $$("[data-newpass]").forEach((b) => b.addEventListener("click", () => {
      document.getElementById(b.dataset.newpass).value = newPassword();
    }));
    $$("[data-copyfrom]").forEach((b) => b.addEventListener("click", () => {
      const f = document.getElementById(b.dataset.copyfrom);
      f.select();
      if (navigator.clipboard) navigator.clipboard.writeText(f.value).then(() => {
        b.classList.add("copied");
        setTimeout(() => b.classList.remove("copied"), 1500);
      }, () => {});
    }));

    // Submitting a form disables its buttons, so a slow action (SSL,
    // deploy, backup) is not sent twice.
    document.addEventListener("submit", (e) => {
      // With the answer in another tab, this page stays as it is.
      if (e.defaultPrevented || e.target.target === "_blank") return;
      const btn = e.submitter;
      if (btn && btn.tagName === "BUTTON") {
        setTimeout(() => { btn.disabled = true; btn.classList.add("busy"); }, 0);
      }
    });
  });

  // Asks before submitting forms, or with buttons, marked data-confirm
  // (deletions).
  document.addEventListener("submit", (e) => {
    let msg = (e.submitter && e.submitter.dataset.confirm) || (e.target.dataset && e.target.dataset.confirm);
    const count = e.submitter && e.submitter.querySelector("[data-check-count]");
    if (msg && count) msg = msg.replace("{n}", count.textContent); // "(3)"
    if (msg && !window.confirm(msg)) e.preventDefault();
  }, true);
})();
