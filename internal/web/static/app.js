// hpanel UI behaviour. Everything works without it; this only adds comfort.
(function () {
  "use strict";
  const $ = (s, el) => (el || document).querySelector(s);
  const $$ = (s, el) => Array.from((el || document).querySelectorAll(s));

  // Shows only the fields that belong to the selected kind (site type,
  // backup destination). The control is a select or radios named "kind".
  function syncKinds(form) {
    const ctl = form.querySelector("input[name=kind]:checked, select[name=kind]");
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
    $$(".tabs a").forEach((a) => {
      if (a.pathname !== location.pathname || !a.hash) return;
      if (a.hash === "#" + cur) a.setAttribute("aria-current", "page");
      else a.removeAttribute("aria-current");
    });
  }

  function setTheme(t) {
    document.documentElement.setAttribute("data-theme", t);
    try { localStorage.setItem("hp-theme", t); } catch (e) {}
  }

  document.addEventListener("DOMContentLoaded", () => {
    $$("form").forEach((f) => {
      if (!f.querySelector("[data-kinds]")) return;
      f.addEventListener("change", (e) => { if (e.target.name === "kind") syncKinds(f); });
      syncKinds(f);
    });

    syncTabs();
    // Only pages with tab panels jump to the top; elsewhere a #link is a
    // normal anchor and must keep its scroll position.
    window.addEventListener("hashchange", () => {
      if (!$$("[data-tab]").length) return;
      syncTabs();
      window.scrollTo({ top: 0 });
    });

    // Dialogs: <button data-open="id"> opens <dialog id>, [data-close] closes.
    $$("[data-open]").forEach((b) => b.addEventListener("click", () => {
      const d = document.getElementById(b.dataset.open);
      if (d && d.showModal) { d.showModal(); const f = $("input:not([type=hidden]):not([type=radio])", d); if (f) f.focus(); }
    }));
    $$("dialog").forEach((d) => {
      d.addEventListener("click", (e) => { if (e.target === d) d.close(); });
      $$("[data-close]", d).forEach((b) => b.addEventListener("click", () => d.close()));
    });
    if (location.hash === "#new") { const d = $("#new-site"); if (d && d.showModal) d.showModal(); }

    // Theme toggle.
    $$("[data-theme-toggle]").forEach((b) => b.addEventListener("click", () => {
      setTheme(document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark");
    }));

    // Mobile navigation drawer.
    const body = document.body;
    $$("[data-nav-toggle]").forEach((b) => b.addEventListener("click", () => {
      const open = !body.classList.contains("nav-open");
      body.classList.toggle("nav-open", open);
      b.setAttribute("aria-expanded", String(open));
    }));
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") body.classList.remove("nav-open");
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
        setTimeout(ask, 2000);
      }).catch(() => setTimeout(ask, 10000));
      setTimeout(ask, 1500);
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

    // Submitting a form disables its buttons, so a slow action (SSL,
    // deploy, backup) is not sent twice.
    document.addEventListener("submit", (e) => {
      if (e.defaultPrevented) return;
      const btn = e.submitter;
      if (btn && btn.tagName === "BUTTON") {
        setTimeout(() => { btn.disabled = true; btn.classList.add("busy"); }, 0);
      }
    });
  });

  // Asks before submitting forms marked data-confirm (deletions).
  document.addEventListener("submit", (e) => {
    const msg = e.target.dataset && e.target.dataset.confirm;
    if (msg && !window.confirm(msg)) e.preventDefault();
  }, true);
})();
