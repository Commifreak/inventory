// Inventory UI helpers. No inline scripts (CSP).
(function () {
  "use strict";

  // Season's greetings in the header, by the viewer's own date and time zone
  // (nothing is sent): only where Christmas on 24–26 December and New Year on
  // 1 January are both common; other zones and UTC show nothing.
  function greeting(zone, month, day) {
    if (!/^(Europe|America|Australia)\/|^Pacific\/(Auckland|Chatham|Honolulu)$|^Atlantic\/(Azores|Bermuda|Canary|Faroe|Madeira|Reykjavik)$/.test(zone) ||
        /^Europe\/(Astrakhan|Belgrade|Chisinau|Istanbul|Kaliningrad|Kirov|Minsk|Moscow|Podgorica|Samara|Sarajevo|Saratov|Simferopol|Skopje|Tirane|Tiraspol|Ulyanovsk|Volgograd)$/.test(zone)) return null;
    if (month === 12 && day >= 24 && day <= 26) return ["\uD83C\uDF84", "Merry Christmas"];
    if ((month === 12 && day === 31) || (month === 1 && day === 1)) return ["\uD83C\uDF86", "Happy New Year"];
    return null;
  }
  var greet = document.getElementById("greeting");
  if (greet) {
    var now = new Date(), g = null;
    try { g = greeting(Intl.DateTimeFormat().resolvedOptions().timeZone || "", now.getMonth() + 1, now.getDate()); } catch (e) { /* no time zone data */ }
    if (g) {
      var text = document.createElement("span");
      text.className = "greeting-text";
      text.textContent = " " + g[1];
      greet.setAttribute("role", "img");
      greet.setAttribute("aria-label", g[1]);
      greet.append(g[0], text);
      greet.hidden = false;
    }
  }

  document.addEventListener("click", function (e) {
    var btn = e.target.closest("[data-confirm]");
    if (btn && !window.confirm(btn.getAttribute("data-confirm"))) {
      e.preventDefault();
      e.stopPropagation();
      return;
    }
    var copy = e.target.closest("[data-copy]");
    if (copy) {
      var input = copy.parentElement.querySelector("input");
      input.select();
      var done = function () { copy.textContent = "Copied"; setTimeout(function () { copy.textContent = "Copy"; }, 1500); };
      if (navigator.clipboard) { navigator.clipboard.writeText(input.value).then(done, function () { document.execCommand("copy"); done(); }); }
      else { document.execCommand("copy"); done(); }
    }
  }, true);

  document.addEventListener("change", function (e) {
    var t = e.target;
    if (t.hasAttribute("data-autosubmit")) { t.form.submit(); }
    if (t.hasAttribute("data-selectall")) {
      var name = t.getAttribute("data-selectall");
      document.querySelectorAll('input[type=checkbox][name="' + name + '"]').forEach(function (cb) {
        if (cb.closest("tr").style.display !== "none") cb.checked = t.checked;
      });
    }
    if (t.hasAttribute("data-toggle-class")) {
      var target = document.querySelector(t.getAttribute("data-target"));
      if (target) target.classList.toggle(t.getAttribute("data-toggle-class"), t.checked);
    }
  });

  document.addEventListener("input", function (e) {
    var t = e.target;
    if (!t.hasAttribute("data-filter")) return;
    var q = t.value.toLowerCase().trim();
    var table = document.querySelector(t.getAttribute("data-filter"));
    if (!table) return;
    table.querySelectorAll("tbody tr").forEach(function (tr) {
      tr.style.display = !q || tr.textContent.toLowerCase().indexOf(q) >= 0 ? "" : "none";
    });
  });

  // Explanations (.tip with data-tip): hover or focus shows them, a click or
  // tap pins them until the next click elsewhere, Escape or scrolling.
  var box = null, current = null, pinned = false;
  function show(el) {
    if (!box) {
      box = document.createElement("div");
      box.className = "tipbox";
      box.setAttribute("role", "tooltip");
      document.body.appendChild(box);
    }
    if (current && current !== el) current.removeAttribute("aria-expanded");
    current = el;
    el.setAttribute("aria-expanded", "true");
    box.textContent = el.getAttribute("data-tip");
    box.hidden = false;
    var r = el.getBoundingClientRect(), w = box.offsetWidth, h = box.offsetHeight;
    var left = Math.max(8, Math.min(r.left + r.width / 2 - w / 2, window.innerWidth - w - 8));
    var top = r.top - h - 8;
    if (top < 8) top = r.bottom + 8;
    box.style.left = left + "px";
    box.style.top = top + "px";
  }
  function hide() {
    if (box) box.hidden = true;
    if (current) current.removeAttribute("aria-expanded");
    current = null;
    pinned = false;
  }
  document.addEventListener("mouseover", function (e) {
    var el = e.target.closest(".tip");
    if (el && !pinned) show(el);
  });
  document.addEventListener("mouseout", function (e) {
    var el = e.target.closest(".tip");
    if (el && el === current && !pinned && document.activeElement !== el) hide();
  });
  document.addEventListener("focusin", function (e) {
    var el = e.target.closest(".tip");
    if (el && !pinned) show(el);
  });
  document.addEventListener("focusout", function (e) {
    if (e.target === current && !pinned) hide();
  });
  document.addEventListener("click", function (e) {
    var el = e.target.closest(".tip");
    if (!el) { if (current) hide(); return; }
    e.preventDefault();
    if (el === current && pinned) { hide(); return; }
    show(el);
    pinned = true;
  });
  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape") hide();
    else if ((e.key === "Enter" || e.key === " ") && e.target.closest && e.target.closest(".tip")) { e.preventDefault(); e.target.click(); }
  });
  window.addEventListener("scroll", function () { if (current) hide(); }, true);
  window.addEventListener("resize", function () { if (current) hide(); });

  // Account menu (phones): close it on a click elsewhere or Escape.
  document.addEventListener("click", function (e) {
    document.querySelectorAll("details.usermenu[open]").forEach(function (d) {
      if (!d.contains(e.target)) d.removeAttribute("open");
    });
  });
  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape") document.querySelectorAll("details.usermenu[open]").forEach(function (d) { d.removeAttribute("open"); });
  });

  // Tab bars wider than the screen scroll sideways: show the active tab and
  // fade the edge where more tabs are hidden.
  document.querySelectorAll(".tabs, .subnav").forEach(function (bar) {
    var active = bar.querySelector("a.active");
    if (active && bar.scrollWidth > bar.clientWidth) {
      bar.scrollLeft = active.offsetLeft - (bar.clientWidth - active.offsetWidth) / 2;
    }
    var fade = function () {
      bar.classList.toggle("fade-left", bar.scrollLeft > 2);
      bar.classList.toggle("fade-right", bar.scrollLeft + bar.clientWidth < bar.scrollWidth - 2);
    };
    fade();
    bar.addEventListener("scroll", fade, { passive: true });
    window.addEventListener("resize", fade);
  });

  // Install hint: on touch devices, outside the installed app, until dismissed.
  // Chrome/Edge/Samsung offer the install dialog (beforeinstallprompt); iOS
  // has no API, so it gets the Share → Add to Home Screen instructions.
  var hint = document.getElementById("installhint");
  if (hint) {
    var standalone = window.matchMedia("(display-mode: standalone)").matches || window.navigator.standalone === true;
    var dismissed = false;
    try { dismissed = localStorage.getItem("installHintDismissed") === "1"; } catch (e) { /* storage blocked */ }
    if (!standalone && !dismissed && window.matchMedia("(pointer: coarse)").matches) {
      var ios = /iphone|ipad|ipod/i.test(navigator.userAgent) || (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1);
      var deferred = null;
      var mode = function (m) {
        hint.querySelectorAll("[data-install]").forEach(function (el) { el.hidden = el.getAttribute("data-install") !== m; });
        hint.querySelector("[data-install-go]").hidden = m !== "prompt";
        hint.hidden = false;
      };
      mode(ios ? "ios" : "other");
      window.addEventListener("beforeinstallprompt", function (e) {
        e.preventDefault();
        deferred = e;
        mode("prompt");
      });
      window.addEventListener("appinstalled", function () { hint.hidden = true; });
      hint.querySelector("[data-install-go]").addEventListener("click", function () {
        if (!deferred) return;
        deferred.prompt();
        deferred.userChoice.then(function (c) { if (c.outcome === "accepted") hint.hidden = true; });
        deferred = null;
      });
      hint.querySelector("[data-install-dismiss]").addEventListener("click", function () {
        try { localStorage.setItem("installHintDismissed", "1"); } catch (e) { /* storage blocked */ }
        hint.hidden = true;
      });
    }
  }
})();
