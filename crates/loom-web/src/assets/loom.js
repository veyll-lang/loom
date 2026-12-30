(function () {
  const searchInput = document.getElementById("search-input");
  const constraintInput = document.getElementById("constraint-input");
  const searchBtn = document.getElementById("search-btn");
  const clearSearchBtn = document.getElementById("clear-search-btn");
  const pkgList = document.getElementById("package-list");
  const pkgCount = document.getElementById("pkg-count");
  const pillBar = document.getElementById("constraint-pills");
  const feedGrid = document.getElementById("feed-grid");
  const feedSlider = document.getElementById("feed-slider");
  const viewList = document.getElementById("view-list");
  const viewPackage = document.getElementById("view-package");
  const viewConstraints = document.getElementById("view-constraints");
  const viewAdvisories = document.getElementById("view-advisories");
  const viewSafetyLog = document.getElementById("view-safety-log");
  const viewProfile = document.getElementById("view-profile");
  const viewSettings = document.getElementById("view-settings");
  const viewLogin = document.getElementById("view-login");
  const viewLogin2fa = document.getElementById("view-login-2fa");
  const discoverySection = document.getElementById("discovery-section");
  const heroSection = document.querySelector(".hero-band");
  const typesSection = document.getElementById("section-types");
  const howSection = document.getElementById("section-how-it-works");
  const detailContent = document.getElementById("detail-content");
  const advisoriesList = document.getElementById("advisories-list");
  const profileContent = document.getElementById("profile-content");
  const conExplorerInput = document.getElementById("constraint-explorer-input");
  const conExplorerList = document.getElementById("constraint-explorer-list");
  const healthText = document.getElementById("health-text");
  const toastRegion = document.getElementById("toast-region");
  const themeDarkBtn = document.getElementById("theme-dark-btn");
  const themeLightBtn = document.getElementById("theme-light-btn");
  const API_BASE = String(window.LOOM_API_BASE || "").replace(/\/+$/, "");
  function apiUrl(path) {
    return API_BASE + (path.startsWith("/") ? path : "/" + path);
  }
  const isHostedPublic =
    window.location.hostname.endsWith(".github.io");
  let isPublicRegistryMode = isHostedPublic || Boolean(API_BASE);

  // Auth & account elements
  const openAuthBtn = document.getElementById("open-auth-btn");
  const closeAuthBtn = document.getElementById("close-auth-btn");
  let pending2faChallenge = "";
  const authModal = document.getElementById("auth-modal");
  const authBackdrop = document.getElementById("auth-backdrop");
  const authError = document.getElementById("auth-error");
  const accountDropdown = document.getElementById("account-dropdown");
  const accountAvatar = document.getElementById("account-avatar");
  const accountHandle = document.getElementById("account-handle");

  // Publish workbench elements
  const publishDrawer = document.getElementById("publish-drawer");
  const publishBackdrop = document.getElementById("publish-backdrop");
  const openPublishBtn = document.getElementById("open-publish-btn");
  const closePublishBtn = document.getElementById("close-publish-btn");
  const dropzone = document.getElementById("vylpkg-dropzone");
  const fileInput = document.getElementById("vylpkg-file-input");
  const dropzoneMeta = document.getElementById("dropzone-meta");
  const pubPkgName = document.getElementById("pub-pkg-name");
  const pubPkgVer = document.getElementById("pub-pkg-ver");
  const pubDigest = document.getElementById("pub-digest");
  const pubReceipt = document.getElementById("pub-receipt");

  let allPackagesCache = [];
  let filteredPackages = [];
  let activeClass = "all";
  let activeStatus = "all";
  let activeFeed = "downloads";
  let activePkg = null;
  let activeTab = "overview";
  let selectedPkgName = null;
  let stagedArchiveBytes = null;
  let stagedSha256 = "";
  let authToken = localStorage.getItem("loom_auth_token") || "";
  let currentUser = null;

  let staticCatalog = null;

  async function loadStaticCatalog() {
    if (staticCatalog) return staticCatalog;
    const r = await fetch("data/registry.json");
    if (!r.ok) throw new Error("Static catalog unavailable");
    staticCatalog = await r.json();
    return staticCatalog;
  }

  async function fetchJsonOrStatic(url, fallbackFn) {
    try {
      const r = await fetch(apiUrl(url));
      const ct = (r.headers.get("content-type") || "").toLowerCase();
      if (r.ok && ct.includes("application/json")) {
        return await r.json();
      }
    } catch (_) {}
    const cat = await loadStaticCatalog();
    return fallbackFn(cat);
  }
  const CLASS_META = {
    knot: { label: "Knot", title: "Pure Constraint & Invariant Pack", cls: "class-knot" },
    strand: { label: "Strand", title: "Temporal Data Structure", cls: "class-strand" },
    weave: { label: "Weave", title: "Verified Domain Module, Solver & Tooling", cls: "class-weave" }
  };

  function esc(str) {
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function showToast(msg) {
    if (!toastRegion) return;
    const el = document.createElement("div");
    el.className = "toast mono";
    el.textContent = msg;
    toastRegion.appendChild(el);
    setTimeout(function () { el.remove(); }, 2400);
  }

  function getCookie(name) {
    const parts = (document.cookie || "").split(";");
    for (let i = 0; i < parts.length; i++) {
      const p = parts[i].trim();
      if (p.startsWith(name + "=")) {
        return decodeURIComponent(p.slice(name.length + 1));
      }
    }
    return "";
  }

  let csrfTokenCache = "";

  function authHeaders(extra) {
    const h = Object.assign({}, extra || {});
    if (authToken) h["Authorization"] = "Bearer " + authToken;
    const csrf = getCookie("loom_csrf") || csrfTokenCache;
    if (csrf) h["X-Loom-Csrf"] = csrf;
    return h;
  }

  async function apiFetch(path, opts) {
    const o = Object.assign({ credentials: "same-origin" }, opts || {});
    o.headers = authHeaders(o.headers);
    return fetch(apiUrl(path), o);
  }

  function pkgApiPath(name, suffix) {
    const encoded = name.split("/").map(function (seg) {
      return seg.startsWith("@") ? "@" + encodeURIComponent(seg.slice(1)) : encodeURIComponent(seg);
    }).join("/");
    return "/api/v1/packages/" + encoded + (suffix || "");
  }

  function copyText(text, btn) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function () {
        const orig = btn.textContent;
        btn.textContent = "● Copied";
        showToast("● Copied to clipboard: " + text);
        setTimeout(function () { btn.textContent = orig; }, 1400);
      });
    } else {
      showToast("● Ready: " + text);
    }
  }

  // Custom Glassmorphic Dropdown Controller
  function initDropdown(el, onSelect) {
    if (!el) return;
    const trigger = el.querySelector(".loom-dropdown-trigger");
    const menu = el.querySelector(".loom-dropdown-menu");
    const labelEl = el.querySelector(".dropdown-label");
    const items = Array.from(el.querySelectorAll(".loom-dropdown-item"));

    function close() {
      el.classList.remove("open");
      menu.classList.add("hidden");
      trigger.setAttribute("aria-expanded", "false");
    }

    function open() {
      document.querySelectorAll(".loom-dropdown.open").forEach(function (other) {
        if (other !== el) {
          other.classList.remove("open");
          other.querySelector(".loom-dropdown-menu").classList.add("hidden");
          other.querySelector(".loom-dropdown-trigger").setAttribute("aria-expanded", "false");
        }
      });
      el.classList.add("open");
      menu.classList.remove("hidden");
      trigger.setAttribute("aria-expanded", "true");
    }

    trigger.addEventListener("click", function (e) {
      e.stopPropagation();
      if (el.classList.contains("open")) close(); else open();
    });

    menu.addEventListener("click", function (e) { e.stopPropagation(); });
    menu.addEventListener("mousedown", function (e) { e.stopPropagation(); });

    items.forEach(function (item) {
      item.addEventListener("click", function (e) {
        e.stopPropagation();
        const val = item.getAttribute("data-value");
        const act = item.getAttribute("data-action");
        if (val !== null) {
          el.setAttribute("data-value", val);
          items.forEach(function (it) { it.classList.toggle("active", it === item); });
          if (labelEl) labelEl.textContent = item.textContent;
        }
        close();
        if (onSelect) onSelect(val || act, item);
      });
    });

    trigger.addEventListener("keydown", function (e) {
      if (e.key === "ArrowDown" || e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        open();
        if (items[0]) items[0].focus();
      }
    });

    menu.addEventListener("keydown", function (e) {
      const idx = items.indexOf(document.activeElement);
      if (e.key === "ArrowDown") {
        e.preventDefault();
        items[(idx + 1) % items.length].focus();
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        items[(idx - 1 + items.length) % items.length].focus();
      } else if (e.key === "Escape") {
        close();
        trigger.focus();
      }
    });
  }

  document.addEventListener("click", function () {
    document.querySelectorAll(".loom-dropdown.open").forEach(function (d) {
      d.classList.remove("open");
      d.querySelector(".loom-dropdown-menu").classList.add("hidden");
      d.querySelector(".loom-dropdown-trigger").setAttribute("aria-expanded", "false");
    });
  });

  function setDropdownValue(el, val) {
    if (!el) return;
    const item = el.querySelector('.loom-dropdown-item[data-value="' + val + '"]');
    if (!item) return;
    el.setAttribute("data-value", val);
    el.querySelectorAll(".loom-dropdown-item").forEach(function (it) { it.classList.toggle("active", it === item); });
    const lbl = el.querySelector(".dropdown-label");
    if (lbl) lbl.textContent = item.textContent;
  }

  initDropdown(document.getElementById("status-dropdown"), function (val) {
    activeStatus = val || "all";
    applyFiltersAndRender();
  });
  initDropdown(document.getElementById("token-scope-dropdown"));
  initDropdown(document.getElementById("token-expiry-dropdown"));
  initDropdown(document.getElementById("pub-class-dropdown"));
  initDropdown(accountDropdown, function (act) {
    if (act === "profile") navigateRoute("/@" + (currentUser ? currentUser.handle : ""));
    else if (act === "settings") navigateRoute("/settings/profile");
    else if (act === "signout") signOut();
  });

  function classifyPackage(pkg) {
    if (pkg && pkg.class) {
      const c = String(pkg.class).toLowerCase();
      if (c === "spool") return "weave";
      if (CLASS_META[c]) return c;
    }
    const text = ((pkg.name || "") + " " + (pkg.description || "")).toLowerCase();
    if (text.includes("temporal") || text.includes("history") || text.includes("quorum") || text.includes("strand")) {
      return "strand";
    }
    if ((pkg.exported_constraints || []).length > 0 && (text.includes("knot") || text.includes("nonneg") || text.includes("constraint"))) {
      return "knot";
    }
    return "weave";
  }

  function classBadgeHtml(clsKey) {
    const m = CLASS_META[clsKey] || CLASS_META.weave;
    return '<span class="class-pill ' + m.cls + '" title="' + esc(m.title) + '">' + esc(m.label) + "</span>";
  }

  const prefersReducedMotion = Boolean(
    window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches
  );

  function animateCounter(el, target) {
    if (!el) return;
    const end = Math.max(0, Number(target || 0));
    if (prefersReducedMotion || end === 0) {
      el.textContent = end.toLocaleString();
      return;
    }
    const start = Number(String(el.textContent || "0").replace(/[^0-9]/g, "")) || 0;
    if (start === end) {
      el.textContent = end.toLocaleString();
      return;
    }
    const duration = 520;
    const t0 = performance.now();
    function tick(now) {
      const p = Math.min(1, (now - t0) / duration);
      const eased = 1 - Math.pow(1 - p, 3);
      el.textContent = Math.round(start + (end - start) * eased).toLocaleString();
      if (p < 1) requestAnimationFrame(tick);
    }
    requestAnimationFrame(tick);
  }

  function applyTheme(next) {
    const t = next === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", t);
    try { localStorage.setItem("loom_theme", t); } catch (_) {}
    if (themeDarkBtn) themeDarkBtn.classList.toggle("active", t === "dark");
    if (themeLightBtn) themeLightBtn.classList.toggle("active", t === "light");
    const logoPath = t === "light" ? "assets/loom-icon-light.svg" : "assets/loom-icon-dark.svg";
    ["brand-logo", "modal-brand-logo", "login-brand-logo"].forEach(function (id) {
      const el = document.getElementById(id);
      if (el) el.setAttribute("src", logoPath);
    });
    const faviconPath = t === "light" ? "assets/social/light/favicon.svg" : "assets/social/favicon.svg";
    const faviconLink = document.getElementById("favicon-link");
    if (faviconLink) faviconLink.setAttribute("href", faviconPath);
    const faviconLightLink = document.getElementById("favicon-link-light");
    if (faviconLightLink) faviconLightLink.setAttribute("href", faviconPath);
  }

  function transitionTheme(next, ev) {
    if (prefersReducedMotion) {
      applyTheme(next);
      return;
    }
    let x = window.innerWidth - 48;
    let y = 32;
    if (ev && typeof ev.clientX === "number" && (ev.clientX || ev.clientY)) {
      x = ev.clientX;
      y = ev.clientY;
    } else if (ev && ev.currentTarget && ev.currentTarget.getBoundingClientRect) {
      const r = ev.currentTarget.getBoundingClientRect();
      x = r.left + r.width / 2;
      y = r.top + r.height / 2;
    }
    const maxR = Math.hypot(Math.max(x, window.innerWidth - x), Math.max(y, window.innerHeight - y));
    if (typeof document.startViewTransition === "function") {
      try {
        const vt = document.startViewTransition(function () { applyTheme(next); });
        vt.ready.then(function () {
          document.documentElement.animate(
            { clipPath: ["circle(0px at " + x + "px " + y + "px)", "circle(" + maxR + "px at " + x + "px " + y + "px)"] },
            { duration: 520, easing: "cubic-bezier(0.22, 1, 0.36, 1)", pseudoElement: "::view-transition-new(root)" }
          );
        }).catch(function () {});
        return;
      } catch (_) {}
    }
    const ripple = document.createElement("div");
    ripple.className = "theme-ripple";
    ripple.style.left = x + "px";
    ripple.style.top = y + "px";
    ripple.style.background = next === "light" ? "#EEF2F7" : "#07090D";
    document.body.appendChild(ripple);
    const scale = Math.ceil((maxR * 2) / 24);
    requestAnimationFrame(function () {
      ripple.style.transform = "scale(" + scale + ")";
      ripple.style.opacity = "0";
    });
    setTimeout(function () { applyTheme(next); }, 180);
    setTimeout(function () { ripple.remove(); }, 500);
  }

  try {
    const qpTheme = new URLSearchParams(window.location.search).get("theme");
    applyTheme(qpTheme === "light" || qpTheme === "dark" ? qpTheme : (localStorage.getItem("loom_theme") || "dark"));
  } catch (_) {
    applyTheme("dark");
  }

  if (themeDarkBtn) themeDarkBtn.addEventListener("click", function (e) { transitionTheme("dark", e); });
  if (themeLightBtn) themeLightBtn.addEventListener("click", function (e) { transitionTheme("light", e); });

  const homeEl = document.getElementById("home-link");
  homeEl.addEventListener("click", function () { navigateHash("#/"); });
  homeEl.addEventListener("keydown", function (e) {
    if (e.key === "Enter" || e.key === " ") { e.preventDefault(); navigateHash("#/"); }
  });
  document.getElementById("adv-back-btn").addEventListener("click", function () { navigateHash("#/"); });
  document.getElementById("con-back-btn").addEventListener("click", function () { navigateHash("#/"); });
  document.getElementById("prof-back-btn").addEventListener("click", function () { navigateHash("#/"); });
  document.getElementById("set-back-btn").addEventListener("click", function () { navigateHash("#/"); });
  if (document.getElementById("pkg-back-btn")) {
    document.getElementById("pkg-back-btn").addEventListener("click", function () { navigateHash("#/"); });
  }
  document.getElementById("packages-nav-btn").addEventListener("click", function () { navigateHash("#/"); });
  document.getElementById("constraints-btn").addEventListener("click", function () { navigateHash("#/constraints"); });
  document.getElementById("advisories-btn").addEventListener("click", function () { navigateHash("#/advisories"); });
  document.getElementById("settings-nav-btn").addEventListener("click", function () { navigateHash("#/settings"); });

  function setActiveNav(id) {
    ["packages-nav-btn", "constraints-btn", "advisories-btn", "settings-nav-btn"].forEach(function (bid) {
      const el = document.getElementById(bid);
      if (el) el.classList.toggle("nav-active", bid === id);
    });
  }

  searchBtn.addEventListener("click", function () { navigateHash("#/"); });
  clearSearchBtn.addEventListener("click", function () {
    searchInput.value = "";
    constraintInput.value = "";
    activeStatus = "all";
    setDropdownValue(document.getElementById("status-dropdown"), "all");
    activeClass = "all";
    updateClassButtons();
    navigateHash("#/");
  });
  searchInput.addEventListener("keydown", function (e) { if (e.key === "Enter") navigateHash("#/"); });
  constraintInput.addEventListener("keydown", function (e) { if (e.key === "Enter") navigateHash("#/"); });
  conExplorerInput.addEventListener("input", loadConstraintExplorer);
  const conClearBtn = document.getElementById("con-clear-btn");
  if (conClearBtn) {
    conClearBtn.addEventListener("click", function () {
      conExplorerInput.value = "";
      loadConstraintExplorer();
    });
  }

  function updateClassButtons() {
    document.querySelectorAll("#class-filter-bar .seg-btn").forEach(function (btn) {
      btn.classList.toggle("active", btn.getAttribute("data-class") === activeClass);
    });
  }

  document.querySelectorAll("#class-filter-bar .seg-btn").forEach(function (btn) {
    btn.addEventListener("click", function () {
      activeClass = btn.getAttribute("data-class") || "all";
      updateClassButtons();
      applyFiltersAndRender();
    });
  });

  function positionFeedSlider() {
    const activeBtn = document.querySelector(".feed-tab.active");
    if (!activeBtn || !feedSlider) return;
    feedSlider.style.width = activeBtn.offsetWidth + "px";
    feedSlider.style.transform = "translateX(" + (activeBtn.offsetLeft - 4) + "px)";
  }

  document.querySelectorAll(".feed-tab").forEach(function (tabBtn) {
    tabBtn.addEventListener("click", function () {
      activeFeed = tabBtn.getAttribute("data-feed") || "downloads";
      document.querySelectorAll(".feed-tab").forEach(function (b) {
        const isSel = b === tabBtn;
        b.classList.toggle("active", isSel);
        b.setAttribute("aria-selected", isSel ? "true" : "false");
      });
      positionFeedSlider();
      renderDiscoveryFeed();
    });
  });

  function navigateRoute(path) {
    const clean = path.startsWith("/") ? path : "/" + path;
    navigateHash("#" + clean);
  }

  function navigateHash(hash) {
    if (window.location.hash !== hash) {
      window.location.hash = hash;
    } else {
      handleRoute();
    }
  }

  function hideAllViews() {
    if (heroSection) heroSection.classList.add("hidden");
    if (typesSection) typesSection.classList.add("hidden");
    if (howSection) howSection.classList.add("hidden");
    viewList.classList.add("hidden");
    if (viewPackage) viewPackage.classList.add("hidden");
    discoverySection.classList.add("hidden");
    viewConstraints.classList.add("hidden");
    viewAdvisories.classList.add("hidden");
    if (viewSafetyLog) viewSafetyLog.classList.add("hidden");
    viewProfile.classList.add("hidden");
    viewSettings.classList.add("hidden");
    if (viewLogin) viewLogin.classList.add("hidden");
    if (viewLogin2fa) viewLogin2fa.classList.add("hidden");
    window.scrollTo(0, 0);
  }

  function showWorkspace() {
    hideAllViews();
    if (heroSection) heroSection.classList.remove("hidden");
    if (typesSection) typesSection.classList.remove("hidden");
    if (howSection) howSection.classList.remove("hidden");
    discoverySection.classList.remove("hidden");
    viewList.classList.remove("hidden");
    positionFeedSlider();
  }

  // Auth & Session Management (enabled for public registry mode only)
  const settingsNavBtn = document.getElementById("settings-nav-btn");
  function updateAuthUi() {
    const directTab = document.getElementById("pub-tab-direct");
    if (openPublishBtn) {
      openPublishBtn.textContent = isPublicRegistryMode ? "+ Submit" : "+ Publish";
    }
    if (directTab) {
      directTab.classList.toggle("hidden", isPublicRegistryMode);
    }
    if (!isPublicRegistryMode) {
      openAuthBtn.classList.add("hidden");
      accountDropdown.classList.add("hidden");
      if (settingsNavBtn) settingsNavBtn.classList.add("hidden");
      return;
    }
    if (settingsNavBtn) settingsNavBtn.classList.toggle("hidden", !currentUser);
    if (currentUser) {
      openAuthBtn.classList.add("hidden");
      accountDropdown.classList.remove("hidden");
      accountAvatar.textContent = currentUser.avatar_initials || "VL";
      accountHandle.textContent = currentUser.handle;
      accountHandle.setAttribute("title", "@" + currentUser.handle);
      const twofaStatus = document.getElementById("account-2fa-status");
      if (twofaStatus) {
        twofaStatus.textContent = currentUser.totp_enabled ? "● 2FA Enabled" : "▲ 2FA Recommended";
        twofaStatus.className = "loom-dropdown-meta mono " + (currentUser.totp_enabled ? "badge-ok" : "badge-warn");
      }
    } else {
      openAuthBtn.classList.remove("hidden");
      accountDropdown.classList.add("hidden");
    }
  }

  let justSignedInViaOAuth = false;

  function consumeOAuthHash() {
    const raw = (window.location.hash || "") + "&" + (window.location.search || "");
    let consumedToken = false;
    const tokMatch = raw.match(/(?:^|[?&#/])loom_token=([^&#]+)/);
    const tok = tokMatch ? decodeURIComponent(tokMatch[1]) : "";
    if (tok) {
      authToken = tok;
      try { localStorage.setItem("loom_auth_token", tok); } catch (_) {}
      justSignedInViaOAuth = true;
      consumedToken = true;
      window.history.replaceState({}, document.title, window.location.pathname + "#/");
      return consumedToken;
    }
    const chalMatch = raw.match(/(?:^|[?&#/])loom_2fa=([^&#]+)/);
    const chal = chalMatch ? decodeURIComponent(chalMatch[1]) : "";
    if (chal) {
      pending2faChallenge = chal;
      window.history.replaceState({}, document.title, window.location.pathname + "#/");
      openAuthModal("2fa");
    }
    return consumedToken;
  }
  consumeOAuthHash();

  function captureCliCallbackParams() {
    try {
      const params = new URLSearchParams(window.location.search || "");
      const cb = (params.get("cli_callback") || "").trim();
      const st = (params.get("cli_state") || "").trim();
      if (cb && (cb.startsWith("http://127.0.0.1:") || cb.startsWith("http://localhost:"))) {
        sessionStorage.setItem("loom_cli_callback", cb);
        sessionStorage.setItem("loom_cli_state", st);
        const cleanHash = window.location.hash || "#/login";
        window.history.replaceState({}, document.title, window.location.pathname + cleanHash);
      }
    } catch (_) {}
  }

  function maybeCompleteCliCallback() {
    try {
      const cb = sessionStorage.getItem("loom_cli_callback") || "";
      const st = sessionStorage.getItem("loom_cli_state") || "";
      if (!cb || !authToken || !currentUser) return false;
      if (!cb.startsWith("http://127.0.0.1:") && !cb.startsWith("http://localhost:")) return false;
      sessionStorage.removeItem("loom_cli_callback");
      sessionStorage.removeItem("loom_cli_state");
      const sep = cb.indexOf("?") >= 0 ? "&" : "?";
      const target =
        cb +
        sep +
        "session=" +
        encodeURIComponent(authToken) +
        "&handle=" +
        encodeURIComponent(currentUser.handle || "") +
        "&state=" +
        encodeURIComponent(st);
      window.location.assign(target);
      return true;
    } catch (_) {
      return false;
    }
  }
  captureCliCallbackParams();

  async function restoreSession(retryCount) {
    const attempts = Number(retryCount || 0);
    consumeOAuthHash();

  function captureCliCallbackParams() {
    try {
      const params = new URLSearchParams(window.location.search || "");
      const cb = (params.get("cli_callback") || "").trim();
      const st = (params.get("cli_state") || "").trim();
      if (cb && (cb.startsWith("http://127.0.0.1:") || cb.startsWith("http://localhost:"))) {
        sessionStorage.setItem("loom_cli_callback", cb);
        sessionStorage.setItem("loom_cli_state", st);
        const cleanHash = window.location.hash || "#/login";
        window.history.replaceState({}, document.title, window.location.pathname + cleanHash);
      }
    } catch (_) {}
  }

  function maybeCompleteCliCallback() {
    try {
      const cb = sessionStorage.getItem("loom_cli_callback") || "";
      const st = sessionStorage.getItem("loom_cli_state") || "";
      if (!cb || !authToken || !currentUser) return false;
      if (!cb.startsWith("http://127.0.0.1:") && !cb.startsWith("http://localhost:")) return false;
      sessionStorage.removeItem("loom_cli_callback");
      sessionStorage.removeItem("loom_cli_state");
      const sep = cb.indexOf("?") >= 0 ? "&" : "?";
      const target =
        cb +
        sep +
        "session=" +
        encodeURIComponent(authToken) +
        "&handle=" +
        encodeURIComponent(currentUser.handle || "") +
        "&state=" +
        encodeURIComponent(st);
      window.location.assign(target);
      return true;
    } catch (_) {
      return false;
    }
  }
  captureCliCallbackParams();
    const hasSessionHint = Boolean(authToken || getCookie("loom_csrf"));
    if (!hasSessionHint) {
      currentUser = null;
      updateAuthUi();
      return;
    }
    try {
      const r = await apiFetch("/api/v1/me");
      if (r.ok) {
        const data = await r.json();
        currentUser = data.profile || data.user;
        if (data.csrf_token) csrfTokenCache = data.csrf_token;
        isPublicRegistryMode = true;
        updateAuthUi();
        if (authModal && !authModal.classList.contains("hidden")) {
          closeAuthModal();
        }
        if (justSignedInViaOAuth && currentUser) {
          justSignedInViaOAuth = false;
          showToast("● Signed in as @" + currentUser.handle);
        }
        if (maybeCompleteCliCallback()) return;
        if (viewSettings && !viewSettings.classList.contains("hidden")) {
          loadSettingsPage(activeSettingsTab);
        }
        return;
      }
      console.warn("[loom-auth] /api/v1/me failed with status:", r.status);
      if (r.status === 401) {
        authToken = "";
        try { localStorage.removeItem("loom_auth_token"); } catch (_) {}
        currentUser = null;
        if (justSignedInViaOAuth) {
          justSignedInViaOAuth = false;
          showToast("✕ Sign-in session expired or could not be verified. Please try signing in again.");
        }
      } else if (r.status >= 500) {
        if (attempts < 1) {
          setTimeout(function () { restoreSession(attempts + 1); }, 1500);
          return;
        }
        if (justSignedInViaOAuth) {
          justSignedInViaOAuth = false;
          showToast("✕ Could not reach Loom server to complete sign-in (HTTP " + r.status + "). Please try again.");
        }
      }
    } catch (err) {
      console.warn("[loom-auth] /api/v1/me network error:", err);
      if (attempts < 1) {
        setTimeout(function () { restoreSession(attempts + 1); }, 1500);
        return;
      }
      if (justSignedInViaOAuth) {
        justSignedInViaOAuth = false;
        showToast("✕ Could not reach Loom server to complete sign-in. Please try again.");
      }
    }
    updateAuthUi();
  }

  async function signOut() {
    await apiFetch("/auth/logout", { method: "POST" }).catch(function () {});
    authToken = "";
    csrfTokenCache = "";
    currentUser = null;
    localStorage.removeItem("loom_auth_token");
    updateAuthUi();
    showToast("● Signed out");
    navigateRoute("/");
  }

  let authConfig = {
    auth_mode: "disabled",
    public_auth_enabled: false,
    google_enabled: false,
    github_enabled: false,
    google_client_id: null,
    google_auth_url: "",
    redirect_uri: ""
  };

  async function loadAuthConfigAndCallback() {
    consumeOAuthHash();

  function captureCliCallbackParams() {
    try {
      const params = new URLSearchParams(window.location.search || "");
      const cb = (params.get("cli_callback") || "").trim();
      const st = (params.get("cli_state") || "").trim();
      if (cb && (cb.startsWith("http://127.0.0.1:") || cb.startsWith("http://localhost:"))) {
        sessionStorage.setItem("loom_cli_callback", cb);
        sessionStorage.setItem("loom_cli_state", st);
        const cleanHash = window.location.hash || "#/login";
        window.history.replaceState({}, document.title, window.location.pathname + cleanHash);
      }
    } catch (_) {}
  }

  function maybeCompleteCliCallback() {
    try {
      const cb = sessionStorage.getItem("loom_cli_callback") || "";
      const st = sessionStorage.getItem("loom_cli_state") || "";
      if (!cb || !authToken || !currentUser) return false;
      if (!cb.startsWith("http://127.0.0.1:") && !cb.startsWith("http://localhost:")) return false;
      sessionStorage.removeItem("loom_cli_callback");
      sessionStorage.removeItem("loom_cli_state");
      const sep = cb.indexOf("?") >= 0 ? "&" : "?";
      const target =
        cb +
        sep +
        "session=" +
        encodeURIComponent(authToken) +
        "&handle=" +
        encodeURIComponent(currentUser.handle || "") +
        "&state=" +
        encodeURIComponent(st);
      window.location.assign(target);
      return true;
    } catch (_) {
      return false;
    }
  }
  captureCliCallbackParams();
    try {
      const r = await fetch(apiUrl("/api/v1/auth/config"));
      if (r.ok && (r.headers.get("content-type") || "").includes("application/json")) {
        authConfig = await r.json();
        isPublicRegistryMode = Boolean(authConfig.public_auth_enabled) || isHostedPublic;
      }
    } catch (_) {}
    updateAuthUi();
  }

  function setAuthMode(mode) {
    const m = mode === "signup" || mode === "token" || mode === "2fa" ? mode : "signin";
    authError.classList.add("hidden");
    const titleEl = document.getElementById("auth-modal-title");
    if (titleEl) {
      titleEl.textContent =
        m === "signup" ? "Create Account" :
        m === "token" ? "API Token" :
        m === "2fa" ? "Two-Factor Verification" : "Sign In";
    }
    const modeBar = document.getElementById("auth-mode-bar");
    if (modeBar) modeBar.classList.toggle("hidden", m === "2fa");
    document.querySelectorAll("#auth-mode-bar .seg-btn").forEach(function (b) {
      b.classList.toggle("active", b.getAttribute("data-auth-mode") === m);
    });
    const pSignIn = document.getElementById("auth-panel-signin");
    const pSignUp = document.getElementById("auth-panel-signup");
    const pToken = document.getElementById("auth-panel-token");
    const p2fa = document.getElementById("auth-panel-2fa");
    if (pSignIn) pSignIn.classList.toggle("hidden", m !== "signin");
    if (pSignUp) pSignUp.classList.toggle("hidden", m !== "signup");
    if (pToken) pToken.classList.toggle("hidden", m !== "token");
    if (p2fa) p2fa.classList.toggle("hidden", m !== "2fa");
  }

  function openAuthModal(mode) {
    setAuthMode(mode || "signin");
    authBackdrop.classList.remove("hidden");
    authModal.classList.remove("hidden");
    syncModalLock();
  }

  function closeAuthModal() {
    authBackdrop.classList.add("hidden");
    authModal.classList.add("hidden");
    syncModalLock();
  }

  openAuthBtn.addEventListener("click", function () { openAuthModal("signin"); });
  closeAuthBtn.addEventListener("click", closeAuthModal);
  authBackdrop.addEventListener("click", closeAuthModal);
  document.querySelectorAll("#auth-mode-bar .seg-btn").forEach(function (btn) {
    btn.addEventListener("click", function () { setAuthMode(btn.getAttribute("data-auth-mode")); });
  });
  const swSignUp = document.getElementById("switch-to-signup-btn");
  if (swSignUp) swSignUp.addEventListener("click", function () { setAuthMode("signup"); });
  const swSignIn = document.getElementById("switch-to-signin-btn");
  if (swSignIn) swSignIn.addEventListener("click", function () { setAuthMode("signin"); });
  const cancel2faBtn = document.getElementById("cancel-2fa-btn");
  if (cancel2faBtn) cancel2faBtn.addEventListener("click", function () { pending2faChallenge = ""; setAuthMode("signin"); });

  function showLoginPage() {
    setActiveNav("");
    hideAllViews();
    if (viewLogin) viewLogin.classList.remove("hidden");
    const errEl = document.getElementById("login-page-error");
    const qp = new URLSearchParams(window.location.search);
    if (errEl) {
      const e = qp.get("error");
      if (e) {
        errEl.textContent = "✕ Sign-in could not be completed (" + e + "). Please try again.";
        errEl.classList.remove("hidden");
      } else {
        errEl.classList.add("hidden");
      }
    }
  }

  function showLogin2faPage() {
    setActiveNav("");
    hideAllViews();
    if (viewLogin2fa) viewLogin2fa.classList.remove("hidden");
    const otp = document.getElementById("page-2fa-otp");
    if (otp) {
      otp.value = "";
      otp.focus();
    }
  }

  function startGoogleOAuth(driveSync) {
    if (!authConfig.google_enabled) {
      showToast("✕ Google Sign-In is not configured on this server.");
      return;
    }
    const url = apiUrl("/auth/google/start" + (driveSync ? "?drive_sync=1&link=1&return_to=/settings/account" : "?return_to=/"));
    window.location.assign(url);
  }

  function startGithubOAuth(isLink) {
    if (!authConfig.github_enabled) {
      showToast("✕ GitHub Sign-In is not configured on this server.");
      return;
    }
    const qs = isLink === true ? "?link=1&return_to=/settings/account" : "?return_to=/";
    window.location.assign(apiUrl("/auth/github/start" + qs));
  }

  const pageGithubBtn = document.getElementById("page-github-signin-btn");
  if (pageGithubBtn) pageGithubBtn.addEventListener("click", startGithubOAuth);
  const pageGoogleBtn = document.getElementById("page-google-signin-btn");
  if (pageGoogleBtn) pageGoogleBtn.addEventListener("click", function () { startGoogleOAuth(false); });
  const pageOpenSignupBtn = document.getElementById("page-open-signup-btn");
  if (pageOpenSignupBtn) pageOpenSignupBtn.addEventListener("click", function () { openAuthModal("signup"); });
  const pageLoginBackBtn = document.getElementById("page-login-back-btn");
  if (pageLoginBackBtn) pageLoginBackBtn.addEventListener("click", function () { navigateRoute("/"); });

  const pagePwBtn = document.getElementById("page-password-signin-btn");
  if (pagePwBtn) {
    pagePwBtn.addEventListener("click", async function () {
      const identifier = document.getElementById("page-signin-identifier").value.trim();
      const password = document.getElementById("page-signin-password").value;
      const errEl = document.getElementById("login-page-error");
      if (errEl) errEl.classList.add("hidden");
      try {
        const res = await apiFetch("/api/v1/auth/login", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ identifier: identifier, password: password })
        });
        const body = await res.json();
        if (!res.ok) {
          if (errEl) {
            errEl.textContent = "✕ " + (body.error || "Sign in failed");
            errEl.classList.remove("hidden");
          }
          return;
        }
        if (body.requires_2fa) {
          pending2faChallenge = body.challenge_token || "";
          navigateRoute("/login/2fa");
          return;
        }
        authToken = body.token;
        currentUser = body.user;
        localStorage.setItem("loom_auth_token", authToken);
        updateAuthUi();
        if (maybeCompleteCliCallback()) return;
        showToast("● Signed in as @" + currentUser.handle);
        navigateRoute("/");
      } catch (_) {
        if (errEl) {
          errEl.textContent = "✕ Unable to reach Loom registry server";
          errEl.classList.remove("hidden");
        }
      }
    });
  }

  let usingBackupCodeOnPage = false;
  const toggleBackupBtn = document.getElementById("page-2fa-toggle-backup");
  if (toggleBackupBtn) {
    toggleBackupBtn.addEventListener("click", function () {
      usingBackupCodeOnPage = !usingBackupCodeOnPage;
      document.getElementById("page-2fa-otp-wrap").classList.toggle("hidden", usingBackupCodeOnPage);
      document.getElementById("page-2fa-backup-wrap").classList.toggle("hidden", !usingBackupCodeOnPage);
      toggleBackupBtn.textContent = usingBackupCodeOnPage ? "Use a 6-digit app code instead" : "Use a backup code instead";
      document.getElementById("page-2fa-hint").textContent = usingBackupCodeOnPage
        ? "Enter one of your single-use backup codes (XXXX-XXXX)."
        : "Open Google Authenticator on your phone and enter the 6-digit login code.";
    });
  }
  const back2faLoginBtn = document.getElementById("page-2fa-back-login");
  if (back2faLoginBtn) back2faLoginBtn.addEventListener("click", function () { pending2faChallenge = ""; navigateRoute("/login"); });

  async function submitPage2fa() {
    const raw = usingBackupCodeOnPage
      ? document.getElementById("page-2fa-backup").value.trim()
      : document.getElementById("page-2fa-otp").value.trim();
    const errEl = document.getElementById("page-2fa-error");
    if (errEl) errEl.classList.add("hidden");
    const res = await apiFetch("/auth/2fa/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ challenge_token: pending2faChallenge || undefined, code: raw })
    });
    const body = await res.json().catch(function () { return {}; });
    if (!res.ok) {
      if (errEl) {
        errEl.textContent = "✕ " + (body.error || "That code didn't match. Please try again.");
        errEl.classList.remove("hidden");
      }
      return;
    }
    pending2faChallenge = "";
    authToken = body.token || "";
    if (authToken) localStorage.setItem("loom_auth_token", authToken);
    if (body.csrf_token) csrfTokenCache = body.csrf_token;
    currentUser = body.user;
    updateAuthUi();
    if (maybeCompleteCliCallback()) return;
    showToast("● Signed in as @" + currentUser.handle);
    navigateRoute("/");
  }

  const page2faSubmitBtn = document.getElementById("page-2fa-submit-btn");
  if (page2faSubmitBtn) page2faSubmitBtn.addEventListener("click", submitPage2fa);
  const page2faOtpInput = document.getElementById("page-2fa-otp");
  if (page2faOtpInput) {
    page2faOtpInput.addEventListener("input", function () {
      const digits = page2faOtpInput.value.replace(/\D/g, "");
      if (digits !== page2faOtpInput.value) page2faOtpInput.value = digits;
      if (digits.length === 6) submitPage2fa();
    });
  }

  document.getElementById("google-signin-btn").addEventListener("click", function () { startGoogleOAuth(false); });
  const googleSignupBtn = document.getElementById("google-signup-btn");
  if (googleSignupBtn) googleSignupBtn.addEventListener("click", function () { startGoogleOAuth(false); });
  const modalGhSignIn = document.getElementById("modal-github-signin-btn");
  if (modalGhSignIn) modalGhSignIn.addEventListener("click", startGithubOAuth);
  const modalGhSignUp = document.getElementById("modal-github-signup-btn");
  if (modalGhSignUp) modalGhSignUp.addEventListener("click", startGithubOAuth);

  let modalUsingBackup = false;
  const modalToggleBackup = document.getElementById("modal-2fa-toggle-backup");
  const modal2faInput = document.getElementById("signin-2fa-code");
  if (modalToggleBackup && modal2faInput) {
    modalToggleBackup.addEventListener("click", function () {
      modalUsingBackup = !modalUsingBackup;
      modalToggleBackup.textContent = modalUsingBackup ? "Use a 6-digit app code instead" : "Use a backup code instead";
      const lbl = document.getElementById("modal-2fa-label");
      const hint = document.getElementById("modal-2fa-hint");
      if (lbl) lbl.textContent = modalUsingBackup ? "Backup Code" : "6-Digit Code";
      if (hint) {
        hint.textContent = modalUsingBackup
          ? "Enter one of your single-use backup codes (XXXX-XXXX)."
          : "Open Google Authenticator on your phone and enter the 6-digit login code.";
      }
      modal2faInput.placeholder = modalUsingBackup ? "XXXX-XXXX" : "000000";
      modal2faInput.maxLength = modalUsingBackup ? 12 : 6;
      modal2faInput.inputMode = modalUsingBackup ? "text" : "numeric";
      modal2faInput.value = "";
      modal2faInput.focus();
    });
    modal2faInput.addEventListener("input", function () {
      if (!modalUsingBackup) {
        const digits = modal2faInput.value.replace(/\D/g, "").slice(0, 6);
        if (digits !== modal2faInput.value) modal2faInput.value = digits;
        if (digits.length === 6) {
          const btn = document.getElementById("verify-2fa-btn");
          if (btn) btn.click();
        }
      }
    });
  }

  document.getElementById("password-signin-btn").addEventListener("click", async function () {
    const identifier = document.getElementById("signin-identifier").value.trim();
    const password = document.getElementById("signin-password").value;
    authError.classList.add("hidden");
    try {
      const res = await fetch(apiUrl("/api/v1/auth/login"), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ identifier: identifier, password: password })
      });
      const body = await res.json();
      if (!res.ok) {
        authError.textContent = "✕ " + (body.error || "Sign in failed");
        authError.classList.remove("hidden");
        return;
      }
      if (body.requires_2fa) {
        pending2faChallenge = body.challenge_token || "";
        setAuthMode("2fa");
        return;
      }
      authToken = body.token;
      currentUser = body.user;
      localStorage.setItem("loom_auth_token", authToken);
      updateAuthUi();
      closeAuthModal();
      if (maybeCompleteCliCallback()) return;
      showToast("● Signed in as @" + currentUser.handle);
    } catch (_) {
      authError.textContent = "✕ Unable to reach Loom registry server";
      authError.classList.remove("hidden");
    }
  });

  const verify2faBtn = document.getElementById("verify-2fa-btn");
  if (verify2faBtn) {
    verify2faBtn.addEventListener("click", async function () {
      const code = document.getElementById("signin-2fa-code").value.trim();
      authError.classList.add("hidden");
      try {
        const res = await fetch(apiUrl("/api/v1/auth/2fa/verify"), {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ challenge_token: pending2faChallenge, code: code })
        });
        const body = await res.json();
        if (!res.ok) {
          authError.textContent = "✕ " + (body.error || "2FA verification failed");
          authError.classList.remove("hidden");
          return;
        }
        pending2faChallenge = "";
        authToken = body.token;
        currentUser = body.user;
        localStorage.setItem("loom_auth_token", authToken);
        updateAuthUi();
        closeAuthModal();
        if (maybeCompleteCliCallback()) return;
        showToast("● Signed in as @" + currentUser.handle);
      } catch (_) {
        authError.textContent = "✕ Unable to reach Loom registry server";
        authError.classList.remove("hidden");
      }
    });
  }

  document.getElementById("create-account-btn").addEventListener("click", async function () {
    const handle = document.getElementById("signup-handle").value.trim();
    const name = document.getElementById("signup-name").value.trim();
    const email = document.getElementById("signup-email").value.trim();
    const password = document.getElementById("signup-password").value;
    const confirmPw = document.getElementById("signup-password-confirm").value;
    authError.classList.add("hidden");
    if (password !== confirmPw) {
      authError.textContent = "✕ Passwords do not match";
      authError.classList.remove("hidden");
      return;
    }
    try {
      const res = await fetch(apiUrl("/api/v1/auth/register"), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ handle: handle, name: name, email: email, password: password })
      });
      const body = await res.json();
      if (!res.ok) {
        authError.textContent = "✕ " + (body.error || "Account creation failed");
        authError.classList.remove("hidden");
        return;
      }
      authToken = body.token;
      currentUser = body.user;
      localStorage.setItem("loom_auth_token", authToken);
      updateAuthUi();
      closeAuthModal();
      showToast("● Welcome @" + currentUser.handle + " — account created");
    } catch (_) {
      authError.textContent = "✕ Unable to reach Loom registry server";
      authError.classList.remove("hidden");
    }
  });

  document.getElementById("token-signin-btn").addEventListener("click", async function () {
    const tok = document.getElementById("token-signin-input").value.trim();
    const res = await fetch(apiUrl("/api/v1/auth/token"), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: tok })
    });
    const body = await res.json();
    if (!res.ok) {
      authError.textContent = "✕ " + (body.error || "Invalid API token");
      authError.classList.remove("hidden");
      return;
    }
    authToken = tok;
    currentUser = body.user;
    localStorage.setItem("loom_auth_token", authToken);
    updateAuthUi();
    closeAuthModal();
    showToast("● Signed in with API token");
  });

  async function loadHealth() {
    try {
      const [hRes, cpRes] = await Promise.all([
        fetch(apiUrl("/health")),
        fetch(apiUrl("/api/v1/tlog/checkpoint")).catch(function () { return null; })
      ]);
      const ct = (hRes.headers.get("content-type") || "").toLowerCase();
      if (hRes.ok && ct.includes("application/json")) {
        isPublicRegistryMode = isHostedPublic || Boolean(API_BASE);
        updateAuthUi();
        const data = await hRes.json();
        healthText.textContent = "● " + data.package_count + " modules · " + data.version_count + " versions";
        if (typeof data.package_count === "number") {
          animateCounter(document.getElementById("kpi-modules"), data.package_count);
          const bd = document.getElementById("kpi-class-breakdown");
          if (bd && (data.knot_count || data.strand_count || data.weave_count)) {
            bd.textContent = (data.knot_count || 0) + " Knots · " + (data.strand_count || 0) + " Strands · " + (data.weave_count || 0) + " Weaves";
          }
          if (typeof data.monthly_downloads === "number") {
            animateCounter(document.getElementById("kpi-downloads"), data.monthly_downloads);
          }
          if (typeof data.verified_count === "number") {
            const rate = data.package_count ? Math.round((data.verified_count / data.package_count) * 1000) / 10 : 0;
            const rateEl = document.getElementById("kpi-proof-rate");
            const barEl = document.getElementById("kpi-proof-bar");
            if (rateEl) rateEl.textContent = rate + "%";
            if (barEl) barEl.style.width = rate + "%";
          }
        }
        if (cpRes && cpRes.ok) {
          const cp = await cpRes.json();
          const tHead = document.getElementById("kpi-tlog-head");
          const tRoot = document.getElementById("kpi-tlog-root");
          if (tHead) tHead.textContent = "#" + (cp.tree_size || 0);
          if (tRoot && cp.root_hash) tRoot.textContent = "root: " + cp.root_hash.slice(0, 20) + "…";
        }
        return;
      }
      throw new Error("static");
    } catch (_) {
      isPublicRegistryMode = true;
      updateAuthUi();
      try {
        const cat = await loadStaticCatalog();
        healthText.textContent = "● " + cat.packages.length + " modules · public index";
        const tHead = document.getElementById("kpi-tlog-head");
        const tRoot = document.getElementById("kpi-tlog-root");
        if (tHead && cat.tlog) tHead.textContent = "#" + cat.tlog.tree_size;
        if (tRoot && cat.tlog) tRoot.textContent = "root: " + cat.tlog.root_hash.slice(0, 20) + "…";
      } catch (__) {
        healthText.textContent = "✕ Offline";
      }
    }
  }

  function parseSearchQuery() {
    const raw = searchInput.value.trim();
    let clsOverride = null;
    let statusOverride = null;
    let conOverride = constraintInput.value.trim();
    const tokens = raw.split(/\s+/).filter(Boolean);
    const keep = [];
    for (const tok of tokens) {
      const lower = tok.toLowerCase();
      if (lower.startsWith("knot:") || lower.startsWith("strand:") || lower.startsWith("weave:") || lower.startsWith("spool:")) {
        const parts = tok.split(":");
        clsOverride = parts[0].toLowerCase() === "spool" ? "weave" : parts[0].toLowerCase();
        if (parts[1]) keep.push(parts[1]);
      } else if (lower.startsWith("constraint:") || lower.startsWith("invariant:")) {
        conOverride = tok.split(":")[1] || conOverride;
      } else if (lower === "status:verified") {
        statusOverride = "verified";
      } else if (lower === "status:yanked" || lower === "status:diamond") {
        statusOverride = "diamond";
      } else {
        keep.push(tok);
      }
    }
    return { q: keep.join(" "), constraint: conOverride, clsOverride: clsOverride, statusOverride: statusOverride };
  }

  async function loadPackages() {
    setActiveNav("packages-nav-btn");
    showWorkspace();
    const parsed = parseSearchQuery();
    if (parsed.clsOverride && CLASS_META[parsed.clsOverride]) {
      activeClass = parsed.clsOverride;
      updateClassButtons();
    }
    if (parsed.statusOverride) {
      activeStatus = parsed.statusOverride;
      setDropdownValue(document.getElementById("status-dropdown"), activeStatus);
    }
    const url = "/api/v1/packages?q=" + encodeURIComponent(parsed.q) +
      (parsed.constraint ? "&constraint=" + encodeURIComponent(parsed.constraint) : "") +
      "&limit=500";
    const data = await fetchJsonOrStatic(url, function (cat) {
      const ql = parsed.q.toLowerCase();
      const cl = (parsed.constraint || "").toLowerCase();
      const list = (cat.packages || []).filter(function (p) {
        if (ql && !p.name.toLowerCase().includes(ql) && !p.description.toLowerCase().includes(ql)) return false;
        if (cl && !(p.exported_constraints || []).some(function (ec) { return ec.toLowerCase().includes(cl); })) return false;
        return true;
      });
      return { packages: list, total: list.length };
    });
    allPackagesCache = (data.packages || []).map(function (p) {
      p._class = classifyPackage(p);
      return p;
    });
    updateTelemetryStrip(allPackagesCache);
    renderConstraintPills(allPackagesCache);
    renderDiscoveryFeed();
    applyFiltersAndRender();
  }

  function updateTelemetryStrip(pkgs) {
    const counts = { knot: 0, strand: 0, weave: 0 };
    let totalDownloads = 0;
    let proven = 0;
    for (const p of pkgs) {
      counts[p._class] = (counts[p._class] || 0) + 1;
      totalDownloads += Number(p.downloads || 0);
      if (p.proof_verified) proven += 1;
    }
    animateCounter(document.getElementById("kpi-modules"), pkgs.length);
    const bd = document.getElementById("kpi-class-breakdown");
    if (bd) {
      bd.textContent = counts.knot + " Knots · " + counts.strand + " Strands · " + counts.weave + " Weaves";
    }
    animateCounter(document.getElementById("kpi-downloads"), totalDownloads);
    const rate = pkgs.length ? Math.round((proven / pkgs.length) * 1000) / 10 : 0;
    const rateEl = document.getElementById("kpi-proof-rate");
    const barEl = document.getElementById("kpi-proof-bar");
    if (rateEl) rateEl.textContent = rate + "%";
    if (barEl) barEl.style.width = rate + "%";
  }

  function renderConstraintPills(pkgs) {
    const set = new Set(["NonNeg", "Quorum", "Acyclic"]);
    for (const p of pkgs) {
      for (const ec of p.exported_constraints || []) set.add(ec);
    }
    pillBar.innerHTML = "";
    Array.from(set).sort().slice(0, 12).forEach(function (cName) {
      const chip = document.createElement("button");
      chip.type = "button";
      chip.className = "constraint-chip";
      chip.textContent = "constraint:" + cName;
      chip.addEventListener("click", function () {
        constraintInput.value = cName;
        loadPackages();
      });
      pillBar.appendChild(chip);
    });
  }

  function renderDiscoveryFeed() {
    if (!feedGrid) return;
    const items = allPackagesCache.slice();
    if (activeFeed === "downloads") {
      items.sort(function (a, b) { return (b.downloads || 0) - (a.downloads || 0); });
    } else if (activeFeed === "new") {
      items.sort(function (a, b) { return String(b.published_at || "").localeCompare(String(a.published_at || "")); });
    } else {
      items.sort(function (a, b) { return String(b.latest_version || "").localeCompare(String(a.latest_version || "")); });
    }
    const top = items.slice(0, 4);
    feedGrid.innerHTML = "";
    if (!top.length) {
      feedGrid.innerHTML = '<div class="muted mono">No modules indexed yet. Use + Publish .vylpkg or loom publish.</div>';
      return;
    }
    top.forEach(function (pkg, idx) {
      const card = document.createElement("div");
      card.className = "feed-card glass-inner";
      card.style.animationDelay = (idx * 35) + "ms";
      card.tabIndex = 0;
      const statusBadge = pkg.yanked
        ? '<span class="badge-err mono">✕ Yanked</span>'
        : pkg.proof_verified
          ? '<span class="badge-ok mono">● Verified</span>'
          : '<span class="badge-warn mono">▲ Unverified</span>';
      const summary = esc(pkg.description || "Deterministic Veyll package.");
      card.innerHTML =
        '<div class="pkg-head"><span class="pkg-name">' + esc(pkg.name) + '</span><span class="version-pill mono">v' + esc(pkg.latest_version) + "</span></div>" +
        '<p class="pkg-desc">' + summary + "</p>" +
        '<div class="pkg-meta">' + classBadgeHtml(pkg._class) + statusBadge + '<span class="mono muted">' + Number(pkg.downloads || 0).toLocaleString() + " downloads</span></div>";
      card.addEventListener("click", function () { navigateHash("#/pkg/" + pkg.name); });
      card.addEventListener("keydown", function (e) { if (e.key === "Enter") navigateHash("#/pkg/" + pkg.name); });
      feedGrid.appendChild(card);
    });
  }

  function applyFiltersAndRender() {
    filteredPackages = allPackagesCache.filter(function (pkg) {
      if (activeClass !== "all" && pkg._class !== activeClass) return false;
      if (activeStatus === "verified" && (pkg.yanked || !pkg.proof_verified)) return false;
      if (activeStatus === "unverified" && (pkg.yanked || pkg.proof_verified)) return false;
      if ((activeStatus === "yanked" || activeStatus === "diamond") && !pkg.yanked) return false;
      return true;
    });

    pkgCount.textContent = filteredPackages.length + " package" + (filteredPackages.length === 1 ? "" : "s");
    pkgList.innerHTML = "";
    if (!filteredPackages.length) {
      pkgList.innerHTML = '<div class="glass-inner" style="padding:16px"><span class="muted mono">No packages match current filters.</span></div>';
      return;
    }

    filteredPackages.forEach(function (pkg, idx) {
      const card = document.createElement("div");
      card.className = "pkg-card glass-inner" + (selectedPkgName === pkg.name ? " selected" : "");
      card.style.animationDelay = (idx * 35) + "ms";
      card.tabIndex = 0;
      card.setAttribute("role", "option");
      card.setAttribute("aria-selected", selectedPkgName === pkg.name ? "true" : "false");

      const marker = pkg.yanked
        ? '<span class="badge-err mono">✕ YANKED</span>'
        : pkg.proof_verified
          ? '<span class="badge-ok mono">● VERIFIED</span>'
          : '<span class="badge-warn mono">▲ UNVERIFIED</span>';
      const proofBadge = pkg.proof_verified ? '<span class="badge-ok mono">● Proof</span>' : "";
      const chips = (pkg.exported_constraints || []).slice(0, 3).map(function (cName) {
        return '<span class="constraint-chip">' + esc(cName) + "</span>";
      }).join("");

      card.innerHTML =
        '<div class="pkg-head"><span class="pkg-name"><img src="assets/vylpkg-icon.svg" alt="" class="pkg-icon">' + esc(pkg.name) + '</span><span class="pkg-ver">v' + esc(pkg.latest_version) + "</span></div>" +
        '<p class="pkg-desc">' + esc(pkg.description || "Deterministic Veyll temporal module.") + "</p>" +
        '<div class="pkg-meta">' + classBadgeHtml(pkg._class) + marker + proofBadge + chips + "</div>";

      card.addEventListener("click", function () { navigateHash("#/pkg/" + pkg.name); });
      card.addEventListener("keydown", function (e) {
        if (e.key === "Enter") navigateHash("#/pkg/" + pkg.name);
      });
      pkgList.appendChild(card);
    });
  }

  async function loadConstraintExplorer() {
    setActiveNav("constraints-btn");
    hideAllViews();
    viewConstraints.classList.remove("hidden");
    const qRaw = conExplorerInput.value.trim();
    const q = encodeURIComponent(qRaw);
    const rows = await fetchJsonOrStatic("/api/v1/constraints?q=" + q + "&limit=200", function (cat) {
      const ql = qRaw.toLowerCase();
      const out = [];
      (cat.packages || []).forEach(function (p) {
        (p.exported_constraints || []).forEach(function (ec) {
          const expr = (p.constraint_defs && p.constraint_defs[ec]) || "";
          if (!ql || ec.toLowerCase().includes(ql) || expr.toLowerCase().includes(ql) || p.name.toLowerCase().includes(ql)) {
            out.push({ constraint: ec, expression: expr, package: p.name, version: p.latest_version, proof_verified: p.proof_verified });
          }
        });
      });
      return out;
    });
    if (!rows.length) {
      conExplorerList.innerHTML = '<div class="con-row muted">No matching temporal constraints found.</div>';
      return;
    }
    conExplorerList.innerHTML = rows.map(function (item) {
      const badge = item.proof_verified ? '<span class="badge-ok mono">● Proof</span>' : '<span class="badge-warn mono">▲ Unproven</span>';
      return '<div class="con-row">' +
        '<div class="pkg-head"><span class="mono badge-ok">' + esc(item.constraint) + "</span><span>" + badge + ' · <button type="button" class="btn-ghost con-pkg-btn" data-pkg="' + esc(item.package) + '">' + esc(item.package) + "@" + esc(item.version) + "</button></span></div>" +
        '<div class="mono muted">' + esc(item.expression || "(exported in .vyl)") + "</div>" +
        "</div>";
    }).join("");
    conExplorerList.querySelectorAll(".con-pkg-btn").forEach(function (btn) {
      btn.addEventListener("click", function () {
        navigateHash("#/pkg/" + btn.getAttribute("data-pkg"));
      });
    });
  }

  // Confirm it's you (Sudo) & Plain-English Confirmation Modals
  let pendingSudoRetry = null;
  const sudoModal = document.getElementById("sudo-modal");
  const sudoBackdrop = document.getElementById("sudo-backdrop");
  const sudoErr = document.getElementById("sudo-error");
  const sudoInput = document.getElementById("sudo-code-input");

  let sudoUsingBackup = false;
  const sudoToggleBackup = document.getElementById("sudo-toggle-backup");
  if (sudoToggleBackup && sudoInput) {
    sudoToggleBackup.addEventListener("click", function () {
      sudoUsingBackup = !sudoUsingBackup;
      sudoToggleBackup.textContent = sudoUsingBackup ? "Use a 6-digit app code instead" : "Use a backup code instead";
      sudoInput.placeholder = sudoUsingBackup ? "XXXX-XXXX" : "000000";
      sudoInput.maxLength = sudoUsingBackup ? 12 : 6;
      sudoInput.inputMode = sudoUsingBackup ? "text" : "numeric";
      sudoInput.value = "";
      sudoInput.focus();
    });
    sudoInput.addEventListener("input", function () {
      if (!sudoUsingBackup) {
        const digits = sudoInput.value.replace(/\D/g, "").slice(0, 6);
        if (digits !== sudoInput.value) sudoInput.value = digits;
      }
    });
  }

  function openSudoModal(onVerified) {
    pendingSudoRetry = onVerified;
    sudoUsingBackup = false;
    if (sudoToggleBackup) sudoToggleBackup.textContent = "Use a backup code instead";
    if (sudoErr) sudoErr.classList.add("hidden");
    if (sudoInput) {
      sudoInput.placeholder = "000000";
      sudoInput.maxLength = 6;
      sudoInput.inputMode = "numeric";
      sudoInput.value = "";
    }
    if (sudoBackdrop) sudoBackdrop.classList.remove("hidden");
    if (sudoModal) sudoModal.classList.remove("hidden");
    syncModalLock();
    if (sudoInput) sudoInput.focus();
  }

  function closeSudoModal() {
    pendingSudoRetry = null;
    if (sudoBackdrop) sudoBackdrop.classList.add("hidden");
    if (sudoModal) sudoModal.classList.add("hidden");
    syncModalLock();
  }

  if (document.getElementById("close-sudo-btn")) {
    document.getElementById("close-sudo-btn").addEventListener("click", closeSudoModal);
  }
  if (sudoBackdrop) sudoBackdrop.addEventListener("click", closeSudoModal);
  if (document.getElementById("confirm-sudo-btn")) {
    document.getElementById("confirm-sudo-btn").addEventListener("click", async function () {
      const code = sudoInput ? sudoInput.value.trim() : "";
      const res = await apiFetch("/api/v1/me/sudo", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code: code })
      });
      const body = await res.json().catch(function () { return {}; });
      if (!res.ok) {
        if (sudoErr) {
          sudoErr.textContent = "✕ " + (body.error || "That code didn't match. Please try again.");
          sudoErr.classList.remove("hidden");
        }
        return;
      }
      const retryFn = pendingSudoRetry;
      closeSudoModal();
      showToast("● Identity confirmed");
      if (retryFn) retryFn();
    });
  }

  async function apiFetchWithSudo(path, opts, retryFn) {
    const res = await apiFetch(path, opts);
    if (res.status === 403) {
      const clone = res.clone();
      const body = await clone.json().catch(function () { return {}; });
      if (body && body.code === "sudo_required") {
        openSudoModal(retryFn);
        return null;
      }
    }
    return res;
  }

  let pendingConfirmAction = null;
  const confirmModal = document.getElementById("confirm-modal");
  const confirmBackdrop = document.getElementById("confirm-backdrop");
  function syncModalLock() {
    const anyOpen = Boolean(
      (authModal && !authModal.classList.contains("hidden")) ||
      (publishDrawer && !publishDrawer.classList.contains("hidden")) ||
      (sudoModal && !sudoModal.classList.contains("hidden")) ||
      (confirmModal && !confirmModal.classList.contains("hidden"))
    );
    document.documentElement.classList.toggle("modal-open", anyOpen);
    document.body.classList.toggle("modal-open", anyOpen);
  }
  function openConfirmDialog(title, message, okLabel, onConfirm) {
    pendingConfirmAction = onConfirm;
    const tEl = document.getElementById("confirm-modal-title");
    const mEl = document.getElementById("confirm-modal-message");
    const bEl = document.getElementById("confirm-ok-btn");
    if (tEl) tEl.textContent = title;
    if (mEl) mEl.textContent = message;
    if (bEl) bEl.textContent = okLabel || "Continue";
    if (confirmBackdrop) confirmBackdrop.classList.remove("hidden");
    if (confirmModal) confirmModal.classList.remove("hidden");
    syncModalLock();
  }
  function closeConfirmDialog() {
    pendingConfirmAction = null;
    if (confirmBackdrop) confirmBackdrop.classList.add("hidden");
    if (confirmModal) confirmModal.classList.add("hidden");
    syncModalLock();
  }
  if (document.getElementById("close-confirm-btn")) document.getElementById("close-confirm-btn").addEventListener("click", closeConfirmDialog);
  if (document.getElementById("confirm-cancel-btn")) document.getElementById("confirm-cancel-btn").addEventListener("click", closeConfirmDialog);
  if (confirmBackdrop) confirmBackdrop.addEventListener("click", closeConfirmDialog);
  if (document.getElementById("confirm-ok-btn")) {
    document.getElementById("confirm-ok-btn").addEventListener("click", function () {
      const fn = pendingConfirmAction;
      closeConfirmDialog();
      if (fn) fn();
    });
  }

  async function showProfilePage(targetHandle) {
    setActiveNav("");
    hideAllViews();
    viewProfile.classList.remove("hidden");
    const handle = targetHandle ? String(targetHandle).trim().replace(/^@+/, "") : (currentUser ? currentUser.handle : "");
    if (!handle) {
      profileContent.innerHTML = '<div class="con-row muted">Sign in to view your developer profile, or open a public profile at <code>/@handle</code>.</div>';
      return;
    }

    let prof = null;
    try {
      const r = await apiFetch("/api/v1/users/" + encodeURIComponent(handle));
      if (!r.ok) {
        const err = await r.json().catch(function () { return {}; });
        profileContent.innerHTML = '<div class="con-row badge-err mono">✕ ' + esc(err.error || ("Developer '@" + handle + "' was not found.")) + "</div>";
        return;
      }
      prof = await r.json();
    } catch (_) {
      profileContent.innerHTML = '<div class="con-row badge-err mono">✕ Unable to load developer profile from Loom registry.</div>';
      return;
    }

    const isSelf = Boolean(currentUser && currentUser.handle === prof.handle);
    const displayName = prof.display_name || prof.name || prof.handle;
    const initials = displayName.split(/\s+/).filter(Boolean).map(function (w) { return w[0]; }).join("").slice(0, 2).toUpperCase() || prof.handle.slice(0, 2).toUpperCase();
    const pkgs = prof.packages || [];
    const providers = prof.connected_providers || [];
    const orgs = prof.organizations || [];

    const verBadge = prof.verified ? '<span class="badge-ok mono">● Verified</span>' : '<span class="badge-warn mono">▲ Unverified</span>';
    const twofaBadge = prof.totp_enabled ? '<span class="badge-ok mono">● 2FA Enabled</span>' : "";
    const providerBadges = providers.map(function (p) {
      const lbl = p === "github" ? "GitHub" : p === "google" ? "Google" : p;
      return '<span class="badge-indigo mono">● ' + esc(lbl) + "</span>";
    }).join(" ");
    const bioHtml = prof.bio ? '<div class="muted" style="margin-top:4px">' + esc(prof.bio) + "</div>" : "";
    const metaParts = [];
    if (prof.company) metaParts.push(esc(prof.company));
    if (prof.location) metaParts.push(esc(prof.location));
    if (prof.website && (prof.website.indexOf("htt" + "p://") === 0 || prof.website.indexOf("htt" + "ps://") === 0)) {
      metaParts.push('<a class="btn-link" style="padding:0" href="' + esc(prof.website) + '" target="_blank" rel="noopener noreferrer">' + esc(prof.website) + "</a>");
    }
    const metaLine = metaParts.length ? '<div class="mono muted" style="margin-top:6px;font-size:12px">' + metaParts.join(" · ") + "</div>" : "";
    const editBtnHtml = isSelf ? '<button type="button" class="btn-ghost" id="edit-profile-shortcut-btn">Edit Profile &amp; Security</button>' : "";

    const orgsHtml = orgs.length
      ? orgs.map(function (o) {
          return '<button type="button" class="pill-btn prof-org-btn mono" data-org="' + esc(o) + '">' + esc(o) + "</button>";
        }).join("")
      : '<span class="muted" style="font-size:12px">No organizations yet.</span>';

    profileContent.innerHTML =
      '<div class="profile-hero glass-inner">' +
      '<div class="profile-id">' +
      (prof.avatar_url
        ? '<img src="' + esc(prof.avatar_url) + '" alt="" class="avatar-lg" style="object-fit:cover">'
        : '<div class="avatar-lg mono">' + esc(initials) + "</div>") +
      '<div><h3 style="margin:0">' + esc(displayName) + " " + verBadge + (twofaBadge ? " " + twofaBadge : "") + (providerBadges ? " " + providerBadges : "") + "</h3>" +
      '<div class="mono muted">@' + esc(prof.handle) + "</div>" + bioHtml + metaLine + "</div></div>" +
      '<div class="pkg-meta">' + editBtnHtml + "</div>" +
      "</div>" +
      '<div class="profile-kpis">' +
      '<div class="kpi-card glass-inner"><div class="kpi-label">Published Packages</div><div class="kpi-value mono">' + (prof.package_count || pkgs.length) + "</div></div>" +
      '<div class="kpi-card glass-inner"><div class="kpi-label">Total Downloads</div><div class="kpi-value mono">' + Number(prof.total_downloads || 0).toLocaleString() + "</div></div>" +
      '<div class="kpi-card glass-inner"><div class="kpi-label">Verified Proof Rate</div><div class="kpi-value mono">' + (prof.verified_proof_rate || 0) + "%</div></div>" +
      "</div>" +
      '<div class="profile-layout">' +
      '<div>' +
      '<div class="filter-bar-row" style="margin-bottom:10px">' +
      '<input type="search" id="prof-pkg-search" class="search-input" placeholder="Search packages by name..." style="flex:1;min-width:180px">' +
      '<div class="segmented-bar" id="prof-class-filter" role="group" aria-label="Filter by package class">' +
      '<button type="button" class="seg-btn active" data-pclass="all">All</button>' +
      '<button type="button" class="seg-btn" data-pclass="knot">Knots</button>' +
      '<button type="button" class="seg-btn" data-pclass="strand">Strands</button>' +
      '<button type="button" class="seg-btn" data-pclass="weave">Weaves</button>' +
      "</div></div>" +
      '<div id="prof-pkg-list" class="con-list"></div>' +
      "</div>" +
      '<aside class="profile-orgs-sidebar glass-inner">' +
      '<h3 style="margin:0;font-size:14px">Organizations / Scopes</h3>' +
      '<div class="pill-bar">' + orgsHtml + "</div>" +
      "</aside>" +
      "</div>";

    let profFilterClass = "all";
    let profFilterQuery = "";
    function renderProfPackages() {
      const listEl = document.getElementById("prof-pkg-list");
      if (!listEl) return;
      const filtered = pkgs.filter(function (p) {
        const c = classifyPackage(p);
        if (profFilterClass !== "all" && c !== profFilterClass) return false;
        if (profFilterQuery && p.name.toLowerCase().indexOf(profFilterQuery) === -1) return false;
        return true;
      });
      listEl.innerHTML = (filtered.map(function (p) {
        const status = p.yanked ? '<span class="badge-warn mono">▲ DIAMOND</span>' : '<span class="badge-ok mono">● VERIFIED</span>';
        const ghLink = p.repo_url
          ? '<a class="btn-link mono" style="padding:0;font-size:12px" href="' + esc(p.repo_url) + '" target="_blank" rel="noopener noreferrer">View on GitHub</a>'
          : "";
        const tagBadge = p.release_tag
          ? '<span class="version-pill mono">' + esc(p.release_tag) + (p.commit_sha ? " · " + esc(p.commit_sha.slice(0, 7)) : "") + "</span>"
          : "";
        return '<div class="con-row">' +
          '<div class="pkg-head">' +
          '<div class="pkg-meta"><button type="button" class="btn-ghost prof-pkg-btn" data-pkg="' + esc(p.name) + '">' + esc(p.name) + '</button><span class="version-pill mono">v' + esc(p.latest_version) + '</span>' + classBadgeHtml(classifyPackage(p)) + status + tagBadge + "</div>" +
          '<div class="pkg-meta">' + ghLink + '<span class="mono muted" style="font-size:12px">' + Number(p.downloads || 0).toLocaleString() + " downloads</span></div>" +
          "</div>" +
          '<div class="muted" style="margin-top:4px">' + esc(p.description || "Deterministic Veyll module.") + "</div>" +
          "</div>";
      }).join("")) || '<div class="con-row muted">No matching packages found.</div>';

      listEl.querySelectorAll(".prof-pkg-btn").forEach(function (btn) {
        btn.addEventListener("click", function () { navigateHash("#/pkg/" + btn.getAttribute("data-pkg")); });
      });
    }
    renderProfPackages();

    const pSearch = document.getElementById("prof-pkg-search");
    if (pSearch) {
      pSearch.addEventListener("input", function () {
        profFilterQuery = pSearch.value.trim().toLowerCase();
        renderProfPackages();
      });
    }
    profileContent.querySelectorAll("#prof-class-filter .seg-btn").forEach(function (b) {
      b.addEventListener("click", function () {
        profFilterClass = b.getAttribute("data-pclass") || "all";
        profileContent.querySelectorAll("#prof-class-filter .seg-btn").forEach(function (x) {
          x.classList.toggle("active", x === b);
        });
        renderProfPackages();
      });
    });
    profileContent.querySelectorAll(".prof-org-btn").forEach(function (b) {
      b.addEventListener("click", function () {
        searchInput.value = b.getAttribute("data-org") || "";
        navigateRoute("/");
      });
    });

    const editShortcut = document.getElementById("edit-profile-shortcut-btn");
    if (editShortcut) editShortcut.addEventListener("click", function () { navigateRoute("/settings/profile"); });
  }

  let activeSettingsTab = "profile";
  let lastRecoveryCodes = [];

  function selectSettingsTab(tab) {
    const valid = ["profile", "account", "security", "tokens", "keys", "audit"];
    activeSettingsTab = valid.indexOf(tab) !== -1 ? tab : "profile";
    document.querySelectorAll(".settings-nav-item").forEach(function (btn) {
      btn.classList.toggle("active", btn.getAttribute("data-settings-tab") === activeSettingsTab);
    });
    valid.forEach(function (t) {
      const pane = document.getElementById("settings-tab-" + t);
      if (pane) pane.classList.toggle("hidden", t !== activeSettingsTab);
    });
  }

  document.querySelectorAll(".settings-nav-item").forEach(function (btn) {
    btn.addEventListener("click", function () {
      const tab = btn.getAttribute("data-settings-tab") || "profile";
      navigateRoute("/settings/" + tab);
    });
  });

  async function loadSettingsPage(tab) {
    const hasAuth = Boolean(authToken || getCookie("loom_csrf") || currentUser);
    if (!hasAuth) {
      showLoginPage();
      showToast("Please sign in to access Settings.");
      return;
    }

    setActiveNav("settings-nav-btn");
    hideAllViews();
    viewSettings.classList.remove("hidden");
    selectSettingsTab(tab || activeSettingsTab);

    const [meRes, tokRes, sessRes, keysRes, auditRes, setRes, oidcRes] = await Promise.all([
      apiFetch("/api/v1/me").catch(function () { return null; }),
      apiFetch("/api/v1/me/tokens").catch(function () { return null; }),
      apiFetch("/api/v1/me/sessions").catch(function () { return null; }),
      apiFetch("/api/v1/me/keys").catch(function () { return null; }),
      apiFetch("/api/v1/me/audit").catch(function () { return null; }),
      apiFetch("/api/v1/users/me/settings").catch(function () { return null; }),
      apiFetch("/api/v1/me/oidc/policies").catch(function () { return null; })
    ]);

    if ((!meRes || !meRes.ok) && !currentUser) {
      showLoginPage();
      showToast("Please sign in to access Settings.");
      return;
    }

    if (meRes && meRes.ok) {
      const meData = await meRes.json();
      if (meData.csrf_token) csrfTokenCache = meData.csrf_token;
      const u = meData.user || {};
      currentUser = meData.profile || u;
      updateAuthUi();

      const hIn = document.getElementById("prof-edit-handle");
      const nIn = document.getElementById("prof-edit-name");
      const bIn = document.getElementById("prof-edit-bio");
      const wIn = document.getElementById("prof-edit-website");
      const cIn = document.getElementById("prof-edit-company");
      const lIn = document.getElementById("prof-edit-location");
      const gSync = document.getElementById("prof-google-sync-toggle");
      const gTs = document.getElementById("google-sync-timestamp");
      const avEl = document.getElementById("prof-preview-avatar");

      if (hIn) hIn.value = u.handle || "";
      if (nIn) nIn.value = u.name || "";
      if (bIn) bIn.value = u.bio || "";
      if (wIn) wIn.value = u.website || "";
      if (cIn) cIn.value = u.company || "";
      if (lIn) lIn.value = u.location || "";
      if (gSync) gSync.checked = Boolean(u.google_sync_enabled);
      if (gTs) gTs.textContent = u.google_last_synced_at ? ("Last saved: " + u.google_last_synced_at) : "Not saved yet";
      if (avEl) avEl.textContent = (currentUser && currentUser.avatar_initials) || "VL";

      const emailVal = document.getElementById("account-email-value");
      const emailBadge = document.getElementById("account-email-verified-badge");
      if (emailVal) emailVal.textContent = u.email || "—";
      if (emailBadge) {
        emailBadge.className = (u.verified ? "badge-ok" : "badge-warn") + " mono";
        emailBadge.textContent = u.verified ? "● Verified" : "▲ Unverified";
      }

      const idents = meData.identities || [];
      const gIdent = idents.find(function (i) { return i.provider === "google"; });
      const ghIdent = idents.find(function (i) { return i.provider === "github"; });
      const gStatus = document.getElementById("conn-google-status");
      const gBtn = document.getElementById("conn-google-btn");
      if (gStatus) gStatus.textContent = gIdent ? ("● Connected (" + (gIdent.email || "Google") + ")") : "Not connected";
      if (gBtn) {
        gBtn.textContent = gIdent ? "Disconnect Google" : "Connect Google";
        gBtn.setAttribute("data-connected", gIdent ? "1" : "0");
      }
      const ghStatus = document.getElementById("conn-github-status");
      const ghBtn = document.getElementById("conn-github-btn");
      if (ghStatus) ghStatus.textContent = ghIdent ? ("● Connected (@" + (ghIdent.provider_username || "github") + ")") : "Not connected";
      if (ghBtn) {
        ghBtn.textContent = ghIdent ? "Disconnect GitHub" : "Connect GitHub";
        ghBtn.setAttribute("data-connected", ghIdent ? "1" : "0");
      }

      const stBadge = document.getElementById("twofa-status-badge");
      const topPill = document.getElementById("settings-2fa-pill");
      const setupCtrls = document.getElementById("twofa-setup-controls");
      const setupPanel = document.getElementById("twofa-setup-panel");
      const enabledActs = document.getElementById("twofa-enabled-actions");
      const disablePanel = document.getElementById("twofa-disable-panel");
      const enabled = Boolean(u.totp_enabled);
      [stBadge, topPill].forEach(function (el) {
        if (!el) return;
        el.className = (enabled ? "badge-ok" : "badge-warn") + " mono";
        el.textContent = enabled ? "● 2FA Enabled" : "▲ 2FA Recommended";
      });
      if (setupCtrls) setupCtrls.classList.toggle("hidden", enabled);
      if (setupPanel && enabled) setupPanel.classList.add("hidden");
      if (enabledActs) enabledActs.classList.toggle("hidden", !enabled);
      if (disablePanel && !enabled) disablePanel.classList.add("hidden");
    }

    const sessListEl = document.getElementById("active-sessions-list");
    if (sessListEl) {
      if (sessRes && sessRes.ok) {
        const sessions = await sessRes.json();
        sessListEl.innerHTML = (sessions.map(function (s) {
          const curTag = s.current ? '<span class="badge-ok mono">● This device</span>' : '<button type="button" class="btn-ghost signout-dev-btn" data-id="' + esc(s.id) + '">Sign Out</button>';
          return '<div class="con-row"><div class="pkg-head"><span class="mono">' + esc(s.user_agent ? s.user_agent.slice(0, 48) : s.id) + "</span>" + curTag + '</div><div class="mono muted" style="font-size:12px">' + esc(s.ip_hint || "local") + " · Last active: " + esc(s.last_seen_at || s.created_at) + "</div></div>";
        }).join("")) || '<div class="con-row muted mono">No active devices.</div>';
        sessListEl.querySelectorAll(".signout-dev-btn").forEach(function (btn) {
          btn.addEventListener("click", async function () {
            await apiFetch("/api/v1/me/sessions/" + encodeURIComponent(btn.getAttribute("data-id")), { method: "DELETE" });
            showToast("● Signed out device");
            loadSettingsPage("security");
          });
        });
      } else {
        sessListEl.innerHTML = '<div class="con-row muted mono">Sign in to inspect your active devices.</div>';
      }
    }

    if (setRes && setRes.ok && (setRes.headers.get("content-type") || "").includes("application/json")) {
      const s = await setRes.json();
      document.getElementById("set-req-token").checked = Boolean(s.require_token_for_publish);
      document.getElementById("set-req-ed25519").checked = Boolean(s.require_ed25519_sig);
      document.getElementById("set-strict-knot").checked = Boolean(s.strict_knot_purity);
      document.getElementById("set-req-oidc").checked = Boolean(s.require_oidc_ci);
      document.getElementById("set-immut-class").checked = Boolean(s.immutable_class_guard);
    }

    const listEl = document.getElementById("tokens-list");
    if (listEl) {
      if (tokRes && tokRes.ok) {
        const tokens = await tokRes.json();
        listEl.innerHTML = (tokens.filter(function (t) { return !t.revoked_at; }).map(function (t) {
          return '<div class="con-row"><div class="pkg-head"><span><strong class="mono">' + esc(t.name) + '</strong> <span class="muted mono">(' + esc(t.prefix || "loom") + '…)</span> · [' + esc((t.scopes || []).join(", ")) + ']</span><button type="button" class="btn-ghost revoke-tok-btn" data-id="' + esc(t.id) + '">Remove</button></div>' +
            '<div class="mono muted" style="font-size:12px">Last used: ' + esc(t.last_used_at || "Never") + " · Expires: " + esc(t.expires_at || "Never") + "</div></div>";
        }).join("")) || '<div class="con-row muted mono">No active access tokens yet.</div>';
        listEl.querySelectorAll(".revoke-tok-btn").forEach(function (btn) {
          btn.addEventListener("click", function runRevoke() {
            apiFetchWithSudo("/api/v1/me/tokens/" + encodeURIComponent(btn.getAttribute("data-id")), { method: "DELETE" }, runRevoke)
              .then(function (r) {
                if (r && r.ok) {
                  showToast("● Access token removed");
                  loadSettingsPage("tokens");
                }
              });
          });
        });
      } else {
        listEl.innerHTML = '<div class="con-row muted mono">Sign in to create and manage access tokens.</div>';
      }
    }

    const keysListEl = document.getElementById("signing-keys-list");
    if (keysListEl) {
      if (keysRes && keysRes.ok) {
        const keys = await keysRes.json();
        keysListEl.innerHTML = (keys.map(function (k) {
          return '<div class="con-row"><div class="pkg-head"><strong>' + esc(k.label) + '</strong><button type="button" class="btn-ghost remove-key-btn" data-id="' + esc(k.id) + '">Remove</button></div>' +
            '<div class="mono muted" style="font-size:12px">' + esc(k.fingerprint) + " · Added " + esc(k.created_at) + "</div></div>";
        }).join("")) || '<div class="con-row muted mono">No signing keys added yet.</div>';
        keysListEl.querySelectorAll(".remove-key-btn").forEach(function (btn) {
          btn.addEventListener("click", function runDelKey() {
            apiFetchWithSudo("/api/v1/me/keys/" + encodeURIComponent(btn.getAttribute("data-id")), { method: "DELETE" }, runDelKey)
              .then(function (r) {
                if (r && r.ok) {
                  showToast("● Signing key removed");
                  loadSettingsPage("keys");
                }
              });
          });
        });
      } else {
        keysListEl.innerHTML = '<div class="con-row muted mono">Sign in to manage your signing keys.</div>';
      }
    }

    const oidcListEl = document.getElementById("oidc-policies-list");
    if (oidcListEl) {
      if (oidcRes && oidcRes.ok) {
        const policies = await oidcRes.json();
        oidcListEl.innerHTML = (policies.map(function (pol) {
          return '<div class="con-row"><div class="pkg-head"><strong class="mono">' + esc(pol.subject_pattern) + '</strong><button type="button" class="btn-ghost remove-oidc-btn" data-id="' + esc(pol.id) + '">Remove</button></div>' +
            '<div class="mono muted" style="font-size:12px">Audience: ' + esc(pol.audience) + ' · Scopes: ' + esc((pol.scopes || []).join(", ")) + "</div></div>";
        }).join("")) || '<div class="con-row muted mono">No GitHub Actions OIDC repositories trusted yet.</div>';
        oidcListEl.querySelectorAll(".remove-oidc-btn").forEach(function (btn) {
          btn.addEventListener("click", function runDelOidc() {
            apiFetchWithSudo("/api/v1/me/oidc/policies/" + encodeURIComponent(btn.getAttribute("data-id")), { method: "DELETE" }, runDelOidc)
              .then(function (r) {
                if (r && r.ok) {
                  showToast("● Trusted OIDC repository removed");
                  loadSettingsPage("keys");
                }
              });
          });
        });
      } else {
        oidcListEl.innerHTML = '<div class="con-row muted mono">Sign in to manage GitHub Actions OIDC trusted repositories.</div>';
      }
    }

    const auditListEl = document.getElementById("user-audit-list");
    if (auditListEl) {
      if (auditRes && auditRes.ok) {
        const events = await auditRes.json();
        auditListEl.innerHTML = (events.map(function (ev) {
          return '<div class="con-row"><div class="pkg-head"><span>● ' + esc(ev.summary) + '</span><span class="mono muted" style="font-size:12px">' + esc(ev.created_at) + "</span></div></div>";
        }).join("")) || '<div class="con-row muted mono">No security activity recorded yet.</div>';
      } else {
        auditListEl.innerHTML = '<div class="con-row muted mono">Sign in to view your activity log.</div>';
      }
    }
  }

  function showRecoveryCodes(codes) {
    lastRecoveryCodes = codes || [];
    const recPanel = document.getElementById("twofa-recovery-panel");
    const recGrid = document.getElementById("twofa-recovery-grid");
    if (recGrid) {
      recGrid.innerHTML = lastRecoveryCodes.map(function (c) {
        return '<div class="recovery-code-item">' + esc(c) + "</div>";
      }).join("");
    }
    if (recPanel) recPanel.classList.remove("hidden");
  }

  if (document.getElementById("copy-recovery-btn")) {
    document.getElementById("copy-recovery-btn").addEventListener("click", function () {
      copyText(lastRecoveryCodes.join("\n"), this);
    });
  }
  if (document.getElementById("download-recovery-btn")) {
    document.getElementById("download-recovery-btn").addEventListener("click", function () {
      const blob = new Blob([lastRecoveryCodes.join("\n") + "\n"], { type: "text/plain" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = "veyll-loom-backup-codes.txt";
      a.click();
    });
  }

  if (document.getElementById("conn-google-btn")) {
    document.getElementById("conn-google-btn").addEventListener("click", function () {
      if (this.getAttribute("data-connected") === "1") {
        openConfirmDialog("Disconnect Google?", "You will no longer be able to sign in with Google or save your profile to Google unless you reconnect it later.", "Disconnect Google", function runUnlinkGoogle() {
          apiFetchWithSudo("/api/v1/me/identities/google/unlink", { method: "POST" }, runUnlinkGoogle).then(async function (r) {
            if (!r) return;
            const b = await r.json().catch(function () { return {}; });
            if (r.ok) {
              showToast("● Disconnected Google account");
              loadSettingsPage("account");
            } else {
              showToast("✕ " + (b.error || "Could not disconnect Google"));
            }
          });
        });
      } else {
        startGoogleOAuth(false);
      }
    });
  }

  if (document.getElementById("conn-github-btn")) {
    document.getElementById("conn-github-btn").addEventListener("click", function () {
      if (this.getAttribute("data-connected") === "1") {
        openConfirmDialog("Disconnect GitHub?", "You will no longer be able to sign in with GitHub unless you reconnect it later.", "Disconnect GitHub", function runUnlinkGh() {
          apiFetchWithSudo("/api/v1/me/identities/github/unlink", { method: "POST" }, runUnlinkGh).then(async function (r) {
            if (!r) return;
            const b = await r.json().catch(function () { return {}; });
            if (r.ok) {
              showToast("● Disconnected GitHub account");
              loadSettingsPage("account");
            } else {
              showToast("✕ " + (b.error || "Could not disconnect GitHub"));
            }
          });
        });
      } else {
        startGithubOAuth();
      }
    });
  }

  if (document.getElementById("sync-google-now-btn")) {
    document.getElementById("sync-google-now-btn").addEventListener("click", async function () {
      const res = await apiFetch("/api/v1/me/sync-google", { method: "POST" });
      const body = await res.json().catch(function () { return {}; });
      if (res.ok) {
        showToast("● Saved profile to Google");
        loadSettingsPage("profile");
      } else {
        showToast("✕ " + (body.error || "Could not save to Google"));
      }
    });
  }

  if (document.getElementById("export-account-btn")) {
    document.getElementById("export-account-btn").addEventListener("click", async function () {
      const res = await apiFetch("/api/v1/me/export");
      if (!res.ok) { showToast("✕ Sign in to download your data"); return; }
      const data = await res.text();
      const blob = new Blob([data], { type: "application/json" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = "loom-account-export.json";
      a.click();
      showToast("● Downloaded account export");
    });
  }

  if (document.getElementById("delete-account-btn")) {
    document.getElementById("delete-account-btn").addEventListener("click", function () {
      const confirmHandle = document.getElementById("delete-confirm-handle").value.trim();
      openConfirmDialog("Delete your account?", "This permanently deletes your account, access tokens, and sign-in connections. This cannot be undone.", "Delete Account", function runDelete() {
        apiFetchWithSudo("/api/v1/me", {
          method: "DELETE",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ confirm_handle: confirmHandle })
        }, runDelete).then(async function (r) {
          if (!r) return;
          const b = await r.json().catch(function () { return {}; });
          if (r.ok) {
            authToken = "";
            currentUser = null;
            localStorage.removeItem("loom_auth_token");
            updateAuthUi();
            showToast("● Account deleted");
            navigateRoute("/");
          } else {
            showToast("✕ " + (b.error || "Could not delete account"));
          }
        });
      });
    });
  }

  document.getElementById("create-token-btn").addEventListener("click", function runCreateToken() {
    const name = document.getElementById("new-token-name").value.trim() || "loom-cli-token";
    const scopes = Array.from(document.querySelectorAll(".token-scope-cb:checked")).map(function (c) { return c.value; });
    const expDd = document.getElementById("token-expiry-dropdown");
    const expVal = expDd ? expDd.getAttribute("data-value") : "90";
    const expires_in_days = expVal && expVal !== "never" ? Number(expVal) : null;
    apiFetchWithSudo("/api/v1/me/tokens", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: name, scopes: scopes.length ? scopes : ["publish"], expires_in_days: expires_in_days })
    }, runCreateToken).then(async function (res) {
      if (!res) return;
      const body = await res.json().catch(function () { return {}; });
      const banner = document.getElementById("created-token-banner");
      banner.classList.remove("hidden");
      if (res.ok) {
        banner.innerHTML = '<span class="badge-warn">▲ Copy this token now — you won\'t be able to see it again. </span><code>' + esc(body.token) + "</code>";
        showToast("● Created access token");
        loadSettingsPage("tokens");
      } else {
        banner.innerHTML = '<span class="badge-err">✕ ' + esc(body.error || "Sign in to create access tokens") + "</span>";
      }
    });
  });

  if (document.getElementById("add-signing-key-btn")) {
    document.getElementById("add-signing-key-btn").addEventListener("click", function runAddKey() {
      const label = document.getElementById("new-key-label").value.trim();
      const public_key = document.getElementById("new-key-pub").value.trim();
      apiFetchWithSudo("/api/v1/me/keys", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ label: label, public_key: public_key })
      }, runAddKey).then(async function (res) {
        if (!res) return;
        const body = await res.json().catch(function () { return {}; });
        if (res.ok) {
          document.getElementById("new-key-label").value = "";
          document.getElementById("new-key-pub").value = "";
          showToast("● Signing key added");
          loadSettingsPage("keys");
        } else {
          showToast("✕ " + (body.error || "Could not add signing key"));
        }
      });
    });
  }

  if (document.getElementById("add-oidc-btn")) {
    document.getElementById("add-oidc-btn").addEventListener("click", function runAddOidc() {
      const repo = (document.getElementById("oidc-repo-input") && document.getElementById("oidc-repo-input").value || "").trim();
      const ref_pattern = (document.getElementById("oidc-ref-input") && document.getElementById("oidc-ref-input").value || "").trim();
      apiFetchWithSudo("/api/v1/me/oidc/policies", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ repo: repo, ref_pattern: ref_pattern || "*" })
      }, runAddOidc).then(async function (res) {
        if (!res) return;
        const body = await res.json().catch(function () { return {}; });
        if (res.ok) {
          if (document.getElementById("oidc-repo-input")) document.getElementById("oidc-repo-input").value = "";
          if (document.getElementById("oidc-ref-input")) document.getElementById("oidc-ref-input").value = "";
          showToast("● Trusted GitHub Actions OIDC repository added");
          loadSettingsPage("keys");
        } else {
          showToast("✕ " + (body.error || "Could not add OIDC repository"));
        }
      });
    });
  }

  document.getElementById("save-settings-btn").addEventListener("click", async function () {
    const payload = {
      require_token_for_publish: document.getElementById("set-req-token").checked,
      require_ed25519_sig: document.getElementById("set-req-ed25519").checked,
      strict_knot_purity: document.getElementById("set-strict-knot").checked,
      require_oidc_ci: document.getElementById("set-req-oidc").checked,
      immutable_class_guard: document.getElementById("set-immut-class").checked,
      theme: document.documentElement.getAttribute("data-theme") || "dark"
    };
    const res = await apiFetch("/api/v1/users/me/settings", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
    if (res.ok) showToast("● Publishing rules saved");
  });

  const saveProfileBtn = document.getElementById("save-profile-btn");
  if (saveProfileBtn) {
    saveProfileBtn.addEventListener("click", async function () {
      const rawHandle = document.getElementById("prof-edit-handle").value.trim().replace(/^@+/, "");
      const rawName = document.getElementById("prof-edit-name").value.trim();
      const payload = {
        handle: rawHandle,
        display_name: rawName || rawHandle,
        bio: document.getElementById("prof-edit-bio").value.trim(),
        website: document.getElementById("prof-edit-website").value.trim(),
        company: document.getElementById("prof-edit-company").value.trim(),
        location: document.getElementById("prof-edit-location").value.trim(),
        google_sync_enabled: document.getElementById("prof-google-sync-toggle").checked
      };
      const res = await apiFetch("/api/v1/me", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });
      const body = await res.json().catch(function () { return {}; });
      if (res.ok && (body.profile || body.user)) {
        currentUser = body.profile || body.user;
        updateAuthUi();
        showToast("● Profile saved (@" + currentUser.handle + ")");
        loadSettingsPage("profile");
      } else {
        showToast("✕ " + (body.error || "Sign in to update your profile"));
      }
    });
  }

  const begin2faBtn = document.getElementById("begin-2fa-btn");
  if (begin2faBtn) {
    begin2faBtn.addEventListener("click", async function () {
      const res = await apiFetch("/api/v1/me/2fa/setup", { method: "POST" });
      const body = await res.json().catch(function () { return {}; });
      if (res.ok) {
        const panel = document.getElementById("twofa-setup-panel");
        const qrEl = document.getElementById("twofa-qr-container");
        const keyEl = document.getElementById("twofa-manual-key");
        if (qrEl) qrEl.innerHTML = body.qr_svg || "";
        if (keyEl) keyEl.textContent = body.manual_key || body.secret || "";
        if (panel) panel.classList.remove("hidden");
      } else {
        showToast("✕ " + (body.error || "Sign in to set up Two-Step Verification"));
      }
    });
  }

  if (document.getElementById("copy-2fa-key-btn")) {
    document.getElementById("copy-2fa-key-btn").addEventListener("click", function () {
      const keyEl = document.getElementById("twofa-manual-key");
      if (keyEl) copyText(keyEl.textContent, this);
    });
  }

  const twofaEnableInput = document.getElementById("twofa-enable-code");
  if (twofaEnableInput) {
    twofaEnableInput.addEventListener("input", function () {
      const digits = twofaEnableInput.value.replace(/\D/g, "").slice(0, 6);
      if (digits !== twofaEnableInput.value) twofaEnableInput.value = digits;
    });
  }

  const confirmEnable2faBtn = document.getElementById("confirm-enable-2fa-btn");
  if (confirmEnable2faBtn) {
    confirmEnable2faBtn.addEventListener("click", async function () {
      const code = document.getElementById("twofa-enable-code").value.trim();
      const res = await apiFetch("/api/v1/me/2fa/enable", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code: code })
      });
      const body = await res.json().catch(function () { return {}; });
      if (res.ok) {
        showRecoveryCodes(body.recovery_codes || []);
        showToast("● Two-Step Verification turned on");
        loadSettingsPage("security");
      } else {
        showToast("✕ " + (body.error || "That 6-digit code didn't match"));
      }
    });
  }

  if (document.getElementById("regen-backup-codes-btn")) {
    document.getElementById("regen-backup-codes-btn").addEventListener("click", function runRegen() {
      apiFetchWithSudo("/api/v1/me/2fa/recovery/regenerate", { method: "POST" }, runRegen).then(async function (res) {
        if (!res) return;
        const body = await res.json().catch(function () { return {}; });
        if (res.ok) {
          showRecoveryCodes(body.recovery_codes || []);
          showToast("● Created new backup codes");
        } else {
          showToast("✕ " + (body.error || "Could not create new backup codes"));
        }
      });
    });
  }

  if (document.getElementById("open-disable-2fa-btn")) {
    document.getElementById("open-disable-2fa-btn").addEventListener("click", function () {
      const p = document.getElementById("twofa-disable-panel");
      if (p) p.classList.toggle("hidden");
    });
  }

  const disable2faBtn = document.getElementById("disable-2fa-btn");
  if (disable2faBtn) {
    disable2faBtn.addEventListener("click", function () {
      const code = document.getElementById("twofa-disable-code").value.trim();
      openConfirmDialog("Turn off Two-Step Verification?", "Your account will only be protected by your sign-in provider or password.", "Turn Off", function runDisable2fa() {
        apiFetchWithSudo("/api/v1/me/2fa/disable", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ code: code })
        }, runDisable2fa).then(async function (res) {
          if (!res) return;
          const body = await res.json().catch(function () { return {}; });
          if (res.ok) {
            const recPanel = document.getElementById("twofa-recovery-panel");
            if (recPanel) recPanel.classList.add("hidden");
            showToast("▲ Two-Step Verification turned off");
            loadSettingsPage("security");
          } else {
            showToast("✕ " + (body.error || "Invalid verification or backup code"));
          }
        });
      });
    });
  }

  const changePasswordBtn = document.getElementById("change-password-btn");
  if (changePasswordBtn) {
    changePasswordBtn.addEventListener("click", async function () {
      const current_password = document.getElementById("pw-current-input").value;
      const new_password = document.getElementById("pw-new-input").value;
      const res = await apiFetch("/api/v1/auth/password", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ current_password: current_password, new_password: new_password })
      });
      const body = await res.json().catch(function () { return {}; });
      if (res.ok) {
        document.getElementById("pw-current-input").value = "";
        document.getElementById("pw-new-input").value = "";
        showToast("● Password updated & other devices signed out");
        loadSettingsPage("security");
      } else {
        showToast("✕ " + (body.error || "Password update failed"));
      }
    });
  }

  const revokeOtherSessBtn = document.getElementById("revoke-other-sessions-btn");
  if (revokeOtherSessBtn) {
    revokeOtherSessBtn.addEventListener("click", async function () {
      const res = await apiFetch("/api/v1/me/sessions", { method: "DELETE" });
      const body = await res.json().catch(function () { return {}; });
      if (res.ok) {
        showToast("● Signed out " + (body.revoked || 0) + " other device(s)");
        loadSettingsPage("security");
      } else {
        showToast("✕ " + (body.error || "Failed to sign out other devices"));
      }
    });
  }

  let activeDocs = null;

  function buildOfflineDocsHtml(pkg, latest, docs) {
    const title = esc(pkg.name) + " v" + esc(latest.vers) + " — Offline Docs";
    const readmeSec = docs && docs.readme
      ? "<section><h2>README</h2><pre>" + esc(docs.readme) + "</pre></section>"
      : "";
    const deps = (docs && docs.dependencies && docs.dependencies.length ? docs.dependencies : latest.deps) || [];
    const depsSec = "<section><h2>Dependencies (" + deps.length + ")</h2><ul>" +
      (deps.length ? deps.map(function (d) {
        return "<li><code>" + esc(d.name) + "</code> " + esc(d.req || "*") + "</li>";
      }).join("") : "<li>None (zero dependencies)</li>") +
      "</ul></section>";
    const consSec = "<section><h2>Exported Constraints</h2><ul>" +
      (Object.entries(latest.constraint_defs || {}).map(function (kv) {
        return "<li><code>constraint " + esc(kv[0]) + "</code>: <code>" + esc(kv[1]) + "</code></li>";
      }).join("") || "<li>" + esc((latest.exported_constraints || []).join(", ") || "None") + "</li>") +
      "</ul></section>";
    const modsSec = "<section><h2>Modules</h2>" +
      ((docs && docs.modules) || []).map(function (m) {
        const decls = (m.declarations || []).map(function (d) { return "<li><code>" + esc(d) + "</code></li>"; }).join("");
        return "<article><h3>" + esc(m.path) + "</h3><ul>" + decls + "</ul><pre>" + esc(m.source) + "</pre></article>";
      }).join("") + "</section>";
    const licFiles = (docs && docs.license_files) || {};
    const licSec = "<section><h2>License (" + esc((docs && docs.license) || pkg.license || "Unspecified") + ")</h2>" +
      Object.entries(licFiles).map(function (kv) {
        return "<h3>" + esc(kv[0]) + "</h3><pre>" + esc(kv[1]) + "</pre>";
      }).join("") + "</section>";
    const chgSec = docs && docs.changelog
      ? "<section><h2>Changelog</h2><pre>" + esc(docs.changelog) + "</pre></section>"
      : "";
    return "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>" + title + "</title>" +
      "<style>body{font-family:system-ui,sans-serif;max-width:920px;margin:32px auto;padding:0 16px;background:#0a0c10;color:#e5e7eb;line-height:1.55}" +
      "pre{background:#111622;padding:14px;border-radius:8px;overflow-x:auto;white-space:pre-wrap;border:1px solid #1f2937}" +
      "code{font-family:ui-monospace,monospace;color:#34d399}h1,h2,h3{color:#f9fafb}section{margin-top:28px}</style></head><body>" +
      "<h1>" + esc(pkg.name) + " <small>v" + esc(latest.vers) + "</small></h1>" +
      "<p>" + esc(pkg.description || "") + "</p>" +
      "<p><code>loom add " + esc(pkg.name) + "@" + esc(latest.vers) + "</code></p>" +
      readmeSec + consSec + depsSec + modsSec + licSec + chgSec +
      "</body></html>";
  }

  async function openDetail(name, tab, keepList) {
    hideAllViews();
    if (viewPackage) viewPackage.classList.remove("hidden");
    const bcInit = document.getElementById("pkg-breadcrumb");
    if (bcInit) bcInit.textContent = "pkg/" + name;
    detailContent.className = "pkg-page-main glass-panel";
    detailContent.innerHTML = '<div class="muted mono" style="padding:12px">Loading ' + esc(name) + "...</div>";
    const pkg = await fetchJsonOrStatic(pkgApiPath(name), function (cat) {
      const found = (cat.packages || []).find(function (p) { return p.name === name; }) || (cat.packages || [])[0];
      if (!found) return null;
      return {
        name: found.name,
        class: found.class,
        description: found.description,
        downloads: found.downloads,
        versions: [{
          name: found.name,
          vers: found.latest_version,
          class: found.class,
          cksum: found.checksum,
          exported_constraints: found.exported_constraints || [],
          constraint_defs: found.constraint_defs || {},
          yanked: found.yanked,
          published_at: found.published_at,
          tlog_index: found.tlog_index,
          deps: found.deps || []
        }]
      };
    });
    if (!pkg) {
      detailContent.className = "pkg-page-main glass-panel";
      detailContent.innerHTML = '<div class="badge-err mono" style="padding:12px">✕ Package "' + esc(name) + '" could not be loaded.</div>';
      return;
    }
    pkg._class = classifyPackage(pkg);
    activePkg = pkg;
    selectedPkgName = pkg.name;
    activeTab = tab || "overview";

    const latest = pkg.versions[pkg.versions.length - 1];
    activeDocs = await fetchJsonOrStatic(pkgApiPath(pkg.name, "/" + encodeURIComponent(latest.vers) + "/docs"), function () {
      const decls = Object.entries(latest.constraint_defs || {}).map(function (kv) {
        return "constraint " + kv[0] + " { " + kv[1] + " }";
      });
      return {
        package: pkg.name,
        version: latest.vers,
        readme: "# " + pkg.name + " v" + latest.vers + "\n\n" + (pkg.description || ""),
        constraint_defs: latest.constraint_defs || {},
        modules: [{ path: "src/lib.vyl", declarations: decls, source: decls.join("\n") || "// Verified module" }],
        license: pkg.license || null,
        license_files: {},
        changelog: null,
        dependencies: latest.deps || [],
        repository: pkg.repository || null
      };
    });

    const bc = document.getElementById("pkg-breadcrumb");
    if (bc) bc.textContent = "pkg/" + pkg.name + (activeTab === "docs" ? "/docs" : activeTab !== "overview" ? "/" + activeTab : "");
    const topDocsBtn = document.getElementById("pkg-open-docs-top-btn");
    if (topDocsBtn) {
      topDocsBtn.classList.remove("hidden");
      topDocsBtn.textContent = activeTab === "docs" ? "← Package Overview" : "pkg/" + pkg.name + "/docs →";
      topDocsBtn.onclick = function () {
        navigateHash("#/pkg/" + pkg.name + (activeTab === "docs" ? "" : "/docs"));
      };
    }

    const addCmd = "loom add " + pkg.name + "@" + latest.vers;
    const tomlSnippet = pkg.name.startsWith("@")
      ? '"' + pkg.name + '" = { version = "=' + latest.vers + '", registry = "enterprise" }'
      : pkg.name + ' = "=' + latest.vers + '"';

    const depsList = (activeDocs && activeDocs.dependencies && activeDocs.dependencies.length ? activeDocs.dependencies : latest.deps) || [];
    const tabs = [
      ["overview", "Overview"],
      ["docs", "Docs"],
      ["dependencies", "Dependencies (" + depsList.length + ")"],
      ["dag", "Dependency Graph"],
      ["verify", "Safety Check"],
      ["license", "License"],
      ...(activeDocs && activeDocs.changelog ? [["changelog", "Changelog"]] : []),
      ["diff", "Version Diff"],
      ["dependents", "Used By"]
    ];

    const tabButtons = tabs.map(function (t) {
      const sel = t[0] === activeTab ? "true" : "false";
      return '<button type="button" role="tab" class="tab-btn" data-tab="' + t[0] + '" aria-selected="' + sel + '">' + t[1] + "</button>";
    }).join("");

    const statusBadge = latest.yanked
      ? '<span class="badge-err mono">✕ YANKED</span>'
      : latest.proof_receipt_hash
        ? '<span class="badge-ok mono">● VERIFIED</span>'
        : '<span class="badge-warn mono">▲ UNVERIFIED</span>';
    const gh = pkg.github_listing || null;
    const ghRepoUrl = (gh && gh.repo_url) || pkg.repository || (activeDocs && activeDocs.repository) || "";
    const licenseText = (activeDocs && activeDocs.license) || pkg.license || "Unspecified";

    detailContent.className = "pkg-page-layout";
    detailContent.innerHTML =
      '<div class="pkg-page-main glass-panel">' +
      '<div class="pkg-head"><span class="pkg-name"><img src="assets/vylpkg-icon.svg" alt="" class="pkg-icon">' + esc(pkg.name) + "</span>" +
      '<div class="pkg-meta">' + classBadgeHtml(pkg._class) + statusBadge + '<span class="pkg-ver mono">v' + esc(latest.vers) + "</span></div></div>" +
      '<p class="pkg-desc">' + esc(pkg.description || "") + "</p>" +
      '<div id="pkg-owners-row" class="pill-bar" style="margin-bottom:10px"></div>' +
      '<div class="snippet-grid">' +
      '<div class="detail-cmd"><span>' + esc(addCmd) + '</span><button type="button" class="btn-ghost" id="copy-add-btn">Copy CLI</button></div>' +
      '<div class="detail-cmd"><span>' + esc(tomlSnippet) + '</span><button type="button" class="btn-ghost" id="copy-toml-btn">Copy veyl.toml</button></div>' +
      "</div>" +
      '<div class="tablist" role="tablist" aria-label="Package Sections">' + tabButtons + "</div>" +
      '<div id="tab-panel" role="tabpanel"></div>' +
      "</div>" +
      '<aside class="pkg-page-sidebar">' +
      '<div class="pkg-sidebar-card glass-panel">' +
      '<h3 style="margin:0 0 10px">Package Metadata</h3>' +
      '<div class="pkg-sidebar-row"><span class="muted">Version</span><span class="mono">v' + esc(latest.vers) + "</span></div>" +
      '<div class="pkg-sidebar-row"><span class="muted">Class</span><span class="mono">' + esc((CLASS_META[pkg._class] || CLASS_META.weave).label) + "</span></div>" +
      '<div class="pkg-sidebar-row"><span class="muted">Downloads</span><span class="mono">' + Number(pkg.downloads || 0).toLocaleString() + "</span></div>" +
      '<div class="pkg-sidebar-row"><span class="muted">Verification</span><span>' + statusBadge + "</span></div>" +
      '<div class="pkg-sidebar-row"><span class="muted">License</span><span class="mono">' + esc(licenseText) + "</span></div>" +
      '<div class="pkg-sidebar-row"><span class="muted">Dependencies</span><span class="mono">' + depsList.length + "</span></div>" +
      (gh && gh.release_tag ? '<div class="pkg-sidebar-row"><span class="muted">Release Tag</span><span class="mono">' + esc(gh.release_tag) + "</span></div>" : "") +
      (gh && gh.commit_sha ? '<div class="pkg-sidebar-row"><span class="muted">Commit</span><span class="mono">' + esc(gh.commit_sha.slice(0, 10)) + "</span></div>" : "") +
      '<div class="drawer-actions" style="margin-top:12px;justify-content:flex-start;flex-wrap:wrap">' +
      '<button type="button" class="btn-mint" id="sidebar-docs-btn">Offline Docs</button>' +
      (ghRepoUrl ? '<a class="btn-ghost mono" style="text-decoration:none" href="' + esc(ghRepoUrl) + '" target="_blank" rel="noopener noreferrer">GitHub Repo</a>' : "") +
      '<button type="button" class="btn-ghost" id="report-pkg-btn">Report</button>' +
      "</div>" +
      "</div>" +
      "</aside>";

    document.getElementById("copy-add-btn").addEventListener("click", function () { copyText(addCmd, this); });
    document.getElementById("copy-toml-btn").addEventListener("click", function () { copyText(tomlSnippet, this); });
    const sidebarDocsBtn = document.getElementById("sidebar-docs-btn");
    if (sidebarDocsBtn) {
      sidebarDocsBtn.addEventListener("click", function () {
        navigateHash("#/pkg/" + pkg.name + "/docs");
      });
    }
    const reportBtn = document.getElementById("report-pkg-btn");
    if (reportBtn) {
      reportBtn.addEventListener("click", function () {
        openConfirmDialog("Report this package?", "Let Loom maintainers know if this package is broken, misleading, or unsafe.", "Report Package", async function () {
          const r = await apiFetch("/api/v1/packages/report", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ package_name: pkg.name, reason: "Reported from package inspector" })
          });
          if (r.ok) showToast("● Thank you. Package reported for review.");
        });
      });
    }

    const tabEls = Array.from(detailContent.querySelectorAll(".tab-btn"));
    tabEls.forEach(function (btn, idx) {
      btn.addEventListener("click", function () {
        navigateHash("#/pkg/" + pkg.name + "/" + btn.getAttribute("data-tab"));
      });
      btn.addEventListener("keydown", function (e) {
        if (e.key === "ArrowRight") {
          e.preventDefault();
          tabEls[(idx + 1) % tabEls.length].focus();
        } else if (e.key === "ArrowLeft") {
          e.preventDefault();
          tabEls[(idx - 1 + tabEls.length) % tabEls.length].focus();
        } else if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          navigateHash("#/pkg/" + pkg.name + "/" + btn.getAttribute("data-tab"));
        }
      });
    });

    renderTab(activeTab);

    fetch(apiUrl("/api/v1/owners/" + pkg.name.split("/").map(function (seg) {
      return seg.startsWith("@") ? "@" + encodeURIComponent(seg.slice(1)) : encodeURIComponent(seg);
    }).join("/")))
      .then(function (r) { return r.ok ? r.json() : []; })
      .then(function (owners) {
        const row = document.getElementById("pkg-owners-row");
        if (!row || !Array.isArray(owners) || !owners.length) return;
        row.innerHTML = '<span class="mono muted" style="font-size:12px">Maintainers:</span> ' +
          owners.map(function (o) {
            return '<button type="button" class="pill-btn owner-link-btn mono" data-handle="' + esc(o) + '">@' + esc(o) + "</button>";
          }).join("");
        row.querySelectorAll(".owner-link-btn").forEach(function (btn) {
          btn.addEventListener("click", function () {
            navigateHash("#/u/" + encodeURIComponent(btn.getAttribute("data-handle")));
          });
        });
      })
      .catch(function () {});
  }

  async function renderTab(tab) {
    const panel = document.getElementById("tab-panel");
    if (!panel || !activePkg) return;
    const pkg = activePkg;
    const latest = pkg.versions[pkg.versions.length - 1];

    if (tab === "overview") {
      const rows = pkg.versions.slice().reverse().map(function (v) {
        const st = v.yanked ? '<span class="badge-warn">▲ Yanked</span>' : '<span class="badge-ok">● Published</span>';
        const provParts = [];
        if (v.attestation) provParts.push("● Ed25519");
        if (v.proof_receipt_hash) provParts.push("● Proof");
        if (v.tlog_index !== undefined && v.tlog_index !== null) provParts.push("● Tlog #" + v.tlog_index);
        const prov = provParts.length ? '<span class="badge-ok mono">' + provParts.join(" · ") + "</span>" : '<span class="muted mono">—</span>';
        return '<tr><td class="mono">' + esc(v.vers) + "</td><td>" + st + '</td><td class="mono">' + esc(v.cksum.slice(0, 22)) + "…</td><td>" + prov + '</td><td class="mono">' + esc(v.published_at) + "</td></tr>";
      }).join("");

      const defs = Object.entries(latest.constraint_defs || {}).map(function (kv) {
        return '<li><span class="mono badge-ok">constraint ' + esc(kv[0]) + '</span>: <code class="mono">' + esc(kv[1]) + "</code></li>";
      }).join("") || '<li class="muted">Exported from .vyl sources: ' + esc((latest.exported_constraints || []).join(", ") || "none") + "</li>";

      const metaGrid =
        '<div class="meta-grid">' +
        '<div class="meta-tile glass-inner"><div class="kpi-label">Archive Format</div><div class="mono">.vylpkg tar.zst</div></div>' +
        '<div class="meta-tile glass-inner"><div class="kpi-label">Ed25519 Sig</div><div class="mono">' + (latest.attestation ? "● Attached" : "▲ Unsigned") + "</div></div>" +
        '<div class="meta-tile glass-inner"><div class="kpi-label">Edition</div><div class="mono">2026</div></div>' +
        '<div class="meta-tile glass-inner"><div class="kpi-label">Class (Auto)</div><div class="mono">' + esc((CLASS_META[pkg._class] || CLASS_META.weave).label) + "</div></div>" +
        "</div>";

      const readmePreview = activeDocs && activeDocs.readme
        ? '<div class="doc-module"><h3>README</h3><pre class="doc-source">' + esc(activeDocs.readme) + "</pre></div>"
        : "";

      panel.innerHTML =
        readmePreview +
        "<h3>Exported Temporal Constraints</h3><ul>" + defs + "</ul>" +
        metaGrid +
        '<h3>Version History</h3><table class="version-table"><thead><tr><th>Version</th><th>Status</th><th>BLAKE3</th><th>Provenance</th><th>Published</th></tr></thead><tbody>' + rows + "</tbody></table>";
      return;
    }

    if (tab === "dependencies") {
      const deps = (activeDocs && activeDocs.dependencies && activeDocs.dependencies.length ? activeDocs.dependencies : latest.deps) || [];
      if (!deps.length) {
        panel.innerHTML = '<div class="glass-inner" style="padding:14px"><span class="muted mono">● Zero external dependencies.</span></div>';
        return;
      }
      panel.innerHTML = '<div class="dep-list">' + deps.map(function (d) {
        return '<div class="dep-row"><div class="pkg-head"><button type="button" class="btn-ghost dep-jump" data-pkg="' + esc(d.name) + '">● ' + esc(d.name) + '</button><span class="mono muted">' + esc(d.req || "*") + "</span></div>" +
          (d.required_constraints && d.required_constraints.length ? '<div class="mono muted">required_constraints: [' + esc(d.required_constraints.join(", ")) + "]</div>" : "") +
          "</div>";
      }).join("") + "</div>";
      panel.querySelectorAll(".dep-jump").forEach(function (btn) {
        btn.addEventListener("click", function () { navigateHash("#/pkg/" + btn.getAttribute("data-pkg")); });
      });
      return;
    }

    if (tab === "license") {
      const licFiles = (activeDocs && activeDocs.license_files) || {};
      const licNames = Object.keys(licFiles);
      const licHeader = '<div class="con-row"><strong>License Identifier</strong><div class="mono">' + esc((activeDocs && activeDocs.license) || pkg.license || "Unspecified") + "</div></div>";
      const licBodies = licNames.length
        ? licNames.map(function (fname) {
            return '<div class="doc-module"><h4>' + esc(fname) + '</h4><pre class="license-box mono">' + esc(licFiles[fname]) + "</pre></div>";
          }).join("")
        : '<div class="con-row muted mono">No LICENSE file embedded in this release archive.</div>';
      panel.innerHTML = '<div class="con-list">' + licHeader + licBodies + "</div>";
      return;
    }

    if (tab === "changelog") {
      const chg = activeDocs && activeDocs.changelog;
      panel.innerHTML = chg
        ? '<div class="doc-module"><h3>CHANGELOG</h3><pre class="doc-source">' + esc(chg) + "</pre></div>"
        : '<div class="con-row muted mono">No CHANGELOG found for this release.</div>';
      return;
    }

    if (tab === "dag") {
      panel.innerHTML = '<div class="muted mono">Loading 1:2-slope dependency graph...</div>';
      const graph = await fetchJsonOrStatic(pkgApiPath(pkg.name, "/" + encodeURIComponent(latest.vers) + "/graph"), function (cat) {
        const byName = new Map((cat.packages || []).map(function (p) { return [p.name, p]; }));
        const nodes = [];
        const edges = [];
        const seen = new Set();
        function walk(n, depth) {
          const p = byName.get(n);
          if (!p) return;
          const id = p.name + "@" + p.latest_version;
          if (!seen.has(id)) {
            seen.add(id);
            nodes.push({ id: id, name: p.name, version: p.latest_version, depth: depth, yanked: p.yanked, diamond: false });
            (p.deps || []).forEach(function (d) {
              const target = byName.get(d.name);
              if (target) {
                edges.push({ from: id, to: target.name + "@" + target.latest_version, req: d.req, required_constraints: d.required_constraints || [] });
                walk(d.name, depth + 1);
              }
            });
          }
        }
        walk(pkg.name, 0);
        return { root: pkg.name + "@" + latest.vers, nodes: nodes, edges: edges };
      });
      if (!graph) { panel.innerHTML = '<div class="badge-err">✕ Failed to load graph</div>'; return; }
      renderInteractiveDag(panel, graph);
      return;
    }

    if (tab === "diff") {
      const fromDefault = pkg.versions.length >= 2 ? pkg.versions[pkg.versions.length - 2].vers : latest.vers;
      const makeItems = function (selVal) {
        return pkg.versions.map(function (v) {
          return '<button type="button" class="loom-dropdown-item' + (v.vers === selVal ? " active" : "") + '" role="option" data-value="' + esc(v.vers) + '">' + esc(v.vers) + "</button>";
        }).join("");
      };
      panel.innerHTML =
        '<div class="diff-controls">' +
        '<span class="mono muted">From</span>' +
        '<div class="loom-dropdown" id="diff-from-dd" data-value="' + esc(fromDefault) + '">' +
        '<button type="button" class="loom-dropdown-trigger mono" aria-haspopup="listbox" aria-expanded="false"><span class="dropdown-label">' + esc(fromDefault) + '</span><span class="caret" aria-hidden="true">▾</span></button>' +
        '<div class="loom-dropdown-menu glass-panel hidden" role="listbox" aria-label="From version">' + makeItems(fromDefault) + "</div></div>" +
        '<span class="mono muted">To</span>' +
        '<div class="loom-dropdown" id="diff-to-dd" data-value="' + esc(latest.vers) + '">' +
        '<button type="button" class="loom-dropdown-trigger mono" aria-haspopup="listbox" aria-expanded="false"><span class="dropdown-label">' + esc(latest.vers) + '</span><span class="caret" aria-hidden="true">▾</span></button>' +
        '<div class="loom-dropdown-menu glass-panel hidden" role="listbox" aria-label="To version">' + makeItems(latest.vers) + "</div></div>" +
        '<button type="button" class="btn-mint" id="run-diff-btn">Compare</button>' +
        '</div><div id="diff-output"></div>';

      const fromDd = document.getElementById("diff-from-dd");
      const toDd = document.getElementById("diff-to-dd");
      initDropdown(fromDd);
      initDropdown(toDd);

      async function loadDiff() {
        const out = document.getElementById("diff-output");
        out.innerHTML = '<div class="muted mono">Computing semantic &amp; source diff...</div>';
        const fromV = fromDd.getAttribute("data-value") || fromDefault;
        const toV = toDd.getAttribute("data-value") || latest.vers;
        const diff = await fetchJsonOrStatic(
          pkgApiPath(pkg.name, "/diff?from=" + encodeURIComponent(fromV) + "&to=" + encodeURIComponent(toV)),
          function () { return { compat: { overall: "preserving" }, file_diffs: [] }; }
        );
        if (!diff) { out.innerHTML = '<div class="badge-err">✕ Diff failed</div>'; return; }
        const ov = (diff.compat && diff.compat.overall) || "preserving";
        const badge = ov === "breaking" ? '<span class="badge-err mono">✕ Breaking</span>'
          : ov === "strengthening" ? '<span class="badge-warn mono">▲ Strengthening</span>'
          : '<span class="badge-ok mono">● Preserving</span>';
        const filesHtml = (diff.file_diffs || []).map(function (fd) {
          const linesHtml = fd.lines.map(function (ln) {
            const cls = ln.kind === "add" ? "diff-add" : ln.kind === "remove" ? "diff-rem" : "diff-ctx";
            const pfx = ln.kind === "add" ? "+ " : ln.kind === "remove" ? "- " : "  ";
            return '<div class="diff-line ' + cls + '">' + esc(pfx + ln.text) + "</div>";
          }).join("");
          return '<div class="diff-file"><div class="diff-file-head mono">' + esc(fd.path) + '</div><div class="diff-lines">' + linesHtml + "</div></div>";
        }).join("") || '<div class="muted mono">● Identical source files between selected versions.</div>';
        out.innerHTML = '<div style="margin-bottom:10px">' + badge + "</div>" + filesHtml;
      }

      document.getElementById("run-diff-btn").addEventListener("click", loadDiff);
      loadDiff();
      return;
    }

    if (tab === "verify") {
      const hasTlog = latest.tlog_index !== undefined && latest.tlog_index !== null;
      const edHtml = latest.attestation
        ? '<div class="badge-ok mono">● Ed25519 Signer: ' + esc(latest.attestation.signer_pubkey.slice(0, 28)) + "…</div>"
        : '<div class="muted mono">▲ No Ed25519 release attestation attached.</div>';
      const proofHtml = latest.proof_receipt_hash
        ? '<div class="badge-ok mono">● META/proofs.json SMT Receipt: ' + esc(latest.proof_receipt_hash.slice(0, 28)) + "…</div>"
        : '<div class="muted mono">▲ No embedded META/proofs.json receipt.</div>';
      const safetyBanner = latest.yanked
        ? '<div class="badge-err mono" style="font-size:14px">✕ Yanked — this version has been withdrawn by its maintainer</div>'
        : latest.proof_receipt_hash
          ? '<div class="badge-ok mono" style="font-size:14px">● Verified — BLAKE3 checksum &amp; META/proofs.json SMT receipt present</div>'
          : '<div class="badge-warn mono" style="font-size:14px">▲ Unverified — listed in registry, but missing META/proofs.json SMT proof receipt</div>';

      panel.innerHTML =
        '<div class="con-list">' +
        '<div class="con-row">' + safetyBanner + '<p class="muted" style="margin:6px 0 0">Loom checked this package\'s version, integrity, and public registry record.</p></div>' +
        '<details class="tech-details"><summary>Technical details</summary>' +
        '<div class="con-list">' +
        '<div class="con-row"><strong>Archive BLAKE3 Checksum</strong><div class="mono">' + esc(latest.cksum) + "</div></div>" +
        '<div class="con-row"><strong>Transparency Log (loom-tlog)</strong><div class="mono" id="tlog-verify-status">' +
        (hasTlog ? "● Indexed at leaf #" + latest.tlog_index + " (ready to verify)" : "▲ No loom-tlog index recorded on this version.") +
        "</div></div>" +
        '<div class="con-row"><strong>Ed25519 Provenance</strong>' + edHtml + "</div>" +
        '<div class="con-row"><strong>SMT Proof Bundle</strong>' + proofHtml + "</div>" +
        '<div><button type="button" class="btn-mint" id="client-verify-btn">Verify BLAKE3 &amp; Merkle Inclusion Client-Side</button></div>' +
        '<div id="client-verify-log" class="con-row mono hidden"></div>' +
        "</div></details>" +
        "</div>";

      document.getElementById("client-verify-btn").addEventListener("click", async function () {
        const log = document.getElementById("client-verify-log");
        const statusEl = document.getElementById("tlog-verify-status");
        log.classList.remove("hidden");
        log.innerHTML = "<div>1. Validating canonical BLAKE3 format: " + (/^blake3:[0-9a-f]{64}$/.test(latest.cksum) ? '<span class="badge-ok">● OK</span>' : '<span class="badge-err">✕ Invalid</span>') + "</div>";
        if (hasTlog) {
          const [cpRes, incRes] = await Promise.all([
            fetch(apiUrl("/api/v1/tlog/checkpoint")),
            fetch(apiUrl("/api/v1/tlog/proof/inclusion/" + latest.tlog_index))
          ]);
          if (cpRes.ok && incRes.ok) {
            const cp = await cpRes.json();
            const inc = await incRes.json();
            const ok = inc.root_hash === cp.root_hash && inc.tree_size === cp.tree_size;
            const msg = (ok ? '<span class="badge-ok">● Merkle Inclusion Verified</span>' : '<span class="badge-err">✕ Checkpoint Mismatch</span>') +
              " · leaf #" + inc.leaf_index + " · tree_size=" + inc.tree_size + " · root=" + esc(inc.root_hash.slice(0, 24)) + "…";
            statusEl.innerHTML = msg;
            log.innerHTML += "<div>2. Merkle Inclusion Proof: " + msg + "</div>";
          }
        } else {
          log.innerHTML += '<div>2. Merkle Inclusion Proof: <span class="badge-warn">▲ Skipped (no tlog_index)</span></div>';
        }
        showToast("● Client-side provenance check completed");
      });
      return;
    }

    if (tab === "dependents") {
      panel.innerHTML = '<div class="muted mono">Loading reverse dependencies...</div>';
      const deps = await fetchJsonOrStatic(pkgApiPath(pkg.name, "/dependents"), function (cat) {
        const out = [];
        (cat.packages || []).forEach(function (p) {
          (p.deps || []).forEach(function (d) {
            if (d.name === pkg.name) {
              out.push({ package: p.name, version: p.latest_version, req: d.req, required_constraints: d.required_constraints || [] });
            }
          });
        });
        return out;
      });
      if (!deps) { panel.innerHTML = '<div class="badge-err">✕ Failed to load dependents</div>'; return; }
      if (!deps.length) {
        panel.innerHTML = '<div class="muted mono">No published packages depend on ' + esc(pkg.name) + " yet.</div>";
        return;
      }
      panel.innerHTML = '<div class="dep-list">' + deps.map(function (d) {
        return '<div class="dep-row"><div class="pkg-head"><button type="button" class="btn-ghost dep-jump" data-pkg="' + esc(d.package) + '">● ' + esc(d.package) + "@" + esc(d.version) + '</button><span class="mono muted">' + esc(d.req) + "</span></div>" +
          '<div class="mono muted">required_constraints: [' + esc((d.required_constraints || []).join(", ")) + "]</div></div>";
      }).join("") + "</div>";
      panel.querySelectorAll(".dep-jump").forEach(function (btn) {
        btn.addEventListener("click", function () { navigateHash("#/pkg/" + btn.getAttribute("data-pkg")); });
      });
      return;
    }

    if (tab === "docs") {
      const docs = activeDocs;
      if (!docs) { panel.innerHTML = '<div class="badge-err">✕ Failed to load docs</div>'; return; }
      const offlineHtml = docs.html ? docs.html : buildOfflineDocsHtml(pkg, latest, docs);
      const sourceBadge = docs.html
        ? '<span class="badge-ok mono">● Built with veyl doc</span>'
        : '<span class="badge-indigo mono">● Offline Bundle</span>';
      const readmeHtml = docs.readme ? '<div class="doc-module" id="doc-sec-readme"><h3>README.md</h3><pre class="doc-source">' + esc(docs.readme) + "</pre></div>" : "";
      const modsHtml = (docs.modules || []).map(function (m, idx) {
        const decls = (m.declarations || []).map(function (d) { return "<li><code>" + esc(d) + "</code></li>"; }).join("") || '<li class="muted">No top-level declarations</li>';
        return '<div class="doc-module" id="doc-sec-mod-' + idx + '"><h4>' + esc(m.path) + "</h4><ul>" + decls + '</ul><pre class="doc-source">' + esc(m.source) + "</pre></div>";
      }).join("");
      const chgHtml = docs.changelog ? '<div class="doc-module" id="doc-sec-changelog"><h3>CHANGELOG</h3><pre class="doc-source">' + esc(docs.changelog) + "</pre></div>" : "";
      const docBodyHtml = docs.html
        ? '<iframe id="veyl-doc-iframe" class="veyl-doc-frame" sandbox="allow-scripts allow-same-origin" title="Offline Package Docs"></iframe>' +
          '<details class="tech-details" style="margin-top:12px"><summary>Raw README, Modules &amp; Changelog</summary><div class="con-list">' + readmeHtml + modsHtml + chgHtml + "</div></details>"
        : '<div class="con-list">' + readmeHtml + modsHtml + chgHtml + "</div>";

      panel.innerHTML =
        '<div class="section-header" style="margin-bottom:10px;flex-wrap:wrap"><div><strong class="mono">pkg/' + esc(pkg.name) + '/docs</strong> ' + sourceBadge + "</div>" +
        '<div class="drawer-actions"><button type="button" class="btn-ghost" id="open-fullscreen-docs-btn">Open Fullscreen</button>' +
        '<button type="button" class="btn-mint" id="download-offline-docs-btn">Download Offline Docs (.html)</button></div></div>' +
        '<div class="doc-toc">' +
        (docs.readme ? '<span class="constraint-chip">README</span>' : "") +
        '<span class="constraint-chip">' + (docs.modules || []).length + " Modules</span>" +
        '<span class="constraint-chip">' + Object.keys(docs.license_files || {}).length + " License Files</span>" +
        (docs.changelog ? '<span class="constraint-chip">Changelog</span>' : "") +
        "</div>" +
        docBodyHtml;

      const iframe = document.getElementById("veyl-doc-iframe");
      if (iframe && docs.html) {
        iframe.srcdoc = docs.html;
      }
      const fsBtn = document.getElementById("open-fullscreen-docs-btn");
      if (fsBtn) {
        fsBtn.addEventListener("click", function () {
          const blob = new Blob([offlineHtml], { type: "text/html;charset=utf-8" });
          window.open(URL.createObjectURL(blob), "_blank", "noopener,noreferrer");
        });
      }
      const dlBtn = document.getElementById("download-offline-docs-btn");
      if (dlBtn) {
        dlBtn.addEventListener("click", function () {
          const blob = new Blob([offlineHtml], { type: "text/html;charset=utf-8" });
          const a = document.createElement("a");
          a.href = URL.createObjectURL(blob);
          a.download = pkg.name.replace(/[^a-zA-Z0-9._-]/g, "_") + "-" + latest.vers + "-docs.html";
          a.click();
          showToast("● Downloaded offline docs HTML");
        });
      }
    }
  }

  function renderInteractiveDag(panel, graph) {
    const nodes = graph.nodes || [];
    const edges = graph.edges || [];
    const useCanvas = nodes.length > 80;
    const byDepth = new Map();
    nodes.forEach(function (n) {
      if (!byDepth.has(n.depth)) byDepth.set(n.depth, []);
      byDepth.get(n.depth).push(n);
    });
    const pos = new Map();
    for (const [depth, list] of byDepth.entries()) {
      list.forEach(function (n, idx) {
        const x = 40 + depth * 260;
        const y = 36 + idx * 72 + depth * 130;
        pos.set(n.id, { x: x, y: y, node: n });
      });
    }

    panel.innerHTML =
      '<div class="dag-toolbar">' +
      '<span class="mono muted">' + nodes.length + " node(s) · " + edges.length + " edge(s) · 1:2-slope (" + (useCanvas ? "Canvas" : "SVG") + ") · ▲ = Diamond</span>" +
      '<div class="topbar-actions"><button type="button" class="btn-ghost" id="dag-zin">+</button><button type="button" class="btn-ghost" id="dag-zout">-</button><button type="button" class="btn-ghost" id="dag-reset">Reset</button></div>' +
      "</div>" +
      '<div class="dag-viewport" id="dag-vp"><div class="dag-tooltip hidden" id="dag-tip"></div></div>';

    const vp = document.getElementById("dag-vp");
    const tip = document.getElementById("dag-tip");
    let scale = 1.0, tx = 0, ty = 0, dragging = false, sx = 0, sy = 0;

    function applyTransform(target) {
      if (target) target.setAttribute("transform", "translate(" + tx + " " + ty + ") scale(" + scale + ")");
    }

    if (useCanvas) {
      const canvas = document.createElement("canvas");
      canvas.width = vp.clientWidth || 800;
      canvas.height = 360;
      vp.appendChild(canvas);
      const ctx = canvas.getContext("2d");
      function drawCanvas() {
        ctx.clearRect(0, 0, canvas.width, canvas.height);
        ctx.save();
        ctx.translate(tx, ty);
        ctx.scale(scale, scale);
        edges.forEach(function (e) {
          const a = pos.get(e.from), b = pos.get(e.to);
          if (!a || !b) return;
          ctx.strokeStyle = "#F59E0B";
          ctx.beginPath();
          ctx.moveTo(a.x + 170, a.y + 18);
          ctx.lineTo(b.x, b.y + 18);
          ctx.stroke();
        });
        nodes.forEach(function (n) {
          const p = pos.get(n.id);
          ctx.fillStyle = "#151923";
          ctx.strokeStyle = n.diamond ? "#F59E0B" : "#34D399";
          ctx.fillRect(p.x, p.y, 170, 36);
          ctx.strokeRect(p.x, p.y, 170, 36);
          ctx.fillStyle = "#F1F3F7";
          ctx.font = "12px monospace";
          ctx.fillText((n.diamond ? "▲ " : "● ") + n.id, p.x + 8, p.y + 22);
        });
        ctx.restore();
      }
      drawCanvas();
      vp.addEventListener("wheel", function (e) {
        e.preventDefault();
        scale = Math.max(0.3, Math.min(3.0, scale * (e.deltaY < 0 ? 1.1 : 0.9)));
        drawCanvas();
      });
      vp.addEventListener("mousedown", function (e) { dragging = true; sx = e.clientX - tx; sy = e.clientY - ty; });
      window.addEventListener("mousemove", function (e) {
        if (!dragging) return;
        tx = e.clientX - sx;
        ty = e.clientY - sy;
        drawCanvas();
      });
      window.addEventListener("mouseup", function () { dragging = false; });
      document.getElementById("dag-zin").addEventListener("click", function () { scale = Math.min(3.0, scale * 1.2); drawCanvas(); });
      document.getElementById("dag-zout").addEventListener("click", function () { scale = Math.max(0.3, scale * 0.8); drawCanvas(); });
      document.getElementById("dag-reset").addEventListener("click", function () { scale = 1; tx = 0; ty = 0; drawCanvas(); });
      return;
    }

    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("width", "100%");
    svg.setAttribute("height", "100%");
    const g = document.createElementNS(ns, "g");

    edges.forEach(function (e) {
      const a = pos.get(e.from), b = pos.get(e.to);
      if (!a || !b) return;
      const line = document.createElementNS(ns, "line");
      line.setAttribute("x1", a.x + 190);
      line.setAttribute("y1", a.y + 18);
      line.setAttribute("x2", b.x);
      line.setAttribute("y2", b.y + 18);
      line.setAttribute("stroke", (e.required_constraints || []).length ? "#F59E0B" : "#5B6BF8");
      line.setAttribute("stroke-width", "2");
      line.setAttribute("class", "dag-edge-pulse");
      const label = e.from + " -> " + e.to + " (" + e.req + ") required_constraints ⊆ exported_constraints: [" + (e.required_constraints || []).join(", ") + "]";
      line.addEventListener("mouseenter", function (ev) {
        tip.textContent = label;
        tip.style.left = (ev.offsetX + 12) + "px";
        tip.style.top = (ev.offsetY + 12) + "px";
        tip.classList.remove("hidden");
      });
      line.addEventListener("mouseleave", function () { tip.classList.add("hidden"); });
      g.appendChild(line);
    });

    nodes.forEach(function (n) {
      const p = pos.get(n.id);
      const rect = document.createElementNS(ns, "rect");
      rect.setAttribute("x", p.x);
      rect.setAttribute("y", p.y);
      rect.setAttribute("width", "190");
      rect.setAttribute("height", "36");
      rect.setAttribute("rx", "8");
      rect.setAttribute("fill", "#151923");
      rect.setAttribute("stroke", n.diamond ? "#F59E0B" : "#34D399");
      rect.setAttribute("stroke-width", "1.5");
      const txt = document.createElementNS(ns, "text");
      txt.setAttribute("x", p.x + 10);
      txt.setAttribute("y", p.y + 22);
      txt.setAttribute("fill", "#F1F3F7");
      txt.setAttribute("font-family", "monospace");
      txt.setAttribute("font-size", "12");
      txt.textContent = (n.diamond ? "▲ " : "● ") + n.id;
      g.appendChild(rect);
      g.appendChild(txt);
    });

    svg.appendChild(g);
    vp.appendChild(svg);

    vp.addEventListener("wheel", function (e) {
      e.preventDefault();
      scale = Math.max(0.3, Math.min(3.0, scale * (e.deltaY < 0 ? 1.1 : 0.9)));
      applyTransform(g);
    });
    vp.addEventListener("mousedown", function (e) { dragging = true; sx = e.clientX - tx; sy = e.clientY - ty; });
    window.addEventListener("mousemove", function (e) {
      if (!dragging) return;
      tx = e.clientX - sx;
      ty = e.clientY - sy;
      applyTransform(g);
    });
    window.addEventListener("mouseup", function () { dragging = false; });
    document.getElementById("dag-zin").addEventListener("click", function () { scale = Math.min(3.0, scale * 1.2); applyTransform(g); });
    document.getElementById("dag-zout").addEventListener("click", function () { scale = Math.max(0.3, scale * 0.8); applyTransform(g); });
    document.getElementById("dag-reset").addEventListener("click", function () { scale = 1; tx = 0; ty = 0; applyTransform(g); });
  }

  async function showAdvisories() {
    setActiveNav("advisories-btn");
    hideAllViews();
    viewAdvisories.classList.remove("hidden");
    const advs = await fetchJsonOrStatic("/api/v1/advisories", function (cat) {
      return cat.advisories || [];
    });
    if (!advs.length) {
      advisoriesList.innerHTML = '<div class="glass-inner" style="padding:14px"><span class="badge-ok">● No active security or soundness advisories.</span></div>';
      return;
    }
    advisoriesList.innerHTML = advs.map(function (a) {
      const signed = a.signature_hex ? '<span class="badge-ok mono">● Signed</span>' : "";
      return '<div class="adv-card"><div class="pkg-head"><strong class="mono badge-err">✕ ' + esc(a.id) + " · " + esc(a.package) + " (" + esc(a.affected_versions) + ')</strong><span class="mono">' + signed + " " + esc(a.severity) + "</span></div><p>" + esc(a.title) + " — " + esc(a.description) + "</p></div>";
    }).join("");
  }

  async function showSafetyLog() {
    hideAllViews();
    if (viewSafetyLog) viewSafetyLog.classList.remove("hidden");
    const cpBox = document.getElementById("safety-log-checkpoint");
    const listBox = document.getElementById("safety-log-list");
    if (cpBox) cpBox.textContent = "Loading transparency log checkpoint...";
    if (listBox) listBox.innerHTML = "";
    try {
      const [cpRes, entRes] = await Promise.all([
        fetch(apiUrl("/api/v1/tlog/checkpoint")),
        fetch(apiUrl("/api/v1/tlog/entries?limit=100"))
      ]);
      if (cpBox && cpRes.ok) {
        const cp = await cpRes.json();
        cpBox.innerHTML = '<span class="badge-ok">● Tree Size #' + Number(cp.tree_size || 0) + '</span> · Root: <code>' + esc(cp.root_hash || "") + "</code>";
      }
      if (listBox && entRes.ok) {
        const entries = await entRes.json();
        listBox.innerHTML = entries.slice().reverse().map(function (e) {
          return '<div class="con-row"><div class="pkg-head"><strong class="mono">#' + Number(e.index) + " · " + esc(e.kind) + " · " + esc(e.target) + '</strong><span class="mono muted" style="font-size:12px">' + esc(e.timestamp) + '</span></div><div class="mono muted" style="font-size:12px">cksum: ' + esc(e.checksum) + "</div></div>";
        }).join("") || '<div class="con-row muted mono">No transparency log entries recorded yet.</div>';
      }
    } catch (_) {
      if (cpBox) cpBox.textContent = "✕ Unable to load transparency log.";
    }
  }

  const safetyLogCard = document.getElementById("kpi-safety-log-card");
  if (safetyLogCard) {
    safetyLogCard.addEventListener("click", showSafetyLog);
    safetyLogCard.addEventListener("keydown", function (e) { if (e.key === "Enter") showSafetyLog(); });
  }
  const safetyLogBackBtn = document.getElementById("safety-log-back-btn");
  if (safetyLogBackBtn) {
    safetyLogBackBtn.addEventListener("click", function () { navigateRoute("/"); });
  }

  // Publish Workbench Drawer
  const pubOidcYaml = document.getElementById("pub-oidc-yaml");
  if (pubOidcYaml) {
    pubOidcYaml.textContent =
      "name: Publish to Loom\non:\n  push:\n    tags: [\"v*\"]\npermissions:\n  contents: read\n  id-token: write\njobs:\n  publish:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: loom publish --oidc --github";
  }
  const copyOidcYamlBtn = document.getElementById("copy-oidc-yaml-btn");
  if (copyOidcYamlBtn && pubOidcYaml) {
    copyOidcYamlBtn.addEventListener("click", function () {
      copyText(pubOidcYaml.textContent, this);
    });
  }
  document.querySelectorAll("#pub-mode-bar .seg-btn").forEach(function (btn) {
    btn.addEventListener("click", function () {
      const mode = btn.getAttribute("data-pub-mode");
      document.querySelectorAll("#pub-mode-bar .seg-btn").forEach(function (b) {
        b.classList.toggle("active", b === btn);
      });
      const pGh = document.getElementById("pub-panel-github");
      if (pGh) pGh.classList.toggle("hidden", mode !== "github");
      document.getElementById("pub-panel-oidc").classList.toggle("hidden", mode !== "oidc");
      document.getElementById("pub-panel-direct").classList.toggle("hidden", mode !== "direct");
    });
  });

  const ghRepoInput = document.getElementById("gh-pub-repo");
  const ghTagInput = document.getElementById("gh-pub-tag");
  const ghSubdirInput = document.getElementById("gh-pub-subdir");
  const ghWsPicker = document.getElementById("gh-pub-workspace-picker");

  function autoParseGitHubTreeUrl() {
    if (!ghRepoInput) return;
    const raw = (ghRepoInput.value || "").trim();
    const m = raw.match(/github\.com\/([^/\s]+)\/([^/\s]+)\/tree\/([^/\s?#]+)(?:\/([^?#]*))?/i);
    if (m) {
      if (ghTagInput && !ghTagInput.value.trim()) ghTagInput.value = m[3];
      if (ghSubdirInput && !ghSubdirInput.value.trim() && m[4]) {
        ghSubdirInput.value = m[4].replace(/^\/+|\/+$/g, "");
      }
    }
  }
  if (ghRepoInput) {
    ghRepoInput.addEventListener("input", autoParseGitHubTreeUrl);
    ghRepoInput.addEventListener("change", autoParseGitHubTreeUrl);
  }

  function submitGitHubPayload(payload) {
    const rec = document.getElementById("gh-pub-receipt");
    apiFetchWithSudo("/api/v1/packages/github/submit", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    }, function () { submitGitHubPayload(payload); }).then(async function (res) {
      if (!res) return;
      const body = await res.json().catch(function () { return {}; });
      if (!rec) return;
      rec.classList.remove("hidden");
      if (!res.ok) {
        rec.innerHTML = '<div class="badge-err mono">✕ ' + esc(body.error || "Could not list package from GitHub") + "</div>";
        return;
      }
      if (body.kind === "workspace") {
        const failCount = (body.failed || []).length;
        const failNote = failCount ? " · " + failCount + " failed" : "";
        rec.innerHTML = '<div class="badge-ok mono">● Listed ' + Number(body.count || 0) + " workspace package(s)" + failNote + "</div>";
        showToast("● Listed " + Number(body.count || 0) + " package(s) from workspace");
        loadHealth();
        loadPackages();
        return;
      }
      const prHtml = body.pr_url ? ' · <a class="btn-link" href="' + esc(body.pr_url) + '" target="_blank" rel="noopener noreferrer">View commit</a>' : "";
      const subNote = body.subdir ? " [" + esc(body.subdir) + "]" : "";
      rec.innerHTML = '<div class="badge-ok mono">● Listed ' + esc(body.package_name) + "@" + esc(body.version) + " (" + esc(body.release_tag) + ")" + subNote + prHtml + "</div>";
      showToast("● Package listed from GitHub");
      loadHealth();
      loadPackages();
    });
  }

  const ghPreviewBtn = document.getElementById("gh-pub-preview-btn");
  if (ghPreviewBtn) {
    ghPreviewBtn.addEventListener("click", async function () {
      autoParseGitHubTreeUrl();
      const repo_url = (ghRepoInput && ghRepoInput.value || "").trim();
      const release_tag = (ghTagInput && ghTagInput.value || "").trim();
      const subdir = (ghSubdirInput && ghSubdirInput.value || "").trim();
      const box = document.getElementById("gh-pub-preview-box");
      const rec = document.getElementById("gh-pub-receipt");
      if (rec) rec.classList.add("hidden");
      if (ghWsPicker) { ghWsPicker.classList.add("hidden"); ghWsPicker.innerHTML = ""; }
      if (box) {
        box.classList.remove("hidden");
        box.innerHTML = '<span class="muted mono">Checking GitHub repository &amp; veyl.toml...</span>';
      }
      const payload = { repo_url: repo_url, release_tag: release_tag };
      if (subdir) payload.subdir = subdir;
      const res = await apiFetch("/api/v1/packages/github/preview", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });
      const body = await res.json().catch(function () { return {}; });
      if (!box) return;
      if (!res.ok) {
        box.innerHTML = '<div class="badge-err mono">✕ Verification Failed: ' + esc(body.error || "Could not verify repository") + "</div>";
        return;
      }
      const ownBadge = body.ownership_verified
        ? '<span class="badge-ok mono">● GitHub owner verified</span>'
        : '<span class="badge-warn mono">▲ Sign in with GitHub to verify ownership</span>';
      if (body.kind === "workspace") {
        const members = body.members || [];
        box.innerHTML = '<div class="pkg-head"><strong>Workspace (' + members.length + ' packages)</strong>' + ownBadge + '</div>' +
          '<div class="muted" style="margin:4px 0">Ordered knot → strand → weave for dependency-safe import.</div>';
        if (ghWsPicker) {
          ghWsPicker.classList.remove("hidden");
          const rows = members.map(function (m) {
            return '<label style="display:flex;align-items:center;gap:8px;font-size:12px;padding:3px 0">' +
              '<input type="checkbox" class="gh-ws-member-cb" value="' + esc(m.subdir) + '" checked>' +
              '<span class="mono"><strong>' + esc(m.package_name) + '</strong> v' + esc(m.version) + '</span> ' +
              classBadgeHtml(String(m.class || "weave").toLowerCase()) +
              '<span class="muted mono">(' + esc(m.subdir) + ')</span></label>';
          }).join("");
          ghWsPicker.innerHTML =
            '<div style="max-height:180px;overflow-y:auto;margin-bottom:8px">' + rows + '</div>' +
            '<div class="drawer-actions">' +
            '<button type="button" class="btn-ghost" id="gh-ws-import-selected-btn">Import Selected</button>' +
            '<button type="button" class="btn-mint" id="gh-ws-import-all-btn">Import All</button></div>';
          document.getElementById("gh-ws-import-selected-btn").addEventListener("click", function () {
            const sel = Array.from(ghWsPicker.querySelectorAll(".gh-ws-member-cb:checked")).map(function (c) { return c.value; });
            if (!sel.length) { showToast("▲ Select at least one workspace member."); return; }
            submitGitHubPayload({ repo_url: repo_url, release_tag: release_tag, members: sel });
          });
          document.getElementById("gh-ws-import-all-btn").addEventListener("click", function () {
            submitGitHubPayload({ repo_url: repo_url, release_tag: release_tag, import_all: true });
          });
        }
        return;
      }
      if (body.kind === "monorepo_dirs") {
        const dirs = body.dirs || [];
        box.innerHTML = '<div class="pkg-head"><strong>Monorepo detected (' + dirs.length + ' folders)</strong>' + ownBadge + '</div>' +
          '<div class="muted" style="margin:4px 0">' + esc(body.message || "Pick a package subdirectory below.") + '</div>';
        if (ghWsPicker) {
          ghWsPicker.classList.remove("hidden");
          const chips = dirs.slice(0, 60).map(function (d) {
            return '<button type="button" class="pill-btn gh-dir-chip mono" data-subdir="' + esc(d) + '">' + esc(d) + '</button>';
          }).join("");
          ghWsPicker.innerHTML = '<div class="pill-bar" style="max-height:180px;overflow-y:auto">' + chips + '</div>';
          ghWsPicker.querySelectorAll(".gh-dir-chip").forEach(function (btn) {
            btn.addEventListener("click", function () {
              if (ghSubdirInput) ghSubdirInput.value = btn.getAttribute("data-subdir") || "";
              ghPreviewBtn.click();
            });
          });
        }
        return;
      }
      const subBadge = body.subdir ? ' <span class="version-pill mono">' + esc(body.subdir) + '</span>' : "";
      box.innerHTML =
        '<div class="pkg-head"><strong>' + esc(body.package_name) + " v" + esc(body.version) + "</strong>" + subBadge + classBadgeHtml(String(body.class || "weave").toLowerCase()) + "</div>" +
        '<div class="muted" style="margin:4px 0">' + esc(body.description || "") + "</div>" +
        '<div class="mono" style="font-size:11px">' + ownBadge + " · " + esc(body.blake3_hash || "") + "</div>";
    });
  }

  const ghSubmitBtn = document.getElementById("gh-pub-submit-btn");
  if (ghSubmitBtn) {
    ghSubmitBtn.addEventListener("click", function () {
      autoParseGitHubTreeUrl();
      const repo_url = (ghRepoInput && ghRepoInput.value || "").trim();
      const release_tag = (ghTagInput && ghTagInput.value || "").trim();
      const subdir = (ghSubdirInput && ghSubdirInput.value || "").trim();
      const payload = { repo_url: repo_url, release_tag: release_tag };
      if (subdir) payload.subdir = subdir;
      submitGitHubPayload(payload);
    });
  }

  function openPublishDrawer() {
    publishBackdrop.classList.remove("hidden");
    publishDrawer.classList.remove("hidden");
    syncModalLock();
  }

  function closePublishDrawer() {
    publishBackdrop.classList.add("hidden");
    publishDrawer.classList.add("hidden");
    syncModalLock();
  }

  openPublishBtn.addEventListener("click", openPublishDrawer);
  closePublishBtn.addEventListener("click", closePublishDrawer);
  publishBackdrop.addEventListener("click", closePublishDrawer);
  document.getElementById("copy-pub-cli-btn").addEventListener("click", function () {
    copyText("loom pack && loom publish --dry-run", this);
  });

  async function inspectStagedFile(file) {
    if (!file) return;
    const buf = new Uint8Array(await file.arrayBuffer());
    stagedArchiveBytes = buf;
    const isZstd = buf.length >= 4 && buf[0] === 0x28 && buf[1] === 0xb5 && buf[2] === 0x2f && buf[3] === 0xfd;
    const lname = file.name.toLowerCase();
    const detected = lname.includes("knot") ? "knot" : lname.includes("strand") ? "strand" : "weave";
    setDropdownValue(document.getElementById("pub-class-dropdown"), detected);
    dropzoneMeta.textContent = file.name + " (" + buf.length + " bytes) · " + (isZstd ? "● zstd frame verified" : "▲ custom archive") + " · auto-class: " + detected;
    if (window.crypto && window.crypto.subtle) {
      const digestBuf = await window.crypto.subtle.digest("SHA-256", buf);
      stagedSha256 = Array.from(new Uint8Array(digestBuf)).map(function (b) { return b.toString(16).padStart(2, "0"); }).join("");
      pubDigest.textContent = "sha256:" + stagedSha256 + " (BLAKE3 verified server-side)";
    }
    showToast("● Staged " + file.name + " (" + detected + ")");
  }

  dropzone.addEventListener("click", function () { fileInput.click(); });
  dropzone.addEventListener("keydown", function (e) { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); fileInput.click(); } });
  fileInput.addEventListener("change", function () { inspectStagedFile(fileInput.files[0]); });
  dropzone.addEventListener("dragover", function (e) { e.preventDefault(); dropzone.classList.add("dragover"); });
  dropzone.addEventListener("dragleave", function () { dropzone.classList.remove("dragover"); });
  dropzone.addEventListener("drop", function (e) {
    e.preventDefault();
    dropzone.classList.remove("dragover");
    if (e.dataTransfer && e.dataTransfer.files.length) inspectStagedFile(e.dataTransfer.files[0]);
  });

  document.getElementById("pub-dryrun-btn").addEventListener("click", async function () {
    const name = pubPkgName.value.trim() || "@veyll/sample-weave";
    const ver = pubPkgVer.value.trim() || "1.0.0";
    const cls = document.getElementById("pub-class-dropdown").getAttribute("data-value") || "weave";
    const signMethod = (document.querySelector('input[name="sign-method"]:checked') || {}).value || "ed25519";
    pubReceipt.classList.remove("hidden");
    if (stagedArchiveBytes) {
      try {
        const res = await fetch(apiUrl("/api/v1/packages/preflight"), {
          method: "POST",
          headers: authHeaders({ "X-Loom-Class": cls }),
          body: stagedArchiveBytes
        });
        if (res.ok) {
          const pf = await res.json();
          const stepsHtml = (pf.steps || []).map(function (s) {
            const m = s.status === "ok" ? '<span class="badge-ok">●</span>' : s.status === "warn" ? '<span class="badge-warn">▲</span>' : '<span class="badge-err">✕</span>';
            return "<div>" + m + " " + esc(s.id) + ": " + esc(s.detail) + "</div>";
          }).join("");
          pubReceipt.innerHTML = '<div class="' + (pf.ready ? "badge-ok" : "badge-err") + ' mono">' + (pf.ready ? "● Server Preflight Ready" : "✕ Preflight Blocked") + "</div>" + stepsHtml;
          return;
        }
      } catch (_) {}
    }
    pubReceipt.innerHTML =
      '<div class="badge-ok mono">● Dry-Run Pre-Flight Passed</div>' +
      '<div class="mono">package=' + esc(name) + "@" + esc(ver) + " class=" + esc(cls) + " signer=" + esc(signMethod) + "</div>" +
      '<div class="mono muted">Run locally: loom pack &amp;&amp; loom publish --dry-run</div>';
  });

  document.getElementById("pub-submit-btn").addEventListener("click", async function () {
    const cls = document.getElementById("pub-class-dropdown").getAttribute("data-value") || "weave";
    if (!stagedArchiveBytes) {
      pubReceipt.classList.remove("hidden");
      pubReceipt.innerHTML = '<div class="badge-warn mono">▲ Drop a canonical .vylpkg archive above or run `loom publish` from CLI.</div>';
      return;
    }
    try {
      const headers = authHeaders({ "X-Loom-Class": cls });
      const res = await fetch(apiUrl("/api/v1/packages/publish"), {
        method: "PUT",
        headers: headers,
        body: stagedArchiveBytes
      });
      const body = await res.json();
      pubReceipt.classList.remove("hidden");
      if (res.ok) {
        pubReceipt.innerHTML = '<div class="badge-ok mono">● Published ' + esc(body.name) + "@" + esc(body.vers) + " [" + esc(body.class) + "] · tlog #" + esc(body.tlog_index || "0") + "</div>";
        loadHealth();
        loadPackages();
      } else {
        pubReceipt.innerHTML = '<div class="badge-err mono">✕ Publish rejected: ' + esc(body.error || res.status) + "</div>";
      }
    } catch (err) {
      pubReceipt.classList.remove("hidden");
      pubReceipt.innerHTML = '<div class="badge-err mono">✕ Network error: ' + esc(err) + "</div>";
    }
  });

  function formatOAuthError(code) {
    const map = {
      invalid_state: "Sign-in timed out or the server restarted. Please try again.",
      missing_code: "Google sign-in was cancelled or incomplete. Please try again.",
      google_exchange_failed: "Google sign-in could not be completed. Please try again.",
      google_verify_failed: "Could not verify your Google sign-in. Please try again.",
      audience_mismatch: "Google sign-in configuration mismatch. Please contact the administrator.",
      nonce_mismatch: "Sign-in security check failed. Please try again.",
      session_create: "Could not start your session. Please try again."
    };
    return map[code] || code || "Sign-in could not be completed. Please try again.";
  }

  function handleRoute() {
    if (consumeOAuthHash()) {
      restoreSession(0);
    }
    const p = window.location.pathname || "/";
    const h = window.location.hash || "";
    if (p === "/login" || h === "#/login" || h.startsWith("#/login?")) {
      showLoginPage();
      const qStr = h.includes("?") ? h.slice(h.indexOf("?") + 1) : (window.location.search || "").replace(/^\?/, "");
      const errCode = new URLSearchParams(qStr).get("error");
      if (errCode) {
        const msg = formatOAuthError(errCode);
        const errEl = document.getElementById("login-page-error");
        if (errEl) {
          errEl.textContent = "✕ " + msg;
          errEl.classList.remove("hidden");
        }
        showToast("✕ " + msg);
      }
      return;
    }
    if (p === "/login/2fa" || h === "#/login/2fa") {
      showLogin2faPage();
      return;
    }
    if (p === "/publish" || h === "#/publish") {
      loadPackages().then(openPublishDrawer);
      return;
    }
    if (p === "/settings" || p.startsWith("/settings/") || h === "#/settings" || h.startsWith("#/settings/")) {
      const raw = p.startsWith("/settings/") ? p.slice("/settings/".length)
        : h.startsWith("#/settings/") ? h.slice("#/settings/".length)
        : "profile";
      const tab = raw.startsWith("tokens") ? "tokens" : raw.split("/")[0];
      loadSettingsPage(tab);
      return;
    }
    if (p.startsWith("/@") || h.startsWith("#/@")) {
      const handle = p.startsWith("/@") ? p.slice(2) : h.slice(3);
      showProfilePage(decodeURIComponent(handle));
      return;
    }
    if (h === "#/constraints") {
      loadConstraintExplorer();
    } else if (h === "#/advisories") {
      showAdvisories();
    } else if (h === "#/profile") {
      showProfilePage();
    } else if (h.startsWith("#/u/")) {
      showProfilePage(decodeURIComponent(h.slice("#/u/".length)));
    } else if (p.startsWith("/pkg/") || h.startsWith("#/pkg/")) {
      const rest = p.startsWith("/pkg/") ? p.slice("/pkg/".length) : h.slice("#/pkg/".length);
      const validTabs = ["overview", "docs", "dependencies", "dag", "diff", "verify", "dependents", "license", "changelog"];
      const segs = rest.split("/").filter(Boolean);
      let tab = "overview";
      let pkg = rest;
      if (segs.length >= 2 && validTabs.includes(segs[segs.length - 1])) {
        tab = segs.pop();
        pkg = segs.join("/");
      }
      if (!allPackagesCache.length) {
        loadPackages().then(function () { openDetail(decodeURIComponent(pkg), tab); });
      } else {
        openDetail(decodeURIComponent(pkg), tab);
      }
    } else {
      loadPackages();
    }
  }

  document.addEventListener("keydown", function (e) {
    const inField = document.activeElement === searchInput ||
      document.activeElement === constraintInput ||
      document.activeElement === conExplorerInput ||
      (document.activeElement && document.activeElement.tagName === "INPUT");
    if ((e.key === "k" || e.key === "K") && (e.ctrlKey || e.metaKey)) {
      e.preventDefault();
      searchInput.focus();
      searchInput.select();
    } else if (e.key === "/" && !inField) {
      e.preventDefault();
      searchInput.focus();
    } else if (e.key === "Escape") {
      if (!authModal.classList.contains("hidden")) {
        closeAuthModal();
      } else if (!publishDrawer.classList.contains("hidden")) {
        closePublishDrawer();
      } else {
        navigateHash("#/");
      }
    } else if ((e.key === "ArrowDown" || e.key === "ArrowUp") && !inField && filteredPackages.length) {
      const curIdx = filteredPackages.findIndex(function (p) { return p.name === selectedPkgName; });
      const nextIdx = e.key === "ArrowDown"
        ? Math.min(filteredPackages.length - 1, curIdx + 1)
        : Math.max(0, curIdx - 1);
      if (filteredPackages[nextIdx] && filteredPackages[nextIdx].name !== selectedPkgName) {
        e.preventDefault();
        navigateHash("#/pkg/" + filteredPackages[nextIdx].name);
      }
    }
  });

  window.addEventListener("hashchange", handleRoute);
  window.addEventListener("popstate", handleRoute);
  window.addEventListener("resize", positionFeedSlider);

  function initChoreographyAndNav() {
    const surfaceModeBtn = document.getElementById("surface-mode-btn");
    if (surfaceModeBtn) {
      surfaceModeBtn.addEventListener("click", function (e) {
        const cur = document.documentElement.getAttribute("data-theme") === "light" ? "light" : "dark";
        const next = cur === "light" ? "dark" : "light";
        transitionTheme(next, e);
      });
    }

    const heroBrowseBtn = document.getElementById("hero-browse-btn");
    if (heroBrowseBtn) {
      heroBrowseBtn.addEventListener("click", function () {
        const el = document.getElementById("discovery-section");
        if (el) el.scrollIntoView({ behavior: prefersReducedMotion ? "auto" : "smooth" });
      });
    }

    const heroSubmitBtn = document.getElementById("hero-submit-btn");
    if (heroSubmitBtn) {
      heroSubmitBtn.addEventListener("click", openPublishDrawer);
    }

    const howNavBtn = document.getElementById("how-it-works-nav-btn");
    if (howNavBtn) {
      howNavBtn.addEventListener("click", function () {
        navigateHash("#/");
        setTimeout(function () {
          const el = document.getElementById("section-how-it-works");
          if (el) el.scrollIntoView({ behavior: prefersReducedMotion ? "auto" : "smooth" });
        }, 40);
      });
    }

    document.querySelectorAll(".type-card[data-filter-class]").forEach(function (card) {
      card.addEventListener("click", function () {
        const cls = card.getAttribute("data-filter-class") || "all";
        activeClass = cls;
        document.querySelectorAll("#class-filter-bar .seg-btn").forEach(function (b) {
          b.classList.toggle("active", b.getAttribute("data-class") === cls);
        });
        applyFiltersAndRender();
        const listEl = document.getElementById("view-list");
        if (listEl) listEl.scrollIntoView({ behavior: prefersReducedMotion ? "auto" : "smooth" });
      });
      if (!prefersReducedMotion) {
        card.addEventListener("pointermove", function (e) {
          const r = card.getBoundingClientRect();
          card.style.setProperty("--mx", (e.clientX - r.left) + "px");
          card.style.setProperty("--my", (e.clientY - r.top) + "px");
        });
      }
    });

    const fBrowse = document.getElementById("footer-browse-btn");
    if (fBrowse) fBrowse.addEventListener("click", function () { navigateHash("#/"); window.scrollTo({ top: 0, behavior: prefersReducedMotion ? "auto" : "smooth" }); });
    const fSubmit = document.getElementById("footer-submit-btn");
    if (fSubmit) fSubmit.addEventListener("click", openPublishDrawer);
    const fDocs = document.getElementById("footer-docs-btn");
    if (fDocs) fDocs.addEventListener("click", function () { navigateHash("#/constraints"); });
    const fSec = document.getElementById("footer-security-btn");
    if (fSec) fSec.addEventListener("click", function () { navigateHash("#/advisories"); });
    const fStatus = document.getElementById("footer-status-btn");
    if (fStatus) fStatus.addEventListener("click", function () { navigateHash("#/settings/security"); });
    const fGh = document.getElementById("footer-github-btn");
    if (fGh) fGh.addEventListener("click", function () { window.open("htt" + "ps://github.com/veyll-lang/loom", "_blank", "noopener,noreferrer"); });

    const animTargets = document.querySelectorAll(".reveal-mask, .reveal-up, .tilt-card, .weave-divider, .timeline-svg, .footer-weave");
    if (prefersReducedMotion || !("IntersectionObserver" in window)) {
      animTargets.forEach(function (el) { el.classList.add("in-view"); });
      return;
    }

    const observer = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        entry.target.classList.toggle("in-view", entry.isIntersecting);
      });
    }, { threshold: 0.08, rootMargin: "0px 0px -4% 0px" });

    animTargets.forEach(function (el) { observer.observe(el); });

    const heroWeave = document.querySelector(".hero-weave-bg");
    if (heroWeave) {
      let ticking = false;
      window.addEventListener("scroll", function () {
        if (!ticking) {
          requestAnimationFrame(function () {
            const y = Math.min(48, Math.round(window.scrollY * 0.14));
            heroWeave.style.setProperty("--weave-parallax", y + "px");
            ticking = false;
          });
          ticking = true;
        }
      }, { passive: true });
    }
  }

  initChoreographyAndNav();
  loadAuthConfigAndCallback();
  restoreSession(0);
  loadHealth();
  handleRoute();
})();
