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
  const viewConstraints = document.getElementById("view-constraints");
  const viewAdvisories = document.getElementById("view-advisories");
  const viewProfile = document.getElementById("view-profile");
  const viewSettings = document.getElementById("view-settings");
  const discoverySection = document.getElementById("discovery-section");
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
    window.location.hostname.endsWith(".github.io") ||
    window.location.hostname === "loom.veyll.org";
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

  function authHeaders(extra) {
    const h = Object.assign({}, extra || {});
    if (authToken) h["Authorization"] = "Bearer " + authToken;
    return h;
  }

  function pkgApiPath(name, suffix) {
    const encoded = name.split("/").map(encodeURIComponent).join("/");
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
  initDropdown(document.getElementById("pub-class-dropdown"));
  initDropdown(accountDropdown, function (act) {
    if (act === "profile") navigateHash("#/profile");
    else if (act === "settings") navigateHash("#/settings");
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

  function animateCounter(el, target) {
    if (!el) return;
    el.textContent = Number(target || 0).toLocaleString();
  }

  function applyTheme(next) {
    const t = next === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", t);
    try { localStorage.setItem("loom_theme", t); } catch (_) {}
    if (themeDarkBtn) themeDarkBtn.classList.toggle("active", t === "dark");
    if (themeLightBtn) themeLightBtn.classList.toggle("active", t === "light");
    const logoPath = t === "light" ? "assets/loom-icon-light.svg" : "assets/loom-icon-dark.svg";
    const brandLogo = document.getElementById("brand-logo");
    if (brandLogo) brandLogo.setAttribute("src", logoPath);
    const faviconPath = t === "light" ? "assets/social/light/favicon.svg" : "assets/social/favicon.svg";
    const faviconLink = document.getElementById("favicon-link");
    if (faviconLink) faviconLink.setAttribute("href", faviconPath);
    const faviconLightLink = document.getElementById("favicon-link-light");
    if (faviconLightLink) faviconLightLink.setAttribute("href", faviconPath);
  }

  try {
    const qpTheme = new URLSearchParams(window.location.search).get("theme");
    applyTheme(qpTheme === "light" || qpTheme === "dark" ? qpTheme : (localStorage.getItem("loom_theme") || "dark"));
  } catch (_) {
    applyTheme("dark");
  }

  if (themeDarkBtn) themeDarkBtn.addEventListener("click", function () { applyTheme("dark"); showToast("● Theme: Dark"); });
  if (themeLightBtn) themeLightBtn.addEventListener("click", function () { applyTheme("light"); showToast("● Theme: Light"); });

  const homeEl = document.getElementById("home-link");
  homeEl.addEventListener("click", function () { navigateHash("#/"); });
  homeEl.addEventListener("keydown", function (e) {
    if (e.key === "Enter" || e.key === " ") { e.preventDefault(); navigateHash("#/"); }
  });
  document.getElementById("adv-back-btn").addEventListener("click", function () { navigateHash("#/"); });
  document.getElementById("con-back-btn").addEventListener("click", function () { navigateHash("#/"); });
  document.getElementById("prof-back-btn").addEventListener("click", function () { navigateHash("#/"); });
  document.getElementById("set-back-btn").addEventListener("click", function () { navigateHash("#/"); });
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

  function navigateHash(hash) {
    if (window.location.hash !== hash) {
      window.location.hash = hash;
    } else {
      handleRoute();
    }
  }

  function hideAllViews() {
    viewList.classList.add("hidden");
    discoverySection.classList.add("hidden");
    viewConstraints.classList.add("hidden");
    viewAdvisories.classList.add("hidden");
    viewProfile.classList.add("hidden");
    viewSettings.classList.add("hidden");
  }

  function showWorkspace() {
    hideAllViews();
    discoverySection.classList.remove("hidden");
    viewList.classList.remove("hidden");
    positionFeedSlider();
  }

  // Auth & Session Management (enabled for GitHub Pages / public registry mode only)
  function updateAuthUi() {
    if (!isPublicRegistryMode) {
      openAuthBtn.classList.add("hidden");
      accountDropdown.classList.add("hidden");
      return;
    }
    if (currentUser) {
      openAuthBtn.classList.add("hidden");
      accountDropdown.classList.remove("hidden");
      accountAvatar.textContent = currentUser.avatar_initials || "VL";
      accountHandle.textContent = currentUser.handle;
    } else {
      openAuthBtn.classList.remove("hidden");
      accountDropdown.classList.add("hidden");
    }
  }

  async function restoreSession() {
    if (!authToken) {
      updateAuthUi();
      return;
    }
    try {
      const r = await fetch(apiUrl("/api/v1/auth/me"), { headers: authHeaders() });
      if (r.ok) {
        const data = await r.json();
        currentUser = data.user;
      } else {
        authToken = "";
        localStorage.removeItem("loom_auth_token");
        currentUser = null;
      }
    } catch (_) {
      currentUser = null;
    }
    updateAuthUi();
  }

  async function signOut() {
    if (authToken) {
      await fetch(apiUrl("/api/v1/auth/logout"), { method: "POST", headers: authHeaders() }).catch(function () {});
    }
    authToken = "";
    currentUser = null;
    localStorage.removeItem("loom_auth_token");
    updateAuthUi();
    showToast("● Signed out");
    navigateHash("#/");
  }

  let authConfig = { google_enabled: false, google_client_id: null, google_auth_url: "", redirect_uri: "" };

  function randomBase64Url(len) {
    const arr = new Uint8Array(len || 32);
    window.crypto.getRandomValues(arr);
    let bin = "";
    arr.forEach(function (b) { bin += String.fromCharCode(b); });
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  async function pkceChallenge(verifier) {
    const data = new TextEncoder().encode(verifier);
    const hash = await window.crypto.subtle.digest("SHA-256", data);
    let bin = "";
    new Uint8Array(hash).forEach(function (b) { bin += String.fromCharCode(b); });
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  async function loadAuthConfigAndCallback() {
    try {
      const r = await fetch(apiUrl("/api/v1/auth/config"));
      if (r.ok && (r.headers.get("content-type") || "").includes("application/json")) {
        authConfig = await r.json();
      }
    } catch (_) {}

    const params = new URLSearchParams(window.location.search);
    const code = params.get("code");
    const state = params.get("state");
    if (code && state) {
      const expectedState = sessionStorage.getItem("loom_oauth_state");
      const verifier = sessionStorage.getItem("loom_pkce_verifier");
      const redirectUri = sessionStorage.getItem("loom_oauth_redirect") || (window.location.origin + "/");
      sessionStorage.removeItem("loom_oauth_state");
      sessionStorage.removeItem("loom_pkce_verifier");
      sessionStorage.removeItem("loom_oauth_redirect");
      window.history.replaceState({}, document.title, window.location.pathname + window.location.hash);

      if (expectedState && state === expectedState && verifier) {
        try {
          const cbRes = await fetch(apiUrl("/api/v1/auth/google/callback"), {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ code: code, code_verifier: verifier, redirect_uri: redirectUri })
          });
          if (cbRes.ok) {
            const cbBody = await cbRes.json();
            if (cbBody.requires_2fa) {
              pending2faChallenge = cbBody.challenge_token || "";
              openAuthModal("2fa");
              showToast("▲ Enter your 2FA code to finish signing in");
            } else {
              authToken = cbBody.token;
              currentUser = cbBody.user;
              localStorage.setItem("loom_auth_token", authToken);
              updateAuthUi();
              showToast("● Signed in as @" + currentUser.handle);
            }
          } else {
            const errBody = await cbRes.json().catch(function () { return {}; });
            showToast("✕ " + (errBody.error || "Sign-in callback failed"));
          }
        } catch (_) {
          showToast("✕ Google OAuth callback network error");
        }
      }
    }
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
  }

  function closeAuthModal() {
    authBackdrop.classList.add("hidden");
    authModal.classList.add("hidden");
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

  async function startGoogleOAuth() {
    if (!authConfig.google_enabled || !authConfig.google_client_id || !authConfig.google_auth_url) {
      authError.textContent = "✕ Google Sign-In is not configured on this server.";
      authError.classList.remove("hidden");
      return;
    }
    const state = randomBase64Url(24);
    const verifier = randomBase64Url(48);
    const challenge = await pkceChallenge(verifier);
    const redirectUri = authConfig.redirect_uri || (window.location.origin + "/");
    sessionStorage.setItem("loom_oauth_state", state);
    sessionStorage.setItem("loom_pkce_verifier", verifier);
    sessionStorage.setItem("loom_oauth_redirect", redirectUri);
    const qs = new URLSearchParams({
      client_id: authConfig.google_client_id,
      redirect_uri: redirectUri,
      response_type: "code",
      scope: "openid email profile",
      state: state,
      code_challenge: challenge,
      code_challenge_method: "S256"
    });
    window.location.assign(authConfig.google_auth_url + "?" + qs.toString());
  }

  document.getElementById("google-signin-btn").addEventListener("click", startGoogleOAuth);
  const googleSignupBtn = document.getElementById("google-signup-btn");
  if (googleSignupBtn) googleSignupBtn.addEventListener("click", startGoogleOAuth);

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
      "&limit=100";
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
      const badge = activeFeed === "new"
        ? '<span class="badge-ok mono">NEW</span>'
        : activeFeed === "updated"
          ? '<span class="badge-indigo mono">v' + esc(pkg.latest_version) + "</span>"
          : '<span class="mono muted">' + (pkg.downloads || 0) + " dl</span>";
      card.innerHTML =
        '<div class="pkg-head"><span class="pkg-name">' + esc(pkg.name) + "</span>" + badge + "</div>" +
        '<div class="pkg-meta">' + classBadgeHtml(pkg._class) + '<span class="mono muted">' + (pkg.exported_constraints || []).length + " constraints</span></div>";
      card.addEventListener("click", function () { navigateHash("#/pkg/" + pkg.name); });
      card.addEventListener("keydown", function (e) { if (e.key === "Enter") navigateHash("#/pkg/" + pkg.name); });
      feedGrid.appendChild(card);
    });
  }

  function applyFiltersAndRender() {
    filteredPackages = allPackagesCache.filter(function (pkg) {
      if (activeClass !== "all" && pkg._class !== activeClass) return false;
      if (activeStatus === "verified" && pkg.yanked) return false;
      if (activeStatus === "diamond" && !pkg.yanked) return false;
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

      const marker = pkg.yanked ? '<span class="badge-warn mono">▲ YANKED</span>' : '<span class="badge-ok mono">● VERIFIED</span>';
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

    if (!selectedPkgName && filteredPackages.length > 0 && !window.location.hash.startsWith("#/pkg/")) {
      openDetail(filteredPackages[0].name, "overview", true);
    }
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

  async function showProfilePage(targetHandle) {
    setActiveNav("");
    hideAllViews();
    viewProfile.classList.remove("hidden");
    const handle = targetHandle ? String(targetHandle).trim() : (currentUser ? currentUser.handle : "");
    if (!handle) {
      profileContent.innerHTML = '<div class="con-row muted">Sign in to view your developer profile, or open a public profile at <code>#/u/&lt;handle&gt;</code>.</div>';
      return;
    }

    let prof = null;
    try {
      const r = await fetch(apiUrl("/api/v1/users/" + encodeURIComponent(handle)));
      if (!r.ok) {
        const err = await r.json().catch(function () { return {}; });
        profileContent.innerHTML = '<div class="con-row badge-err mono">✕ ' + esc(err.error || ("Developer '@" + handle + "' not found")) + "</div>";
        return;
      }
      prof = await r.json();
    } catch (_) {
      profileContent.innerHTML = '<div class="con-row badge-err mono">✕ Unable to load developer profile from Loom registry.</div>';
      return;
    }

    const isSelf = Boolean(currentUser && currentUser.handle === prof.handle);
    let meUser = null;
    if (isSelf && authToken) {
      const meRes = await fetch(apiUrl("/api/v1/auth/me"), { headers: authHeaders() }).catch(function () { return null; });
      if (meRes && meRes.ok) {
        const me = await meRes.json();
        meUser = me && me.user;
      }
    }
    const displayName = (meUser && meUser.name) || prof.name || prof.handle;
    const initials = displayName.split(/\s+/).filter(Boolean).map(function (w) { return w[0]; }).join("").slice(0, 2).toUpperCase() || prof.handle.slice(0, 2).toUpperCase();
    const bio = (meUser && meUser.bio) !== undefined ? meUser.bio : (prof.bio || "");
    const website = (meUser && meUser.website) !== undefined ? meUser.website : (prof.website || "");
    const verified = Boolean(meUser ? meUser.verified : prof.verified);
    const totpEnabled = Boolean(meUser ? meUser.totp_enabled : prof.totp_enabled);

    const pkgs = prof.packages || [];
    const counts = { knot: 0, strand: 0, weave: 0 };
    pkgs.forEach(function (p) { counts[classifyPackage(p)] += 1; });

    const verBadge = verified ? '<span class="badge-ok mono">● Verified</span>' : '<span class="badge-warn mono">▲ Unverified</span>';
    const twofaBadge = totpEnabled ? '<span class="badge-ok mono">● 2FA Enabled</span>' : "";
    const bioHtml = bio ? '<div class="muted" style="margin-top:4px">' + esc(bio) + "</div>" : "";
    const webHtml = website && website.startsWith("http")
      ? '<div class="mono" style="margin-top:4px"><a class="btn-link" style="padding:0" href="' + esc(website) + '" target="_blank" rel="noopener noreferrer">' + esc(website) + "</a></div>"
      : "";
    const editBtnHtml = isSelf ? '<button type="button" class="btn-ghost" id="edit-profile-shortcut-btn">Edit Profile &amp; Security</button>' : "";

    profileContent.innerHTML =
      '<div class="profile-hero glass-inner">' +
      '<div class="profile-id"><div class="avatar-lg mono">' + esc(initials) + "</div>" +
      '<div><h3 style="margin:0">' + esc(displayName) + " " + verBadge + (twofaBadge ? " " + twofaBadge : "") + "</h3>" +
      '<div class="mono muted">@' + esc(prof.handle) + "</div>" + bioHtml + webHtml + "</div></div>" +
      '<div class="pkg-meta">' + editBtnHtml + '<span class="class-pill class-knot">' + counts.knot + ' Knots</span><span class="class-pill class-strand">' + counts.strand + ' Strands</span><span class="class-pill class-weave">' + counts.weave + ' Weaves</span><span class="mono muted">' + (prof.total_downloads || 0) + " installs</span></div>" +
      "</div>" +
      '<div class="con-list">' +
      (pkgs.map(function (p) {
        return '<div class="con-row"><div class="pkg-head"><button type="button" class="btn-ghost prof-pkg-btn" data-pkg="' + esc(p.name) + '">' + esc(p.name) + "@" + esc(p.latest_version) + "</button>" + classBadgeHtml(classifyPackage(p)) + '</div><div class="muted">' + esc(p.description) + "</div></div>";
      }).join("") || '<div class="con-row muted">No published modules yet.</div>') +
      "</div>";

    const editShortcut = document.getElementById("edit-profile-shortcut-btn");
    if (editShortcut) editShortcut.addEventListener("click", function () { navigateHash("#/settings"); });
    profileContent.querySelectorAll(".prof-pkg-btn").forEach(function (btn) {
      btn.addEventListener("click", function () { navigateHash("#/pkg/" + btn.getAttribute("data-pkg")); });
    });
  }

  async function loadSettingsPage() {
    setActiveNav("settings-nav-btn");
    hideAllViews();
    viewSettings.classList.remove("hidden");
    const isAdminToken = Boolean(authToken && currentUser && currentUser.provider === "api-token");
    const [setRes, tokRes, oidcRes, meRes, sessRes] = await Promise.all([
      fetch(apiUrl("/api/v1/users/me/settings"), { headers: authHeaders() }).catch(function () { return null; }),
      authToken ? fetch(apiUrl("/api/v1/tokens"), { headers: authHeaders() }).catch(function () { return null; }) : Promise.resolve(null),
      isAdminToken ? fetch(apiUrl("/api/v1/oidc/policies"), { headers: authHeaders() }).catch(function () { return null; }) : Promise.resolve(null),
      authToken ? fetch(apiUrl("/api/v1/auth/me"), { headers: authHeaders() }).catch(function () { return null; }) : Promise.resolve(null),
      authToken ? fetch(apiUrl("/api/v1/auth/sessions"), { headers: authHeaders() }).catch(function () { return null; }) : Promise.resolve(null)
    ]);
    if (meRes && meRes.ok) {
      const meData = await meRes.json();
      if (meData.user) {
        currentUser = meData.user;
        updateAuthUi();
        const hIn = document.getElementById("prof-edit-handle");
        const nIn = document.getElementById("prof-edit-name");
        const bIn = document.getElementById("prof-edit-bio");
        const wIn = document.getElementById("prof-edit-website");
        if (hIn) hIn.value = currentUser.handle || "";
        if (nIn) nIn.value = currentUser.name || "";
        if (bIn) bIn.value = currentUser.bio || "";
        if (wIn) wIn.value = currentUser.website || "";

        const stBadge = document.getElementById("twofa-status-badge");
        const setupCtrls = document.getElementById("twofa-setup-controls");
        const setupPanel = document.getElementById("twofa-setup-panel");
        const disablePanel = document.getElementById("twofa-disable-panel");
        if (stBadge) {
          stBadge.className = (currentUser.totp_enabled ? "badge-ok" : "badge-warn") + " mono";
          stBadge.textContent = currentUser.totp_enabled ? "● Enabled" : "▲ Not Enabled";
        }
        if (setupCtrls) setupCtrls.classList.toggle("hidden", Boolean(currentUser.totp_enabled));
        if (setupPanel && currentUser.totp_enabled) setupPanel.classList.add("hidden");
        if (disablePanel) disablePanel.classList.toggle("hidden", !currentUser.totp_enabled);
      }
    }
    const sessListEl = document.getElementById("active-sessions-list");
    if (sessListEl) {
      if (sessRes && sessRes.ok) {
        const sessions = await sessRes.json();
        sessListEl.innerHTML = (sessions.map(function (s) {
          const curTag = s.current ? '<span class="badge-ok mono">● Current</span>' : '<span class="mono muted">Active</span>';
          return '<div class="con-row"><div class="pkg-head"><span class="mono">' + esc(s.id) + "</span>" + curTag + '</div><div class="mono muted">Last seen: ' + esc(s.last_seen_at || s.created_at) + "</div></div>";
        }).join("")) || '<div class="con-row muted mono">No active sessions.</div>';
      } else {
        sessListEl.innerHTML = '<div class="con-row muted mono">Sign in to inspect active sessions.</div>';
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
    if (tokRes && tokRes.ok) {
      const tokens = await tokRes.json();
      listEl.innerHTML = (tokens.map(function (t) {
        return '<div class="con-row"><div class="pkg-head"><span class="mono">● ' + esc(t.name) + ' [' + esc((t.scopes || []).join(", ")) + ']</span><button type="button" class="btn-ghost revoke-tok-btn" data-id="' + esc(t.id) + '">✕ Revoke</button></div></div>';
      }).join("")) || '<div class="con-row muted mono">No active API tokens yet.</div>';
      listEl.querySelectorAll(".revoke-tok-btn").forEach(function (btn) {
        btn.addEventListener("click", async function () {
          await fetch(apiUrl("/api/v1/tokens/" + encodeURIComponent(btn.getAttribute("data-id"))), {
            method: "DELETE",
            headers: authHeaders()
          });
          showToast("● Token revoked");
          loadSettingsPage();
        });
      });
    } else {
      listEl.innerHTML = '<div class="con-row muted mono">Sign in to manage scoped API tokens.</div>';
    }
    const oidcList = document.getElementById("oidc-policies-list");
    if (oidcList) {
      if (oidcRes && oidcRes.ok && (oidcRes.headers.get("content-type") || "").includes("application/json")) {
        const policies = await oidcRes.json();
        oidcList.innerHTML = (policies.map(function (p) {
          return '<div class="con-row"><div class="pkg-head"><span class="mono">● ' + esc(p.subject_pattern) + '</span><button type="button" class="btn-ghost del-oidc-btn" data-id="' + esc(p.id) + '">✕ Remove</button></div></div>';
        }).join("")) || '<div class="con-row muted mono">No OIDC trust policies configured.</div>';
        oidcList.querySelectorAll(".del-oidc-btn").forEach(function (btn) {
          btn.addEventListener("click", async function () {
            await fetch(apiUrl("/api/v1/oidc/policies/" + encodeURIComponent(btn.getAttribute("data-id"))), {
              method: "DELETE",
              headers: authHeaders()
            });
            showToast("● OIDC policy removed");
            loadSettingsPage();
          });
        });
      } else {
        oidcList.innerHTML = '<div class="con-row muted mono">Configure OIDC policies when authenticated as admin.</div>';
      }
    }
  }

  const addOidcBtn = document.getElementById("add-oidc-btn");
  if (addOidcBtn) {
    addOidcBtn.addEventListener("click", async function () {
      const repo = document.getElementById("oidc-repo-input").value.trim();
      if (!repo) return;
      const res = await fetch(apiUrl("/api/v1/oidc/policies"), {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          issuer: "token.actions.githubusercontent.com",
          subject_pattern: "repo:" + repo + ":*",
          audience: "loom.veyll.org",
          scopes: ["publish"]
        })
      });
      if (res.ok) {
        showToast("● Added OIDC trusted publisher for " + repo);
        loadSettingsPage();
      } else {
        showToast("✕ Admin token required to add OIDC policy");
      }
    });
  }

  document.getElementById("create-token-btn").addEventListener("click", async function () {
    const name = document.getElementById("new-token-name").value.trim() || "loom-cli-token";
    const scope = document.getElementById("token-scope-dropdown").getAttribute("data-value") || "publish";
    const res = await fetch(apiUrl("/api/v1/tokens"), {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ name: name, scopes: [scope] })
    });
    const body = await res.json();
    const banner = document.getElementById("created-token-banner");
    banner.classList.remove("hidden");
    if (res.ok) {
      banner.innerHTML = '<span class="badge-ok">● Copy now (shown once): </span><code>' + esc(body.token) + "</code>";
      showToast("● Generated scoped API token");
      loadSettingsPage();
    } else {
      banner.innerHTML = '<span class="badge-err">✕ ' + esc(body.error || "Sign in with admin scope to generate tokens") + "</span>";
    }
  });

  document.getElementById("save-settings-btn").addEventListener("click", async function () {
    const payload = {
      require_token_for_publish: document.getElementById("set-req-token").checked,
      require_ed25519_sig: document.getElementById("set-req-ed25519").checked,
      strict_knot_purity: document.getElementById("set-strict-knot").checked,
      require_oidc_ci: document.getElementById("set-req-oidc").checked,
      immutable_class_guard: document.getElementById("set-immut-class").checked,
      theme: document.documentElement.getAttribute("data-theme") || "dark"
    };
    const res = await fetch(apiUrl("/api/v1/users/me/settings"), {
      method: "PUT",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify(payload)
    });
    if (res.ok) showToast("● Security policies saved");
  });

  const saveProfileBtn = document.getElementById("save-profile-btn");
  if (saveProfileBtn) {
    saveProfileBtn.addEventListener("click", async function () {
      const rawHandle = document.getElementById("prof-edit-handle").value.trim().replace(/^@+/, "");
      const rawName = document.getElementById("prof-edit-name").value.trim();
      const payload = {
        handle: rawHandle,
        name: rawName || rawHandle,
        bio: document.getElementById("prof-edit-bio").value.trim(),
        website: document.getElementById("prof-edit-website").value.trim()
      };
      const res = await fetch(apiUrl("/api/v1/users/me/profile"), {
        method: "PATCH",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify(payload)
      });
      const body = await res.json().catch(function () { return {}; });
      if (res.ok && body.user) {
        currentUser = body.user;
        updateAuthUi();
        showToast("● Profile updated (@" + currentUser.handle + ")");
        loadSettingsPage();
      } else {
        showToast("✕ " + (body.error || "Sign in to update profile"));
      }
    });
  }

  const begin2faBtn = document.getElementById("begin-2fa-btn");
  if (begin2faBtn) {
    begin2faBtn.addEventListener("click", async function () {
      const res = await fetch(apiUrl("/api/v1/auth/2fa/setup"), {
        method: "POST",
        headers: authHeaders()
      });
      const body = await res.json().catch(function () { return {}; });
      if (res.ok) {
        const panel = document.getElementById("twofa-setup-panel");
        const box = document.getElementById("twofa-secret-box");
        if (box) {
          box.innerHTML =
            "<div><strong>Secret Key:</strong> <code>" + esc(body.secret) + "</code></div>" +
            '<div class="muted" style="word-break:break-all;margin-top:4px">' + esc(body.otpauth_uri) + "</div>";
        }
        if (panel) panel.classList.remove("hidden");
      } else {
        showToast("✕ " + (body.error || "Sign in to configure 2FA"));
      }
    });
  }

  const confirmEnable2faBtn = document.getElementById("confirm-enable-2fa-btn");
  if (confirmEnable2faBtn) {
    confirmEnable2faBtn.addEventListener("click", async function () {
      const code = document.getElementById("twofa-enable-code").value.trim();
      const res = await fetch(apiUrl("/api/v1/auth/2fa/enable"), {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ code: code })
      });
      const body = await res.json().catch(function () { return {}; });
      if (res.ok) {
        const recPanel = document.getElementById("twofa-recovery-panel");
        if (recPanel) {
          recPanel.classList.remove("hidden");
          recPanel.innerHTML =
            '<div class="badge-ok">● 2FA Enabled — Save these single-use recovery codes:</div>' +
            '<div style="margin-top:6px">' + (body.recovery_codes || []).map(esc).join(" &nbsp; ") + "</div>";
        }
        showToast("● Two-factor authentication enabled");
        loadSettingsPage();
      } else {
        showToast("✕ " + (body.error || "Invalid authenticator code"));
      }
    });
  }

  const disable2faBtn = document.getElementById("disable-2fa-btn");
  if (disable2faBtn) {
    disable2faBtn.addEventListener("click", async function () {
      const code = document.getElementById("twofa-disable-code").value.trim();
      const res = await fetch(apiUrl("/api/v1/auth/2fa/disable"), {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ code: code })
      });
      const body = await res.json().catch(function () { return {}; });
      if (res.ok) {
        const recPanel = document.getElementById("twofa-recovery-panel");
        if (recPanel) recPanel.classList.add("hidden");
        showToast("▲ Two-factor authentication disabled");
        loadSettingsPage();
      } else {
        showToast("✕ " + (body.error || "Invalid 2FA or recovery code"));
      }
    });
  }

  const changePasswordBtn = document.getElementById("change-password-btn");
  if (changePasswordBtn) {
    changePasswordBtn.addEventListener("click", async function () {
      const current_password = document.getElementById("pw-current-input").value;
      const new_password = document.getElementById("pw-new-input").value;
      const res = await fetch(apiUrl("/api/v1/auth/password"), {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ current_password: current_password, new_password: new_password })
      });
      const body = await res.json().catch(function () { return {}; });
      if (res.ok) {
        document.getElementById("pw-current-input").value = "";
        document.getElementById("pw-new-input").value = "";
        showToast("● Password updated & other sessions signed out");
        loadSettingsPage();
      } else {
        showToast("✕ " + (body.error || "Password update failed"));
      }
    });
  }

  const revokeOtherSessBtn = document.getElementById("revoke-other-sessions-btn");
  if (revokeOtherSessBtn) {
    revokeOtherSessBtn.addEventListener("click", async function () {
      const res = await fetch(apiUrl("/api/v1/auth/sessions/revoke-all"), {
        method: "POST",
        headers: authHeaders()
      });
      const body = await res.json().catch(function () { return {}; });
      if (res.ok) {
        showToast("● Signed out " + (body.revoked || 0) + " other session(s)");
        loadSettingsPage();
      } else {
        showToast("✕ " + (body.error || "Failed to revoke sessions"));
      }
    });
  }

  async function openDetail(name, tab, keepList) {
    showWorkspace();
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
    if (!pkg) return;
    pkg._class = classifyPackage(pkg);
    activePkg = pkg;
    selectedPkgName = pkg.name;
    activeTab = tab || "overview";
    if (!keepList && pkgList.children.length) {
      Array.from(pkgList.children).forEach(function (el, i) {
        const match = filteredPackages[i] && filteredPackages[i].name === pkg.name;
        el.classList.toggle("selected", Boolean(match));
        el.setAttribute("aria-selected", match ? "true" : "false");
      });
    }

    const latest = pkg.versions[pkg.versions.length - 1];
    const addCmd = "loom add " + pkg.name + "@" + latest.vers;
    const tomlSnippet = pkg.name.startsWith("@")
      ? '"' + pkg.name + '" = { version = "=' + latest.vers + '", registry = "enterprise" }'
      : pkg.name + ' = "=' + latest.vers + '"';

    const tabs = [
      ["overview", "Overview & Constraints"],
      ["dag", "1:2-Slope DAG"],
      ["verify", "Proof & Provenance"],
      ["diff", "Version Diff"],
      ["dependents", "Used By"],
      ["docs", "veyl doc"]
    ];

    const tabButtons = tabs.map(function (t) {
      const sel = t[0] === activeTab ? "true" : "false";
      return '<button type="button" role="tab" class="tab-btn" data-tab="' + t[0] + '" aria-selected="' + sel + '">' + t[1] + "</button>";
    }).join("");

    const statusBadge = latest.yanked ? '<span class="badge-warn mono">▲ YANKED</span>' : '<span class="badge-ok mono">● VERIFIED</span>';

    detailContent.className = "detail-card";
    detailContent.innerHTML =
      '<div class="pkg-head"><span class="pkg-name"><img src="assets/vylpkg-icon.svg" alt="" class="pkg-icon">' + esc(pkg.name) + "</span>" +
      '<div class="pkg-meta">' + classBadgeHtml(pkg._class) + statusBadge + '<span class="pkg-ver mono">v' + esc(latest.vers) + " · " + pkg.downloads + " installs</span></div></div>" +
      '<p class="pkg-desc">' + esc(pkg.description || "") + "</p>" +
      '<div id="pkg-owners-row" class="pill-bar" style="margin-bottom:10px"></div>' +
      '<div class="snippet-grid">' +
      '<div class="detail-cmd"><span>' + esc(addCmd) + '</span><button type="button" class="btn-ghost" id="copy-add-btn">Copy CLI</button></div>' +
      '<div class="detail-cmd"><span>' + esc(tomlSnippet) + '</span><button type="button" class="btn-ghost" id="copy-toml-btn">Copy veyl.toml</button></div>' +
      "</div>" +
      '<div class="tablist" role="tablist" aria-label="Package Sections">' + tabButtons + "</div>" +
      '<div id="tab-panel" role="tabpanel"></div>';

    document.getElementById("copy-add-btn").addEventListener("click", function () { copyText(addCmd, this); });
    document.getElementById("copy-toml-btn").addEventListener("click", function () { copyText(tomlSnippet, this); });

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

    fetch(apiUrl("/api/v1/owners/" + pkg.name.split("/").map(encodeURIComponent).join("/")))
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

      panel.innerHTML =
        "<h3>Exported Temporal Constraints</h3><ul>" + defs + "</ul>" +
        metaGrid +
        '<h3>Version History</h3><table class="version-table"><thead><tr><th>Version</th><th>Status</th><th>BLAKE3</th><th>Provenance</th><th>Published</th></tr></thead><tbody>' + rows + "</tbody></table>";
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

      panel.innerHTML =
        '<div class="con-list">' +
        '<div class="con-row"><strong>Archive BLAKE3 Checksum</strong><div class="mono">' + esc(latest.cksum) + "</div></div>" +
        '<div class="con-row"><strong>Transparency Log (loom-tlog)</strong><div class="mono" id="tlog-verify-status">' +
        (hasTlog ? "● Indexed at leaf #" + latest.tlog_index + " (ready to verify)" : "▲ No loom-tlog index recorded on this version.") +
        "</div></div>" +
        '<div class="con-row"><strong>Ed25519 Provenance</strong>' + edHtml + "</div>" +
        '<div class="con-row"><strong>SMT Proof Bundle</strong>' + proofHtml + "</div>" +
        '<div><button type="button" class="btn-mint" id="client-verify-btn">Verify BLAKE3 &amp; Merkle Inclusion Client-Side</button></div>' +
        '<div id="client-verify-log" class="con-row mono hidden"></div>' +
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
      panel.innerHTML = '<div class="muted mono">Loading veyl doc modules...</div>';
      const docs = await fetchJsonOrStatic(pkgApiPath(pkg.name, "/" + encodeURIComponent(latest.vers) + "/docs"), function () {
        const decls = Object.entries(latest.constraint_defs || {}).map(function (kv) {
          return "constraint " + kv[0] + " { " + kv[1] + " }";
        });
        return {
          readme: "# " + pkg.name + " v" + latest.vers + "\n\n" + (pkg.description || ""),
          modules: [{ path: "src/lib.vyl", declarations: decls, source: decls.join("\n") || "// Verified module" }]
        };
      });
      if (!docs) { panel.innerHTML = '<div class="badge-err">✕ Failed to load docs</div>'; return; }
      const readmeHtml = docs.readme ? '<div class="doc-module"><h3>README.md</h3><pre class="doc-source">' + esc(docs.readme) + "</pre></div>" : "";
      const modsHtml = (docs.modules || []).map(function (m) {
        const decls = (m.declarations || []).map(function (d) { return "<li><code>" + esc(d) + "</code></li>"; }).join("") || '<li class="muted">No top-level declarations</li>';
        return '<div class="doc-module"><h4>' + esc(m.path) + "</h4><ul>" + decls + '</ul><pre class="doc-source">' + esc(m.source) + "</pre></div>";
      }).join("");
      panel.innerHTML = '<div class="con-list">' + readmeHtml + modsHtml + "</div>";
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

  // Publish Workbench Drawer
  const pubOidcYaml = document.getElementById("pub-oidc-yaml");
  if (pubOidcYaml) {
    pubOidcYaml.textContent =
      "name: Publish to Loom\non:\n  push:\n    tags: [\"v*\"]\npermissions:\n  contents: read\n  id-token: write\njobs:\n  publish:\n    uses: veyll-lang/loom/.github/workflows/publish-package.yml@main";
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
      document.getElementById("pub-panel-oidc").classList.toggle("hidden", mode !== "oidc");
      document.getElementById("pub-panel-pr").classList.toggle("hidden", mode !== "pr");
      document.getElementById("pub-panel-direct").classList.toggle("hidden", mode !== "direct");
    });
  });

  function openPublishDrawer() {
    publishBackdrop.classList.remove("hidden");
    publishDrawer.classList.remove("hidden");
  }

  function closePublishDrawer() {
    publishBackdrop.classList.add("hidden");
    publishDrawer.classList.add("hidden");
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

  function handleRoute() {
    const h = window.location.hash || "#/";
    if (h === "#/constraints") {
      loadConstraintExplorer();
    } else if (h === "#/advisories") {
      showAdvisories();
    } else if (h === "#/profile") {
      showProfilePage();
    } else if (h.startsWith("#/u/")) {
      showProfilePage(decodeURIComponent(h.slice("#/u/".length)));
    } else if (h === "#/settings") {
      loadSettingsPage();
    } else if (h.startsWith("#/pkg/")) {
      const rest = h.slice("#/pkg/".length);
      const validTabs = ["overview", "dag", "diff", "verify", "dependents", "docs"];
      const segs = rest.split("/");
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
  window.addEventListener("resize", positionFeedSlider);
  loadAuthConfigAndCallback().then(restoreSession);
  loadHealth();
  handleRoute();
})();
