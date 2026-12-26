(function () {
  const searchInput = document.getElementById("search-input");
  const constraintInput = document.getElementById("constraint-input");
  const searchBtn = document.getElementById("search-btn");
  const pkgList = document.getElementById("package-list");
  const pkgCount = document.getElementById("pkg-count");
  const pillBar = document.getElementById("constraint-pills");
  const viewList = document.getElementById("view-list");
  const viewDetail = document.getElementById("view-detail");
  const viewAdvisories = document.getElementById("view-advisories");
  const detailContent = document.getElementById("detail-content");
  const advisoriesList = document.getElementById("advisories-list");
  const healthPill = document.getElementById("health-pill");
  const themeToggle = document.getElementById("theme-toggle");

  function esc(str) {
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  themeToggle.addEventListener("click", function () {
    const html = document.documentElement;
    const next = html.getAttribute("data-theme") === "dark" ? "light" : "dark";
    html.setAttribute("data-theme", next);
    themeToggle.textContent = "Theme: " + (next === "dark" ? "Dark" : "Light");
  });

  document.getElementById("home-link").addEventListener("click", showList);
  document.getElementById("back-btn").addEventListener("click", showList);
  document.getElementById("adv-back-btn").addEventListener("click", showList);
  document.getElementById("advisories-btn").addEventListener("click", showAdvisories);
  searchBtn.addEventListener("click", loadPackages);
  searchInput.addEventListener("keydown", function (e) { if (e.key === "Enter") loadPackages(); });
  constraintInput.addEventListener("keydown", function (e) { if (e.key === "Enter") loadPackages(); });

  function showList() {
    viewDetail.classList.add("hidden");
    viewAdvisories.classList.add("hidden");
    viewList.classList.remove("hidden");
  }

  async function loadHealth() {
    try {
      const r = await fetch("/health");
      const data = await r.json();
      healthPill.textContent = "● " + data.package_count + " pkgs / " + data.version_count + " vers";
    } catch (_) {
      healthPill.textContent = "✕ Offline";
      healthPill.classList.add("badge-err");
    }
  }

  async function loadPackages() {
    showList();
    const q = encodeURIComponent(searchInput.value.trim());
    const c = encodeURIComponent(constraintInput.value.trim());
    const url = "/api/v1/packages?q=" + q + (c ? "&constraint=" + c : "") + "&limit=50";
    const r = await fetch(url);
    const data = await r.json();
    pkgCount.textContent = data.total + " package" + (data.total === 1 ? "" : "s");

    const allConstraints = new Set();
    pkgList.innerHTML = "";
    for (const pkg of data.packages) {
      for (const ec of pkg.exported_constraints || []) allConstraints.add(ec);
      const card = document.createElement("div");
      card.className = "pkg-card";
      const marker = pkg.yanked ? '<span class="badge-warn">▲ yanked</span>' : '<span class="badge-ok">● verified</span>';
      const chips = (pkg.exported_constraints || []).map(function (cName) {
        return '<span class="constraint-chip">' + esc(cName) + '</span>';
      }).join("");
      const proofBadge = pkg.proof_verified ? '<span class="badge-ok mono">● Proof</span>' : '';
      card.innerHTML =
        '<div class="pkg-head"><span class="pkg-name"><img src="/assets/vylpkg-icon.svg" alt="" class="pkg-icon">' + esc(pkg.name) + '</span><span class="pkg-ver">v' + esc(pkg.latest_version) + '</span></div>' +
        '<p class="pkg-desc">' + esc(pkg.description || "No description provided.") + '</p>' +
        '<div class="pkg-meta">' + marker + proofBadge + chips + '</div>';
      card.addEventListener("click", function () { openDetail(pkg.name); });
      pkgList.appendChild(card);
    }

    pillBar.innerHTML = "";
    for (const cName of Array.from(allConstraints).sort()) {
      const chip = document.createElement("button");
      chip.type = "button";
      chip.className = "constraint-chip";
      chip.textContent = cName;
      chip.addEventListener("click", function () {
        constraintInput.value = cName;
        loadPackages();
      });
      pillBar.appendChild(chip);
    }
  }

  async function openDetail(name) {
    const encoded = name.split("/").map(encodeURIComponent).join("/");
    const r = await fetch("/api/v1/packages/" + encoded);
    if (!r.ok) return;
    const pkg = await r.json();
    viewList.classList.add("hidden");
    viewAdvisories.classList.add("hidden");
    viewDetail.classList.remove("hidden");

    const latest = pkg.versions[pkg.versions.length - 1];
    const rows = pkg.versions.slice().reverse().map(function (v) {
      const st = v.yanked
        ? '<span class="badge-warn">▲ Yanked</span>'
        : '<span class="badge-ok">● Published</span>';
      const provParts = [];
      if (v.attestation) provParts.push('● Ed25519');
      if (v.proof_receipt_hash) provParts.push('● Proof');
      const prov = provParts.length
        ? '<span class="badge-ok mono">' + provParts.join(' · ') + '</span>'
        : '<span class="muted mono">—</span>';
      return '<tr><td class="mono">' + esc(v.vers) + '</td><td>' + st + '</td><td class="mono">' + esc(v.cksum.slice(0, 22)) + '…</td><td>' + prov + '</td><td class="mono">' + esc(v.published_at) + '</td></tr>';
    }).join("");

    const depsSvg = renderDagSvg(pkg.name, latest);
    const defs = Object.entries(latest.constraint_defs || {}).map(function (kv) {
      return '<li><span class="mono badge-ok">' + esc(kv[0]) + '</span>: <code class="mono">' + esc(kv[1]) + '</code></li>';
    }).join("") || '<li class="muted">Exported from .vyl sources: ' + esc((latest.exported_constraints || []).join(", ") || "none") + '</li>';

    const addCmd = 'loom add ' + pkg.name + '@' + latest.vers;
    detailContent.innerHTML =
      '<div class="detail-card">' +
      '<div class="pkg-head"><span class="pkg-name"><img src="/assets/vylpkg-icon.svg" alt="" class="pkg-icon">' + esc(pkg.name) + '</span><span class="pkg-ver mono">v' + esc(latest.vers) + ' · ' + pkg.downloads + ' downloads</span></div>' +
      '<p class="pkg-desc">' + esc(pkg.description || "") + '</p>' +
      '<div class="detail-cmd"><span>' + esc(addCmd) + '</span><div class="topbar-actions"><button type="button" class="btn-ghost" id="copy-add-btn">Copy</button><span class="mono badge-ok">' + esc(latest.cksum.slice(0, 22)) + '…</span></div></div>' +
      '<h3>Exported Temporal Constraints</h3><ul>' + defs + '</ul>' +
      '<h3>Dependency &amp; Constraint DAG</h3><div class="dag-box">' + depsSvg + '</div>' +
      '<h3>Version History</h3><table class="version-table"><thead><tr><th>Version</th><th>Status</th><th>BLAKE3</th><th>Provenance</th><th>Published</th></tr></thead><tbody>' + rows + '</tbody></table>' +
      '</div>';

    const copyBtn = document.getElementById("copy-add-btn");
    if (copyBtn) {
      copyBtn.addEventListener("click", function () {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(addCmd).then(function () {
            copyBtn.textContent = "● Copied";
          });
        }
      });
    }
  }

  function renderDagSvg(rootName, entry) {
    const deps = entry.deps || [];
    const h = Math.max(80, 40 + deps.length * 46);
    let nodes = '<rect x="16" y="20" width="160" height="36" rx="4" fill="#151923" stroke="#34D399" stroke-width="1.5"/>' +
                '<text x="96" y="42" text-anchor="middle" fill="#F1F3F7" font-family="monospace" font-size="12">' + esc(rootName) + '@' + esc(entry.vers) + '</text>';
    deps.forEach(function (d, idx) {
      const y = 20 + idx * 46;
      nodes += '<line x1="176" y1="38" x2="250" y2="' + (y + 18) + '" stroke="#5B6BF8" stroke-width="1.5"/>' +
               '<rect x="250" y="' + y + '" width="240" height="36" rx="4" fill="#151923" stroke="#232A3B" stroke-width="1"/>' +
               '<text x="262" y="' + (y + 22) + '" fill="#F1F3F7" font-family="monospace" font-size="12">' + esc(d.name) + ' ' + esc(d.req) + ' [' + esc((d.required_constraints || []).join(",")) + ']</text>';
    });
    return '<svg width="520" height="' + h + '" xmlns="http://www.w3.org/2000/svg">' + nodes + '</svg>';
  }

  async function showAdvisories() {
    viewList.classList.add("hidden");
    viewDetail.classList.add("hidden");
    viewAdvisories.classList.remove("hidden");
    const r = await fetch("/api/v1/advisories");
    const advs = await r.json();
    if (!advs.length) {
      advisoriesList.innerHTML = '<div class="detail-card"><span class="badge-ok">● No active security or soundness advisories.</span></div>';
      return;
    }
    advisoriesList.innerHTML = advs.map(function (a) {
      return '<div class="adv-card"><div class="pkg-head"><strong class="mono badge-err">✕ ' + esc(a.id) + ' · ' + esc(a.package) + ' (' + esc(a.affected_versions) + ')</strong><span class="mono">' + esc(a.severity) + '</span></div><p>' + esc(a.title) + ' — ' + esc(a.description) + '</p></div>';
    }).join("");
  }

  document.addEventListener("keydown", function (e) {
    if (e.key === "/" && document.activeElement !== searchInput && document.activeElement !== constraintInput) {
      e.preventDefault();
      searchInput.focus();
    } else if (e.key === "Escape") {
      showList();
    }
  });

  loadHealth();
  loadPackages();
})();
