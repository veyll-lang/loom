(function () {
  const searchInput = document.getElementById("search-input");
  const constraintInput = document.getElementById("constraint-input");
  const searchBtn = document.getElementById("search-btn");
  const pkgList = document.getElementById("package-list");
  const pkgCount = document.getElementById("pkg-count");
  const pillBar = document.getElementById("constraint-pills");
  const viewList = document.getElementById("view-list");
  const viewConstraints = document.getElementById("view-constraints");
  const viewDetail = document.getElementById("view-detail");
  const viewAdvisories = document.getElementById("view-advisories");
  const detailContent = document.getElementById("detail-content");
  const advisoriesList = document.getElementById("advisories-list");
  const conExplorerInput = document.getElementById("constraint-explorer-input");
  const conExplorerList = document.getElementById("constraint-explorer-list");
  const healthPill = document.getElementById("health-pill");
  const themeToggle = document.getElementById("theme-toggle");

  let activePkg = null;
  let activeTab = "overview";

  function esc(str) {
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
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
        setTimeout(function () { btn.textContent = orig; }, 1400);
      });
    }
  }

  themeToggle.addEventListener("click", function () {
    const html = document.documentElement;
    const next = html.getAttribute("data-theme") === "dark" ? "light" : "dark";
    html.setAttribute("data-theme", next);
    themeToggle.textContent = "Theme: " + (next === "dark" ? "Dark" : "Light");
  });

  const homeEl = document.getElementById("home-link");
  homeEl.addEventListener("click", function () { navigateHash("#/"); });
  homeEl.addEventListener("keydown", function (e) {
    if (e.key === "Enter" || e.key === " ") { e.preventDefault(); navigateHash("#/"); }
  });
  document.getElementById("back-btn").addEventListener("click", function () { navigateHash("#/"); });
  document.getElementById("adv-back-btn").addEventListener("click", function () { navigateHash("#/"); });
  document.getElementById("con-back-btn").addEventListener("click", function () { navigateHash("#/"); });
  document.getElementById("constraints-btn").addEventListener("click", function () { navigateHash("#/constraints"); });
  document.getElementById("advisories-btn").addEventListener("click", function () { navigateHash("#/advisories"); });
  searchBtn.addEventListener("click", loadPackages);
  searchInput.addEventListener("keydown", function (e) { if (e.key === "Enter") loadPackages(); });
  constraintInput.addEventListener("keydown", function (e) { if (e.key === "Enter") loadPackages(); });
  conExplorerInput.addEventListener("input", loadConstraintExplorer);

  function navigateHash(hash) {
    if (window.location.hash !== hash) {
      window.location.hash = hash;
    } else {
      handleRoute();
    }
  }

  function hideAllViews() {
    viewList.classList.add("hidden");
    viewConstraints.classList.add("hidden");
    viewDetail.classList.add("hidden");
    viewAdvisories.classList.add("hidden");
  }

  function showList() {
    hideAllViews();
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
      card.tabIndex = 0;
      const marker = pkg.yanked ? '<span class="badge-warn">▲ yanked</span>' : '<span class="badge-ok">● verified</span>';
      const chips = (pkg.exported_constraints || []).map(function (cName) {
        return '<span class="constraint-chip">' + esc(cName) + '</span>';
      }).join("");
      const proofBadge = pkg.proof_verified ? '<span class="badge-ok mono">● Proof</span>' : '';
      card.innerHTML =
        '<div class="pkg-head"><span class="pkg-name"><img src="/assets/vylpkg-icon.svg" alt="" class="pkg-icon">' + esc(pkg.name) + '</span><span class="pkg-ver">v' + esc(pkg.latest_version) + '</span></div>' +
        '<p class="pkg-desc">' + esc(pkg.description || "No description provided.") + '</p>' +
        '<div class="pkg-meta">' + marker + proofBadge + chips + '</div>';
      card.addEventListener("click", function () { navigateHash("#/pkg/" + pkg.name); });
      card.addEventListener("keydown", function (e) {
        if (e.key === "Enter") navigateHash("#/pkg/" + pkg.name);
      });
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

  async function loadConstraintExplorer() {
    hideAllViews();
    viewConstraints.classList.remove("hidden");
    const q = encodeURIComponent(conExplorerInput.value.trim());
    const r = await fetch("/api/v1/constraints?q=" + q + "&limit=200");
    if (!r.ok) return;
    const rows = await r.json();
    if (!rows.length) {
      conExplorerList.innerHTML = '<div class="con-row muted">No matching temporal constraints found.</div>';
      return;
    }
    conExplorerList.innerHTML = rows.map(function (item) {
      const badge = item.proof_verified ? '<span class="badge-ok mono">● Proof</span>' : '<span class="badge-warn mono">▲ Unproven</span>';
      return '<div class="con-row">' +
        '<div class="pkg-head"><span class="mono badge-ok">' + esc(item.constraint) + '</span><span>' + badge + ' · <button type="button" class="btn-ghost con-pkg-btn" data-pkg="' + esc(item.package) + '">' + esc(item.package) + '@' + esc(item.version) + '</button></span></div>' +
        '<div class="mono muted">' + esc(item.expression || "(exported in .vyl)") + '</div>' +
        '</div>';
    }).join("");
    conExplorerList.querySelectorAll(".con-pkg-btn").forEach(function (btn) {
      btn.addEventListener("click", function () {
        navigateHash("#/pkg/" + btn.getAttribute("data-pkg"));
      });
    });
  }

  async function openDetail(name, tab) {
    const r = await fetch(pkgApiPath(name));
    if (!r.ok) return;
    const pkg = await r.json();
    activePkg = pkg;
    activeTab = tab || "overview";

    hideAllViews();
    viewDetail.classList.remove("hidden");

    const latest = pkg.versions[pkg.versions.length - 1];
    const addCmd = "loom add " + pkg.name + "@" + latest.vers;
    const tomlSnippet = pkg.name.startsWith("@")
      ? '"' + pkg.name + '" = { version = "=' + latest.vers + '", registry = "enterprise" }'
      : pkg.name + ' = "=' + latest.vers + '"';

    const tabs = [
      ["overview", "Overview & Versions"],
      ["dag", "1:2-Slope DAG"],
      ["diff", "Version Diff"],
      ["verify", "Verify Proof / Tlog"],
      ["dependents", "Used By"],
      ["docs", "veyl doc"]
    ];

    const tabButtons = tabs.map(function (t) {
      const sel = t[0] === activeTab ? "true" : "false";
      return '<button type="button" role="tab" class="tab-btn" data-tab="' + t[0] + '" aria-selected="' + sel + '">' + t[1] + '</button>';
    }).join("");

    detailContent.innerHTML =
      '<div class="detail-card">' +
      '<div class="pkg-head"><span class="pkg-name"><img src="/assets/vylpkg-icon.svg" alt="" class="pkg-icon">' + esc(pkg.name) + '</span><span class="pkg-ver mono">v' + esc(latest.vers) + ' · ' + pkg.downloads + ' downloads</span></div>' +
      '<p class="pkg-desc">' + esc(pkg.description || "") + '</p>' +
      '<div class="snippet-grid">' +
      '<div class="detail-cmd"><span>' + esc(addCmd) + '</span><button type="button" class="btn-ghost" id="copy-add-btn">Copy CLI</button></div>' +
      '<div class="detail-cmd"><span>' + esc(tomlSnippet) + '</span><button type="button" class="btn-ghost" id="copy-toml-btn">Copy veyl.toml</button></div>' +
      '</div>' +
      '<div class="tablist" role="tablist" aria-label="Package Sections">' + tabButtons + '</div>' +
      '<div id="tab-panel" role="tabpanel"></div>' +
      '</div>';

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
        return '<li><span class="mono badge-ok">' + esc(kv[0]) + '</span>: <code class="mono">' + esc(kv[1]) + "</code></li>";
      }).join("") || '<li class="muted">Exported from .vyl sources: ' + esc((latest.exported_constraints || []).join(", ") || "none") + "</li>";

      panel.innerHTML =
        "<h3>Exported Temporal Constraints</h3><ul>" + defs + "</ul>" +
        '<h3>Version History</h3><table class="version-table"><thead><tr><th>Version</th><th>Status</th><th>BLAKE3</th><th>Provenance</th><th>Published</th></tr></thead><tbody>' + rows + "</tbody></table>";
      return;
    }

    if (tab === "dag") {
      panel.innerHTML = '<div class="muted mono">Loading 1:2-slope dependency graph...</div>';
      const r = await fetch(pkgApiPath(pkg.name, "/" + encodeURIComponent(latest.vers) + "/graph"));
      if (!r.ok) { panel.innerHTML = '<div class="badge-err">✕ Failed to load graph</div>'; return; }
      const graph = await r.json();
      renderInteractiveDag(panel, graph);
      return;
    }

    if (tab === "diff") {
      const opts = pkg.versions.map(function (v) { return '<option value="' + esc(v.vers) + '">' + esc(v.vers) + "</option>"; }).join("");
      const fromDefault = pkg.versions.length >= 2 ? pkg.versions[pkg.versions.length - 2].vers : latest.vers;
      panel.innerHTML =
        '<div class="diff-controls">' +
        '<label class="mono">From <select id="diff-from" class="diff-select">' + opts + "</select></label>" +
        '<label class="mono">To <select id="diff-to" class="diff-select">' + opts + "</select></label>" +
        '<button type="button" class="btn-primary" id="run-diff-btn">Compare</button>' +
        "</div><div id=\"diff-output\"></div>";
      const fromSel = document.getElementById("diff-from");
      const toSel = document.getElementById("diff-to");
      fromSel.value = fromDefault;
      toSel.value = latest.vers;

      async function loadDiff() {
        const out = document.getElementById("diff-output");
        out.innerHTML = '<div class="muted mono">Computing semantic &amp; source diff...</div>';
        const dr = await fetch(pkgApiPath(pkg.name, "/diff?from=" + encodeURIComponent(fromSel.value) + "&to=" + encodeURIComponent(toSel.value)));
        if (!dr.ok) { out.innerHTML = '<div class="badge-err">✕ Diff failed</div>'; return; }
        const diff = await dr.json();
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
          return '<div class="diff-file"><div class="diff-file-head">' + esc(fd.path) + '</div><div class="diff-lines">' + linesHtml + "</div></div>";
        }).join("") || '<div class="muted mono">● Identical source files between selected versions.</div>';
        out.innerHTML = '<div style="margin-bottom:10px">' + badge + "</div>" + filesHtml;
      }

      document.getElementById("run-diff-btn").addEventListener("click", loadDiff);
      loadDiff();
      return;
    }

    if (tab === "verify") {
      panel.innerHTML = '<div class="muted mono">Verifying Merkle transparency log &amp; provenance...</div>';
      let tlogHtml = '<div class="badge-warn mono">▲ No loom-tlog index recorded on this version.</div>';
      if (latest.tlog_index !== undefined && latest.tlog_index !== null) {
        const [cpRes, incRes] = await Promise.all([
          fetch("/api/v1/tlog/checkpoint"),
          fetch("/api/v1/tlog/proof/inclusion/" + latest.tlog_index)
        ]);
        if (cpRes.ok && incRes.ok) {
          const cp = await cpRes.json();
          const inc = await incRes.json();
          const ok = inc.root_hash === cp.root_hash && inc.tree_size === cp.tree_size;
          tlogHtml = (ok ? '<div class="badge-ok mono">● Merkle Inclusion Verified' : '<div class="badge-err mono">✕ Checkpoint Mismatch') +
            " · leaf #" + inc.leaf_index + " · tree_size=" + inc.tree_size + " · root=" + esc(inc.root_hash.slice(0, 24)) + "…</div>";
        }
      }
      const edHtml = latest.attestation
        ? '<div class="badge-ok mono">● Ed25519 Signer: ' + esc(latest.attestation.signer_pubkey.slice(0, 24)) + "…</div>"
        : '<div class="muted mono">▲ No Ed25519 release attestation attached.</div>';
      const proofHtml = latest.proof_receipt_hash
        ? '<div class="badge-ok mono">● Proof Receipt: ' + esc(latest.proof_receipt_hash.slice(0, 28)) + "…</div>"
        : '<div class="muted mono">▲ No embedded META/proofs.json receipt.</div>';
      panel.innerHTML =
        '<div class="con-list">' +
        '<div class="con-row"><strong>Archive BLAKE3</strong><div class="mono">' + esc(latest.cksum) + "</div></div>" +
        '<div class="con-row"><strong>Transparency Log (loom-tlog)</strong>' + tlogHtml + "</div>" +
        '<div class="con-row"><strong>Ed25519 Provenance</strong>' + edHtml + "</div>" +
        '<div class="con-row"><strong>SMT Proof Bundle</strong>' + proofHtml + "</div>" +
        "</div>";
      return;
    }

    if (tab === "dependents") {
      panel.innerHTML = '<div class="muted mono">Loading reverse dependencies...</div>';
      const r = await fetch(pkgApiPath(pkg.name, "/dependents"));
      if (!r.ok) { panel.innerHTML = '<div class="badge-err">✕ Failed to load dependents</div>'; return; }
      const deps = await r.json();
      if (!deps.length) {
        panel.innerHTML = '<div class="muted mono">No published packages depend on ' + esc(pkg.name) + " yet.</div>";
        return;
      }
      panel.innerHTML = '<div class="dep-list">' + deps.map(function (d) {
        return '<div class="dep-row"><div class="pkg-head"><button type="button" class="btn-ghost dep-jump" data-pkg="' + esc(d.package) + '">● ' + esc(d.package) + '@' + esc(d.version) + '</button><span class="mono muted">' + esc(d.req) + '</span></div>' +
          '<div class="mono muted">required_constraints: [' + esc((d.required_constraints || []).join(", ")) + "]</div></div>";
      }).join("") + "</div>";
      panel.querySelectorAll(".dep-jump").forEach(function (btn) {
        btn.addEventListener("click", function () { navigateHash("#/pkg/" + btn.getAttribute("data-pkg")); });
      });
      return;
    }

    if (tab === "docs") {
      panel.innerHTML = '<div class="muted mono">Loading veyl doc modules...</div>';
      const r = await fetch(pkgApiPath(pkg.name, "/" + encodeURIComponent(latest.vers) + "/docs"));
      if (!r.ok) { panel.innerHTML = '<div class="badge-err">✕ Failed to load docs</div>'; return; }
      const docs = await r.json();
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
        // 1:2-slope horizontal/vertical cadence
        const x = 40 + depth * 280;
        const y = 40 + idx * 72 + depth * 24;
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
          ctx.strokeStyle = "#5B6BF8";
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
      line.setAttribute("stroke", "#5B6BF8");
      line.setAttribute("stroke-width", "2");
      const label = e.from + " -> " + e.to + " (" + e.req + ") [" + (e.required_constraints || []).join(", ") + "]";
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
      rect.setAttribute("rx", "4");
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
    hideAllViews();
    viewAdvisories.classList.remove("hidden");
    const r = await fetch("/api/v1/advisories");
    const advs = await r.json();
    if (!advs.length) {
      advisoriesList.innerHTML = '<div class="detail-card"><span class="badge-ok">● No active security or soundness advisories.</span></div>';
      return;
    }
    advisoriesList.innerHTML = advs.map(function (a) {
      const signed = a.signature_hex ? '<span class="badge-ok mono">● Signed</span>' : "";
      return '<div class="adv-card"><div class="pkg-head"><strong class="mono badge-err">✕ ' + esc(a.id) + " · " + esc(a.package) + " (" + esc(a.affected_versions) + ')</strong><span class="mono">' + signed + " " + esc(a.severity) + "</span></div><p>" + esc(a.title) + " — " + esc(a.description) + "</p></div>";
    }).join("");
  }

  function handleRoute() {
    const h = window.location.hash || "#/";
    if (h === "#/constraints") {
      loadConstraintExplorer();
    } else if (h === "#/advisories") {
      showAdvisories();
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
      openDetail(decodeURIComponent(pkg), tab);
    } else {
      loadPackages();
    }
  }

  document.addEventListener("keydown", function (e) {
    if (e.key === "/" && document.activeElement !== searchInput && document.activeElement !== constraintInput && document.activeElement !== conExplorerInput) {
      e.preventDefault();
      searchInput.focus();
    } else if (e.key === "Escape") {
      navigateHash("#/");
    }
  });

  window.addEventListener("hashchange", handleRoute);
  loadHealth();
  handleRoute();
})();
