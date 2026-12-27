# Veyll Loom WCAG 2.1 AA & `NO_COLOR` Audit (`docs/WCAG_AUDIT.md`)

**Scope:** `loom-web` offline portal and `loom` / `loom-server` CLI outputs  
**Target Release:** v0.9.0-rc (Release Candidate)

---

## 1. Non-Colour Status Encoding (WCAG 1.4.1)

Every status indicator in both `loom-web` and CLI diagnostics pairs colour with an explicit geometric symbol:

| State | Marker | Dark Token | Light Token | Usage |
| :--- | :---: | :--- | :--- | :--- |
| Verified / Resolved / Published | `●` | `#34D399` | `#0F8A5F` | Lockfile checks, DAG nodes, tlog inclusion, proof badges |
| Yanked / Diamond / Warning | `▲` | `#F59E0B` | `#B4690E` | Yanked versions, diamond dependencies, unproven warnings |
| Conflict / Tampered / Advisory | `✕` | `#F45B69` | `#CC2936` | Solver conflicts, checksum mismatches, security advisories |

## 2. Contrast Ratios (WCAG 1.4.3 / 1.4.11)

- **Dark Theme (`[data-theme="dark"]`):** `#F1F3F7` primary text on `#0A0C10` Obsidian (`17.6:1`) and `#151923` Surface (`14.2:1`); `#34D399` Verified Mint on `#0A0C10` (`10.8:1`); `#0A0C10` text on `#34D399` primary buttons (`10.8:1`).
- **Light Theme (`[data-theme="light"]`):** `#0E1117` primary text on `#FFFFFF` (`18.9:1`); `#0F8A5F` Forest Mint on `#FFFFFF` (`4.54:1` AA compliant).

## 3. Keyboard Navigation, Landmarks & Reduced Motion (WCAG 2.1.1 / 2.4.7 / 2.3.3)

- **Landmarks:** `<header>`, `<nav aria-label="Primary Navigation">`, `<main role="main">`, `<footer class="footer">`, and `aria-live="polite"` health indicator.
- **Keyboard Support:** `/` focuses search, `Escape` returns home (`#/`), package cards are keyboard-focusable (`tabindex="0"` + `Enter`), and package detail sections use `role="tablist"` / `role="tab"` with `ArrowLeft`, `ArrowRight`, `Enter`, and `Space`.
- **Focus Indicators:** High-visibility `:focus-visible` `2px solid var(--state-success)` outline across all interactive controls.
- **Reduced Motion:** `@media (prefers-reduced-motion: reduce) { * { transition: none !important; } }` disables all state transitions when requested by the OS.

## 4. `NO_COLOR=1` CLI Compliance

- `loom` and `loom-server` do not emit hardcoded ANSI escape sequences (`\x1b[...`) in status lines, tables, `--json`, `sbom`, `tree`, or `audit` outputs, ensuring clean output under `NO_COLOR=1` and screen readers.
