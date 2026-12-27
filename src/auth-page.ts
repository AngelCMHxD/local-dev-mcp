import express from "express";

export interface AuthorizePageParams {
  clientId: string;
  redirectUri: string;
  state: string;
  codeChallenge: string;
  hostname: string;
  clientName?: string;
  csrfToken?: string;
}

export function escapeHtml(s: string): string {
  return s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}

const SHARED_STYLES = `
:root {
  color-scheme: light dark;
  --bg: #f4f3ef;
  --dot: rgba(24, 24, 27, 0.19);
  --glow: rgba(16, 185, 129, 0.18);
  --card: rgba(255, 255, 255, 0.88);
  --card-solid: #ffffff;
  --border: rgba(24, 24, 27, 0.12);
  --border-strong: rgba(24, 24, 27, 0.22);
  --text: #141416;
  --muted: #52525b;
  --subtle: #71717a;
  --accent: #10b981;
  --accent-ink: #042f2e;
  --btn-bg: #141416;
  --btn-hover: #27272a;
  --btn-text: #fafafa;
  --input-bg: #fafaf8;
  --chip-bg: #f4f4f2;
  --danger: #e11d48;
  --danger-bg: rgba(225, 29, 72, 0.08);
  --danger-border: rgba(225, 29, 72, 0.25);
  --shadow: 0 24px 60px -20px rgba(0, 0, 0, 0.14), 0 2px 10px -2px rgba(0, 0, 0, 0.05);
}

:root[data-theme="dark"] {
  --bg: #0c0d10;
  --dot: rgba(255, 255, 255, 0.065);
  --glow: rgba(52, 211, 153, 0.14);
  --card: rgba(18, 20, 25, 0.86);
  --card-solid: #121419;
  --border: rgba(255, 255, 255, 0.09);
  --border-strong: rgba(255, 255, 255, 0.18);
  --text: #f4f4f5;
  --muted: #a1a1aa;
  --subtle: #71717a;
  --accent: #34d399;
  --accent-ink: #022c22;
  --btn-bg: #f4f4f5;
  --btn-hover: #ffffff;
  --btn-text: #0c0d10;
  --input-bg: #0e1014;
  --chip-bg: rgba(255, 255, 255, 0.045);
  --danger: #fb7185;
  --danger-bg: rgba(251, 113, 133, 0.09);
  --danger-border: rgba(251, 113, 133, 0.28);
  --shadow: 0 30px 70px -20px rgba(0, 0, 0, 0.65), 0 0 0 1px rgba(255, 255, 255, 0.04);
}

@media (prefers-color-scheme: dark) {
  :root:not([data-theme="light"]) {
    --bg: #0c0d10;
    --dot: rgba(255, 255, 255, 0.065);
    --glow: rgba(52, 211, 153, 0.14);
    --card: rgba(18, 20, 25, 0.86);
    --card-solid: #121419;
    --border: rgba(255, 255, 255, 0.09);
    --border-strong: rgba(255, 255, 255, 0.18);
    --text: #f4f4f5;
    --muted: #a1a1aa;
    --subtle: #71717a;
    --accent: #34d399;
    --accent-ink: #022c22;
    --btn-bg: #f4f4f5;
    --btn-hover: #ffffff;
    --btn-text: #0c0d10;
    --input-bg: #0e1014;
    --chip-bg: rgba(255, 255, 255, 0.045);
    --danger: #fb7185;
    --danger-bg: rgba(251, 113, 133, 0.09);
    --danger-border: rgba(251, 113, 133, 0.28);
    --shadow: 0 30px 70px -20px rgba(0, 0, 0, 0.65), 0 0 0 1px rgba(255, 255, 255, 0.04);
  }
}

* { box-sizing: border-box; }

@keyframes gridDrift {
  0% { background-position: 0 0; }
  100% { background-position: 28px 28px; }
}

@keyframes glowFloat {
  0%, 100% { transform: translate(-50%, -18%) scale(1); opacity: 0.8; }
  50% { transform: translate(-50%, -12%) scale(1.08); opacity: 1; }
}

@keyframes cardIn {
  0% { opacity: 0; transform: translateY(16px) scale(0.985); }
  100% { opacity: 1; transform: translateY(0) scale(1); }
}

@keyframes fadeUp {
  0% { opacity: 0; transform: translateY(8px); }
  100% { opacity: 1; transform: translateY(0); }
}

@keyframes pulseRing {
  0% { box-shadow: 0 0 0 0 var(--pulse-color); }
  70% { box-shadow: 0 0 0 7px transparent; }
  100% { box-shadow: 0 0 0 0 transparent; }
}

@keyframes beamScan {
  0% { transform: translateX(-100%); }
  100% { transform: translateX(220%); }
}

@keyframes errShake {
  0%, 100% { transform: translateX(0); }
  22% { transform: translateX(-5px); }
  45% { transform: translateX(5px); }
  68% { transform: translateX(-3px); }
  86% { transform: translateX(2px); }
}

@keyframes spin {
  to { transform: rotate(360deg); }
}

body {
  margin: 0;
  min-height: 100vh;
  display: grid;
  place-items: center;
  padding: 1.5rem;
  font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  background-color: var(--bg);
  background-image: radial-gradient(var(--dot) 1.15px, transparent 1.15px);
  background-size: 28px 28px;
  color: var(--text);
  line-height: 1.5;
  overflow-x: hidden;
  position: relative;
  animation: gridDrift 22s linear infinite;
}

body::before {
  content: "";
  position: fixed;
  top: 50%;
  left: 50%;
  width: 640px;
  height: 420px;
  border-radius: 50%;
  background: radial-gradient(circle, var(--glow) 0%, transparent 68%);
  pointer-events: none;
  z-index: 0;
  filter: blur(20px);
  animation: glowFloat 9s ease-in-out infinite;
}

body::after {
  content: "";
  position: fixed;
  inset: 0;
  pointer-events: none;
  z-index: 0;
  background-image: radial-gradient(var(--accent) 1.35px, transparent 1.35px);
  background-size: 28px 28px;
  opacity: 0;
  transition: opacity 0.35s ease;
  -webkit-mask-image: radial-gradient(circle 190px at var(--mx, -999px) var(--my, -999px), #000 0%, rgba(0, 0, 0, 0.35) 45%, transparent 100%);
  mask-image: radial-gradient(circle 190px at var(--mx, -999px) var(--my, -999px), #000 0%, rgba(0, 0, 0, 0.35) 45%, transparent 100%);
  animation: gridDrift 22s linear infinite;
}

body.has-cursor::after {
  opacity: 0.88;
}

body.is-error::after {
  background-image: radial-gradient(var(--danger) 1.35px, transparent 1.35px);
}

body.is-error::before {
  background: radial-gradient(circle, var(--danger-bg) 0%, transparent 68%);
}

.theme-toggle {
  position: fixed;
  top: 1.1rem;
  right: 1.1rem;
  z-index: 10;
  width: 36px;
  height: 36px;
  display: grid;
  place-items: center;
  border-radius: 10px;
  border: 1px solid var(--border);
  background: var(--card);
  backdrop-filter: blur(10px);
  color: var(--muted);
  cursor: pointer;
  transition: color 0.15s ease, border-color 0.15s ease, transform 0.15s ease;
}

.theme-toggle:hover {
  color: var(--text);
  border-color: var(--border-strong);
  transform: translateY(-1px);
}

.shell {
  position: relative;
  z-index: 1;
  width: 100%;
  max-width: 440px;
  animation: cardIn 0.5s cubic-bezier(0.16, 1, 0.3, 1) both;
}

.card {
  position: relative;
  overflow: hidden;
  background: var(--card);
  backdrop-filter: blur(16px);
  -webkit-backdrop-filter: blur(16px);
  border: 1px solid var(--border);
  border-radius: 18px;
  box-shadow: var(--shadow);
}

.card-beam {
  position: relative;
  height: 1px;
  width: 100%;
  overflow: hidden;
  background: transparent;
}

.card-beam::after {
  content: "";
  position: absolute;
  inset: 0;
  width: 45%;
  background: linear-gradient(90deg, transparent, var(--accent), transparent);
  animation: beamScan 4.2s ease-in-out infinite;
}

.is-error .card-beam::after {
  background: linear-gradient(90deg, transparent, var(--danger), transparent);
}

.card-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0.9rem 1.25rem;
  border-bottom: 1px solid var(--border);
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 0.72rem;
  color: var(--subtle);
}

.brand {
  display: inline-flex;
  align-items: center;
  gap: 0.5rem;
  color: var(--muted);
  font-weight: 500;
}

.status {
  display: inline-flex;
  align-items: center;
  gap: 0.45rem;
  color: var(--muted);
}

.dot {
  --pulse-color: rgba(16, 185, 129, 0.5);
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--accent);
  animation: pulseRing 2.1s cubic-bezier(0.24, 0, 0.38, 1) infinite;
}

.is-error .dot {
  --pulse-color: rgba(225, 29, 72, 0.45);
  background: var(--danger);
}

.card-body {
  padding: 1.65rem 1.5rem 1.5rem;
}

.stagger-1 { animation: fadeUp 0.45s cubic-bezier(0.16, 1, 0.3, 1) 0.06s both; }
.stagger-2 { animation: fadeUp 0.45s cubic-bezier(0.16, 1, 0.3, 1) 0.12s both; }
.stagger-3 { animation: fadeUp 0.45s cubic-bezier(0.16, 1, 0.3, 1) 0.18s both; }
.stagger-4 { animation: fadeUp 0.45s cubic-bezier(0.16, 1, 0.3, 1) 0.24s both; }

.head-row {
  display: flex;
  align-items: flex-start;
  gap: 0.95rem;
  margin-bottom: 1.35rem;
}

.icon-box {
  flex-shrink: 0;
  width: 44px;
  height: 44px;
  display: grid;
  place-items: center;
  border-radius: 12px;
  border: 1px solid var(--border);
  background: var(--chip-bg);
  color: var(--text);
}

.icon-box.error {
  border-color: var(--danger-border);
  background: var(--danger-bg);
  color: var(--danger);
  animation: errShake 0.48s cubic-bezier(0.36, 0.07, 0.19, 0.97) 0.18s both;
}

h1 {
  margin: 0 0 0.25rem;
  font-size: 1.2rem;
  font-weight: 650;
  letter-spacing: -0.02em;
}

.subtitle {
  margin: 0;
  color: var(--muted);
  font-size: 0.88rem;
  line-height: 1.48;
}

.dest-card {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 0.75rem;
  padding: 0.7rem 0.9rem;
  border-radius: 11px;
  border: 1px solid var(--border);
  background: var(--chip-bg);
  margin-bottom: 1.25rem;
}

.dest-label {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 0.74rem;
  color: var(--subtle);
  text-transform: uppercase;
  letter-spacing: 0.05em;
}

.dest-host {
  display: inline-flex;
  align-items: center;
  gap: 0.4rem;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 0.84rem;
  font-weight: 600;
  color: var(--text);
  word-break: break-all;
}

.dest-host svg {
  color: var(--accent);
  flex-shrink: 0;
}

label {
  display: flex;
  align-items: center;
  justify-content: space-between;
  font-size: 0.82rem;
  font-weight: 550;
  margin-bottom: 0.45rem;
  color: var(--text);
}

label span {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 0.72rem;
  font-weight: 400;
  color: var(--subtle);
}

.input-wrap {
  position: relative;
  margin-bottom: 1.15rem;
}

input[type="password"],
input[type="text"] {
  display: block;
  width: 100%;
  height: 44px;
  padding: 0 2.9rem 0 0.9rem;
  border-radius: 11px;
  border: 1px solid var(--border-strong);
  background: var(--input-bg);
  color: var(--text);
  font-size: 0.92rem;
  line-height: 42px;
  letter-spacing: 0.04em;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  outline: none;
  transition: border-color 0.18s ease, box-shadow 0.18s ease, background-color 0.18s ease;
}

input::placeholder {
  letter-spacing: 0;
  color: var(--subtle);
  line-height: 42px;
}

input:focus {
  border-color: var(--accent);
  box-shadow: 0 0 0 3px var(--glow);
}

.toggle-btn {
  position: absolute;
  right: 0.45rem;
  top: 50%;
  transform: translateY(-50%);
  width: 32px;
  height: 32px;
  display: grid;
  place-items: center;
  background: transparent;
  border: none;
  color: var(--subtle);
  border-radius: 8px;
  cursor: pointer;
  transition: color 0.15s ease, background-color 0.15s ease;
}

.toggle-btn:hover {
  color: var(--text);
  background: var(--chip-bg);
}

.toggle-btn svg {
  display: block;
}

.submit-btn {
  position: relative;
  overflow: hidden;
  width: 100%;
  height: 44px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 0.55rem;
  border: none;
  border-radius: 11px;
  background: var(--btn-bg);
  color: var(--btn-text);
  font-size: 0.92rem;
  font-weight: 600;
  letter-spacing: -0.01em;
  cursor: pointer;
  transition: color 0.7s ease, transform 0.08s ease;
}

.submit-btn::before {
  content: "";
  position: absolute;
  inset: 0 -20%;
  background: var(--accent);
  transform: skewX(-22deg) translateX(-100%);
  transition: transform 0.95s cubic-bezier(0.22, 1, 0.36, 1);
  z-index: 0;
}

.submit-btn > * {
  position: relative;
  z-index: 1;
}

.submit-btn:hover {
  color: var(--accent-ink);
}

.submit-btn:hover::before {
  transform: skewX(-22deg) translateX(0);
}

.submit-btn:active {
  transform: scale(0.988);
}

.submit-btn.is-loading {
  pointer-events: none;
  opacity: 0.88;
}

.spinner {
  width: 15px;
  height: 15px;
  border: 2px solid currentColor;
  border-top-color: transparent;
  border-radius: 50%;
  animation: spin 0.65s linear infinite;
  display: none;
}

.submit-btn.is-loading .spinner {
  display: inline-block;
}

.submit-btn.is-loading .arrow {
  display: none;
}

.arrow {
  transition: transform 0.18s ease;
}

.submit-btn:hover .arrow {
  transform: translateX(3px);
}

.meta-foot {
  display: flex;
  align-items: center;
  justify-content: center;
  margin-top: 1rem;
  font-size: 0.76rem;
  color: var(--subtle);
  text-align: center;
  animation: fadeUp 0.5s cubic-bezier(0.16, 1, 0.3, 1) 0.3s both;
}

.meta-foot kbd {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 0.72rem;
  padding: 0.12rem 0.4rem;
  border-radius: 5px;
  border: 1px solid var(--border);
  background: var(--card);
  color: var(--muted);
}

.status-pill {
  display: inline-flex;
  align-items: center;
  gap: 0.35rem;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 0.72rem;
  font-weight: 600;
  padding: 0.18rem 0.55rem;
  border-radius: 6px;
  background: var(--danger-bg);
  color: var(--danger);
  border: 1px solid var(--danger-border);
  margin-bottom: 0.55rem;
}

.back-link {
  display: inline-flex;
  align-items: center;
  gap: 0.35rem;
  margin-top: 1.2rem;
  font-size: 0.84rem;
  font-weight: 550;
  color: var(--muted);
  text-decoration: none;
  transition: color 0.15s ease;
}

.back-link:hover {
  color: var(--text);
}

@media (prefers-reduced-motion: reduce) {
  body,
  body::before,
  body::after,
  .shell,
  .card-beam::after,
  .dot,
  .icon-box.error,
  .stagger-1,
  .stagger-2,
  .stagger-3,
  .stagger-4,
  .meta-foot {
    animation: none !important;
  }
}
`;

const THEME_BUTTON_AND_SCRIPT = `
  <button class="theme-toggle" id="themeToggle" type="button" aria-label="Toggle color theme" title="Toggle light/dark">
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" id="themeIcon">
      <circle cx="12" cy="12" r="4"></circle>
      <path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"></path>
    </svg>
  </button>
  <script>
    (() => {
      const root = document.documentElement;
      const btn = document.getElementById("themeToggle");
      const saved = localStorage.getItem("mcp-auth-theme");
      if (saved === "light" || saved === "dark") root.dataset.theme = saved;
      btn.addEventListener("click", () => {
        const prefersDark = matchMedia("(prefers-color-scheme: dark)").matches;
        const current = root.dataset.theme || (prefersDark ? "dark" : "light");
        const next = current === "dark" ? "light" : "dark";
        root.dataset.theme = next;
        localStorage.setItem("mcp-auth-theme", next);
      });
      const body = document.body;
      let raf = 0;
      let nextX = -999;
      let nextY = -999;
      const flush = () => {
        raf = 0;
        body.style.setProperty("--mx", nextX + "px");
        body.style.setProperty("--my", nextY + "px");
      };
      document.addEventListener("pointermove", (e) => {
        nextX = e.clientX;
        nextY = e.clientY;
        body.classList.add("has-cursor");
        if (!raf) raf = requestAnimationFrame(flush);
      }, { passive: true });
      document.addEventListener("pointerleave", () => {
        body.classList.remove("has-cursor");
      });
    })();
  </script>
`;

export function renderAuthorizePage(params: AuthorizePageParams): string {
  const { clientId, redirectUri, state, codeChallenge, hostname, clientName, csrfToken } = params;
  const clientRow = clientName
    ? `
        <div class="dest-card stagger-2" style="margin-bottom:0.65rem">
          <span class="dest-label">Client</span>
          <span class="dest-host">${escapeHtml(clientName)}</span>
        </div>`
    : "";
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Approve Local MCP Connection</title>
  <style>${SHARED_STYLES}</style>
</head>
<body>
  ${THEME_BUTTON_AND_SCRIPT}
  <div class="shell">
    <main class="card">
      <div class="card-beam" aria-hidden="true"></div>
      <div class="card-body">
        <div class="head-row stagger-1">
          <div class="icon-box" aria-hidden="true">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect>
              <path class="shackle" d="M7 11V7a5 5 0 0 1 10 0v4"></path>
            </svg>
          </div>
          <div>
            <h1>Approve MCP Connection</h1>
            <p class="subtitle">Enter the one-time pairing code printed in your server terminal to authorize this client.</p>
          </div>
        </div>

        ${clientRow}
        <div class="dest-card stagger-2">
          <span class="dest-label">Redirect</span>
          <span class="dest-host">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>
            </svg>
            ${escapeHtml(hostname)}
          </span>
        </div>

        <form id="authForm" method="POST" action="/authorize" class="stagger-3">
          <input type="hidden" name="client_id" value="${escapeHtml(clientId)}" />
          <input type="hidden" name="redirect_uri" value="${escapeHtml(redirectUri)}" />
          <input type="hidden" name="state" value="${escapeHtml(state)}" />
          <input type="hidden" name="code_challenge" value="${escapeHtml(codeChallenge)}" />
          ${csrfToken ? `<input type="hidden" name="csrf_token" value="${escapeHtml(csrfToken)}" />` : ""}
          <label for="pairing_code">Pairing Code</label>
          <div class="input-wrap">
            <input id="pairing_code" name="pairing_code" type="password" placeholder="Paste code from terminal" autocomplete="off" required />
            <button class="toggle-btn" type="button" id="toggleVisibility" aria-label="Show pairing code" title="Show/Hide">
              <svg id="eyeIcon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"></path>
                <circle cx="12" cy="12" r="3"></circle>
              </svg>
            </button>
          </div>
          <button class="submit-btn" id="submitBtn" type="submit">
            <span class="spinner" aria-hidden="true"></span>
            <span class="btn-label">Approve Connection</span>
            <svg class="arrow" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
              <line x1="5" y1="12" x2="19" y2="12"></line>
              <polyline points="12 5 19 12 12 19"></polyline>
            </svg>
          </button>
        </form>
      </div>
    </main>
    <div class="meta-foot">
      <span>Need a code? Press <kbd>p</kbd> in server terminal</span>
    </div>
  </div>
  <script>
    const input = document.getElementById("pairing_code");
    const toggle = document.getElementById("toggleVisibility");
    const eyeIcon = document.getElementById("eyeIcon");
    const form = document.getElementById("authForm");
    const submitBtn = document.getElementById("submitBtn");
    const btnLabel = submitBtn.querySelector(".btn-label");

    toggle.addEventListener("click", () => {
      const show = input.type === "password";
      input.type = show ? "text" : "password";
      toggle.setAttribute("aria-label", show ? "Hide pairing code" : "Show pairing code");
      eyeIcon.innerHTML = show
        ? '<path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"></path><line x1="1" y1="1" x2="23" y2="23"></line>'
        : '<path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"></path><circle cx="12" cy="12" r="3"></circle>';
      input.focus();
    });

    form.addEventListener("submit", () => {
      submitBtn.classList.add("is-loading");
      btnLabel.textContent = "Verifying…";
    });
  </script>
</body>
</html>`;
}

export function renderAuthErrorPage(title: string, message: string, statusCode: number): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${escapeHtml(title)} · Local Dev MCP</title>
  <style>${SHARED_STYLES}</style>
</head>
<body class="is-error">
  ${THEME_BUTTON_AND_SCRIPT}
  <div class="shell">
    <main class="card">
      <div class="card-beam" aria-hidden="true"></div>
      <div class="card-body">
        <div class="head-row stagger-1" style="margin-bottom:0">
          <div class="icon-box error" aria-hidden="true">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <circle cx="12" cy="12" r="10"></circle>
              <line x1="12" y1="8" x2="12" y2="12"></line>
              <line x1="12" y1="16" x2="12.01" y2="16"></line>
            </svg>
          </div>
          <div>
            <span class="status-pill">HTTP ${statusCode}</span>
            <h1>${escapeHtml(title)}</h1>
            <p class="subtitle">${escapeHtml(message)}</p>
          </div>
        </div>
      </div>
    </main>
    <div class="meta-foot">
      <span>Check your server terminal for details</span>
    </div>
  </div>
</body>
</html>`;
}

if (import.meta.main) {
  const port = Number(process.env.PREVIEW_PORT ?? 3499);
  const app = express();
  app.get("/", (_req, res) => {
    res.type("html").send(
      renderAuthorizePage({
        clientId: "mcp_preview_client",
        redirectUri: "https://gemini.google.com/oauth/callback",
        state: "preview",
        codeChallenge: "preview_challenge",
        hostname: "gemini.google.com",
        clientName: "Gemini Web",
      })
    );
  });
  app.get("/error", (_req, res) => {
    res
      .status(403)
      .type("html")
      .send(
        renderAuthErrorPage(
          "No active pairing code",
          "Restart the server or press 'p' in the running terminal to mint a new one-time pairing code.",
          403
        )
      );
  });
  app.post("/authorize", (_req, res) => {
    res.type("html").send(
      renderAuthErrorPage(
        "Preview mode",
        "Form submission is disabled in preview mode. Return to / to keep inspecting the page.",
        200
      )
    );
  });
  app.listen(port, "127.0.0.1", () => {
    console.log(`OAuth page preview running (no pairing code required):`);
    console.log(`  Approval page: http://127.0.0.1:${port}/`);
    console.log(`  Error page:    http://127.0.0.1:${port}/error`);
  });
}
