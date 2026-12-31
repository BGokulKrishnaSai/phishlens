(() => {
  "use strict";

  /* ---------------------------------------------------------
     Icons, labels, state
     --------------------------------------------------------- */

  const ICONS = {
    shield: '<path d="M12 3 4.5 6v5.5c0 4.4 3.1 7.9 7.5 9.5 4.4-1.6 7.5-5.1 7.5-9.5V6L12 3Z"/><path d="m9 12 2 2 4-4"/>',
    inbox: '<path d="M4 5h16a1 1 0 0 1 1 1v12a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V6a1 1 0 0 1 1-1Z"/><path d="m3.5 7 8.5 6 8.5-6"/>',
    mail: '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3.5 7.5 8.5 6 8.5-6"/>',
    beaker: '<path d="M9 3h6"/><path d="M10 3v6l-5 9a2 2 0 0 0 1.8 3h10.4a2 2 0 0 0 1.8-3l-5-9V3"/><path d="M7.5 15h9"/>',
    book: '<path d="M4 5.5A2.5 2.5 0 0 1 6.5 3H20v16H6.5A2.5 2.5 0 0 0 4 21.5v-16Z"/><path d="M4 18.5A2.5 2.5 0 0 1 6.5 16H20"/>',
    refresh: '<path d="M20 11a8 8 0 0 0-14.7-3.8L4 9"/><path d="M4 4v5h5"/><path d="M4 13a8 8 0 0 0 14.7 3.8L20 15"/><path d="M20 20v-5h-5"/>',
    alert: '<path d="M10.3 4.3 2.8 17.2A1.8 1.8 0 0 0 4.4 20h15.2a1.8 1.8 0 0 0 1.6-2.8L13.7 4.3a2 2 0 0 0-3.4 0Z"/><path d="M12 9v4"/><circle cx="12" cy="16.5" r=".7" fill="currentColor" stroke="none"/>',
    search: '<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/>',
    eye: '<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12Z"/><circle cx="12" cy="12" r="3"/>',
    check: '<path d="m5 12 4.5 4.5L19 7"/>',
    x: '<path d="M6 6l12 12M18 6 6 18"/>',
    link: '<path d="M10 13a5 5 0 0 0 7.5.5l2-2a5 5 0 0 0-7-7l-1.1 1.1"/><path d="M14 11a5 5 0 0 0-7.5-.5l-2 2a5 5 0 0 0 7 7l1.1-1.1"/>',
    lock: '<rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/>',
    clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
    info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v5"/><circle cx="12" cy="7.8" r=".7" fill="currentColor" stroke="none"/>',
    sparkles: '<path d="m12 3 1.6 4.4L18 9l-4.4 1.6L12 15l-1.6-4.4L6 9l4.4-1.6L12 3Z"/><path d="m19 15 .8 2.2L22 18l-2.2.8L19 21l-.8-2.2L16 18l2.2-.8L19 15Z"/>',
    copy: '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V5a1 1 0 0 1 1-1h10"/>',
    logout: '<path d="M10 4H5a1 1 0 0 0-1 1v14a1 1 0 0 0 1 1h5"/><path d="m15 8 4 4-4 4"/><path d="M19 12H9"/>',
    play: '<path d="M8 5.5v13l10-6.5-10-6.5Z" fill="currentColor" stroke="none"/>',
    loader: '<path d="M12 3a9 9 0 1 0 9 9"/>',
    zap: '<path d="M13 2 4 14h7l-1 8 9-12h-7l1-8Z"/>',
    "arrow-right": '<path d="M5 12h14"/><path d="m13 6 6 6-6 6"/>'
  };

  const VERDICTS = {
    phishing: {
      key: "phishing",
      label: "High risk",
      short: "High risk",
      headline: "This looks like phishing.",
      detail: "The message matches patterns seen in phishing emails. Do not click links or share personal details. Confirm with the sender through a channel you trust."
    },
    suspicious: {
      key: "suspicious",
      label: "Needs review",
      short: "Review",
      headline: "Treat this one with caution.",
      detail: "Some parts of this email look risky. Check the sender and links before you reply, pay, or sign in."
    },
    safe: {
      key: "safe",
      label: "Looks safe",
      short: "Safe",
      headline: "No strong phishing signals.",
      detail: "The message looks routine. Stay alert if anyone asks for money, passwords, or a sign-in code."
    }
  };

  const SIGNAL_ICONS = {
    urgency: "clock",
    credentials: "lock",
    account_threat: "shield",
    money: "zap",
    greeting: "info",
    secrecy: "eye",
    risky_link: "alert"
  };

  const state = {
    status: null,
    emails: [],
    selectedId: null,
    filter: "all",
    search: "",
    detailCache: new Map(),
    lab: null,
    labLoaded: false,
    labLoading: false,
    syncing: false,
    autoErrorShown: false,
    pollTimer: null
  };

  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));

  /* ---------------------------------------------------------
     Small helpers
     --------------------------------------------------------- */

  function icon(name, extraClass = "") {
    const paths = ICONS[name] || ICONS.info;
    return `<svg class="icon ${extraClass}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">${paths}</svg>`;
  }

  function hydrateIcons(root = document) {
    $$("[data-icon]", root).forEach((element) => {
      element.innerHTML = icon(element.dataset.icon || "info");
    });
  }

  function escapeHtml(value) {
    return String(value ?? "").replace(/[&<>"']/g, (character) => ({
      "&": "&amp;",
      "<": "&lt;",
      ">": "&gt;",
      '"': "&quot;",
      "'": "&#39;"
    }[character]));
  }

  function clamp01(value) {
    const number = Number(value);
    if (!Number.isFinite(number)) return 0;
    return Math.max(0, Math.min(1, number));
  }

  function pct(value, digits = 1) {
    return `${(clamp01(value) * 100).toFixed(digits)}%`;
  }

  function initials(name) {
    const words = String(name || "?").trim().split(/\s+/).filter(Boolean);
    if (!words.length) return "?";
    if (words.length === 1) return words[0].slice(0, 2).toUpperCase();
    return (words[0][0] + words[words.length - 1][0]).toUpperCase();
  }

  function avatarClass(name) {
    const text = String(name || "?");
    let hash = 0;
    for (let i = 0; i < text.length; i += 1) {
      hash = (hash * 31 + text.charCodeAt(i)) % 9973;
    }
    return `c${(hash % 6) + 1}`;
  }

  function timeAgo(iso) {
    if (!iso) return "just now";
    const time = new Date(iso).getTime();
    if (!Number.isFinite(time)) return "";
    const seconds = Math.max(0, Math.floor((Date.now() - time) / 1000));
    if (seconds < 45) return "just now";
    if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
    if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
    if (seconds < 604800) return `${Math.floor(seconds / 86400)}d ago`;
    return new Date(time).toLocaleDateString(undefined, { month: "short", day: "numeric" });
  }

  function fullDate(iso) {
    if (!iso) return "";
    const date = new Date(iso);
    if (Number.isNaN(date.getTime())) return "";
    return new Intl.DateTimeFormat(undefined, {
      weekday: "short",
      month: "short",
      day: "numeric",
      hour: "numeric",
      minute: "2-digit"
    }).format(date);
  }

  async function api(path, options = {}) {
    const response = await fetch(path, {
      headers: { Accept: "application/json", ...(options.headers || {}) },
      ...options
    });
    let data = null;
    try {
      data = await response.json();
    } catch (error) {
      data = null;
    }
    if (!response.ok) {
      throw new Error((data && (data.detail || data.message)) || `Request failed (${response.status}).`);
    }
    return data;
  }

  /* ---------------------------------------------------------
     Toasts and dialogs
     --------------------------------------------------------- */

  function showToast(message, type = "info", duration = 4200) {
    const stack = $("#toast-stack");
    if (!stack) return;
    const toast = document.createElement("div");
    toast.className = `toast ${type}`;
    const iconName = type === "error" ? "alert" : type === "success" ? "check" : "info";
    toast.innerHTML = `${icon(iconName)}<span>${escapeHtml(message)}</span>`;
    stack.appendChild(toast);
    window.setTimeout(() => {
      toast.classList.add("leaving");
      window.setTimeout(() => toast.remove(), 240);
    }, duration);
  }

  function openDialog(dialog) {
    if (!dialog) return;
    if (typeof dialog.showModal === "function") {
      if (!dialog.open) dialog.showModal();
    } else {
      dialog.setAttribute("open", "");
    }
  }

  function closeDialogById(id) {
    const dialog = document.getElementById(id);
    if (!dialog) return;
    if (typeof dialog.close === "function" && dialog.open) {
      dialog.close();
    } else {
      dialog.removeAttribute("open");
    }
  }

  function openSetupDialog() {
    openDialog($("#setup-dialog"));
  }

  /* ---------------------------------------------------------
     Copy helpers
     --------------------------------------------------------- */

  function setupCopyButtons() {
    const redirectUri = `${window.location.origin}/auth/google/callback`;
    $$(".redirect-uri").forEach((element) => {
      element.textContent = redirectUri;
    });
    $$(".code-row").forEach((row) => {
      const button = $("[data-copy]", row);
      if (!button) return;
      const redirect = $(".redirect-uri", row);
      if (redirect) {
        button.dataset.copy = redirectUri;
      } else {
        const code = $("code", row);
        if (code) button.dataset.copy = code.textContent.trim();
      }
    });
    const envButton = $('[data-copy-target=".env-keys"]');
    if (envButton) {
      envButton.dataset.copy = "GOOGLE_CLIENT_ID=\nGOOGLE_CLIENT_SECRET=";
    }
  }

  async function copyText(button) {
    const text = button.dataset.copy || "";
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      showToast("Copied to clipboard.", "success", 2200);
    } catch (error) {
      showToast("Copy failed. Select the text and copy it instead.", "error");
    }
  }

  /* ---------------------------------------------------------
     Status, banner and sidebar account card
     --------------------------------------------------------- */

  function renderStatus() {
    const status = state.status;
    if (!status) return;

    $("#guard-label").textContent = status.connected ? "Gmail inbox protected" : "Inbox guard active";
    $("#last-checked").textContent = status.connected
      ? `Checked ${timeAgo(status.last_synced_at)} · auto every ${status.poll_seconds}s`
      : "Demo inbox · no sign-in needed";
    $("#connect-btn").hidden = Boolean(status.connected);

    renderBanner(status);
    renderSidebarAccount(status);
  }

  function renderBanner(status) {
    const banner = $("#demo-banner");
    if (!banner) return;

    if (status.connected) {
      const email = status.account && status.account.email ? status.account.email : "your Gmail";
      banner.className = "banner live";
      banner.innerHTML = `
        <span class="banner-icon" data-icon="shield"></span>
        <div class="banner-copy"><strong>Live inbox protection is on.</strong> Reading ${escapeHtml(email)} with read-only access. New mail is checked every ${Number(status.poll_seconds) || 25} seconds while this page is open.</div>
        <button class="btn btn-ghost" type="button" data-action="sync"><span data-icon="refresh"></span><span>Check now</span></button>`;
    } else if (status.gmail_configured) {
      banner.className = "banner";
      banner.innerHTML = `
        <span class="banner-icon" data-icon="mail"></span>
        <div class="banner-copy"><strong>Demo inbox.</strong> You are viewing ${Number(status.email_count) || 0} sample emails. Connect Gmail to scan your real inbox with read-only access.</div>
        <button class="btn btn-dark" type="button" data-action="connect"><span data-icon="mail"></span><span>Connect Gmail</span></button>`;
    } else {
      banner.className = "banner setup";
      banner.innerHTML = `
        <span class="banner-icon" data-icon="eye"></span>
        <div class="banner-copy"><strong>Demo inbox.</strong> Gmail keys are not set up yet. Explore the live dashboard with ${Number(status.email_count) || 0} sample emails, or open the short setup guide.</div>
        <button class="btn btn-dark" type="button" data-action="setup"><span data-icon="book"></span><span>Setup guide</span></button>`;
    }
    hydrateIcons(banner);
  }

  function renderSidebarAccount(status) {
    const container = $("#sidebar-account");
    if (!container) return;

    if (status.connected && status.account) {
      const account = status.account;
      const avatar = account.picture
        ? `<img src="${escapeHtml(account.picture)}" alt="" referrerpolicy="no-referrer">`
        : escapeHtml(initials(account.name || account.email));
      container.innerHTML = `
        <div class="sidebar-account-head">
          <span class="sidebar-account-avatar">${avatar}</span>
          <div class="sidebar-account-copy">
            <div class="sidebar-account-name">${escapeHtml(account.name || "Gmail account")}</div>
            <div class="sidebar-account-meta">${escapeHtml(account.email || "")}</div>
          </div>
        </div>
        <p class="sidebar-account-text">Read-only access. New mail is scanned automatically while the dashboard is open.</p>
        <button class="btn subtle" type="button" data-action="disconnect"><span data-icon="logout"></span><span>Disconnect</span></button>`;
    } else {
      const count = Number(status.email_count) || state.emails.length;
      const canConnect = Boolean(status.gmail_configured);
      container.innerHTML = `
        <div class="sidebar-account-head">
          <span class="sidebar-account-avatar">${icon("sparkles")}</span>
          <div class="sidebar-account-copy">
            <div class="sidebar-account-name">Demo inbox</div>
            <div class="sidebar-account-meta">${count} sample emails</div>
          </div>
        </div>
        <p class="sidebar-account-text">Try every feature without connecting an account.</p>
        <button class="btn" type="button" data-action="${canConnect ? "connect" : "setup"}"><span data-icon="${canConnect ? "mail" : "book"}"></span><span>${canConnect ? "Connect Gmail" : "Setup guide"}</span></button>`;
    }
    hydrateIcons(container);
  }

  async function loadStatus() {
    state.status = await api("/api/status");
    renderStatus();
  }

  function connectGmail() {
    if (state.status && state.status.gmail_configured) {
      window.location.href = "/auth/google";
    } else {
      openSetupDialog();
    }
  }

  /* ---------------------------------------------------------
     Inbox
     --------------------------------------------------------- */

  function getVisibleEmails() {
    const query = state.search.trim().toLowerCase();
    return state.emails.filter((email) => {
      if (state.filter !== "all" && email.verdict !== state.filter) return false;
      if (!query) return true;
      return [email.from_name, email.from_email, email.subject, email.snippet]
        .some((value) => String(value || "").toLowerCase().includes(query));
    });
  }

  function emailRowHtml(email) {
    const verdict = VERDICTS[email.verdict] || VERDICTS.safe;
    const active = email.id === state.selectedId;
    return `
      <button class="email-row${active ? " active" : ""}" type="button" data-id="${escapeHtml(email.id)}" aria-pressed="${active}">
        <span class="avatar ${avatarClass(email.from_name || email.from_email)}">${escapeHtml(initials(email.from_name || email.from_email))}</span>
        <span class="row-main">
          <span class="row-top">
            <span class="row-sender">${escapeHtml(email.from_name || "Unknown sender")}</span>
            <span class="row-time">${escapeHtml(timeAgo(email.received_at))}</span>
          </span>
          <span class="row-subject">${escapeHtml(email.subject || "(no subject)")}</span>
          <span class="row-snippet">${escapeHtml(email.snippet || "")}</span>
        </span>
        <span class="row-side">
          <span class="badge small ${verdict.key}"><i class="dot"></i>${verdict.short}</span>
          <span class="row-score">${Math.round(clamp01(email.score) * 100)}%</span>
        </span>
      </button>`;
  }

  function renderInbox() {
    const counts = { all: state.emails.length, phishing: 0, suspicious: 0, safe: 0 };
    state.emails.forEach((email) => {
      if (Object.prototype.hasOwnProperty.call(counts, email.verdict)) {
        counts[email.verdict] += 1;
      }
    });

    $("#stat-total").textContent = counts.all;
    $("#stat-phishing").textContent = counts.phishing;
    $("#stat-suspicious").textContent = counts.suspicious;
    $("#stat-safe").textContent = counts.safe;
    $("#scan-count").textContent = `${counts.all} checked`;
    $("#nav-count").textContent = counts.all;

    $("#count-all").textContent = counts.all;
    $("#count-phishing").textContent = counts.phishing;
    $("#count-suspicious").textContent = counts.suspicious;
    $("#count-safe").textContent = counts.safe;

    $$("#filter-chips .chip").forEach((chip) => {
      const active = chip.dataset.filter === state.filter;
      chip.classList.toggle("active", active);
      chip.setAttribute("aria-pressed", String(active));
    });

    const visible = getVisibleEmails();
    const list = $("#email-list");
    list.innerHTML = visible.map(emailRowHtml).join("");

    const empty = $("#empty-list");
    empty.hidden = visible.length > 0;
    if (state.emails.length === 0) {
      $("strong", empty).textContent = "Your inbox is empty.";
      $("p", empty).textContent = "New messages will appear here after the next check.";
    } else {
      $("strong", empty).textContent = "No emails match this view.";
      $("p", empty).textContent = "Try another filter, clear the search, or sync your inbox.";
    }
  }

  async function refreshInbox() {
    const data = await api("/api/emails");
    state.emails = Array.isArray(data.emails) ? data.emails : [];

    const selectedExists = state.emails.some((email) => email.id === state.selectedId);
    if (!selectedExists) {
      state.selectedId = null;
      const first = state.emails[0] || null;
      if (first) {
        state.selectedId = first.id;
        renderInbox();
        await selectEmail(first.id, { open: false, skipRender: true });
      } else {
        renderInbox();
        renderDetailPlaceholder();
      }
    } else {
      renderInbox();
    }
  }

  async function selectEmail(id, { open = false, skipRender = false, force = false } = {}) {
    state.selectedId = id;
    if (!skipRender) renderInbox();

    let email = state.detailCache.get(id);
    if (!email || force) {
      renderDetailLoading();
      try {
        email = await api(`/api/emails/${encodeURIComponent(id)}`);
        state.detailCache.set(id, email);
      } catch (error) {
        if (state.selectedId === id) renderDetailError("This email could not be loaded.");
        showToast(error.message || "Could not load this email.", "error");
        return;
      }
    }

    if (state.selectedId !== id) return;
    renderDetail(email);
    if (open && window.innerWidth <= 1180) openDetailDrawer();
  }

  function handleFilterChange() {
    renderInbox();
    const visible = getVisibleEmails();
    if (visible.length && !visible.some((email) => email.id === state.selectedId)) {
      selectEmail(visible[0].id, { open: false });
    }
  }

  function formatBody(text) {
    const escaped = escapeHtml(text || "");
    if (!escaped.trim()) return "<p>This message has no text body.</p>";
    return escaped
      .split(/\n{2,}/)
      .map((block) => `<p>${block.replace(/\n/g, "<br>")}</p>`)
      .join("");
  }

  function renderDetail(email) {
    const verdict = VERDICTS[email.verdict] || VERDICTS.safe;
    const score = clamp01(email.score);
    const percent = Math.round(score * 100);
    const radius = 40;
    const circumference = 2 * Math.PI * radius;
    const offset = circumference * (1 - score);
    const signals = Array.isArray(email.signals) ? email.signals : [];
    const links = Array.isArray(email.links) ? email.links : [];

    const signalHtml = signals.length
      ? signals.map((signal) => `
          <div class="signal-item">
            <span class="signal-icon">${icon(SIGNAL_ICONS[signal.key] || "info")}</span>
            <div class="signal-text">
              <strong>${escapeHtml(signal.title || "Risk signal")}</strong>
              <span>${escapeHtml(signal.detail || "")}</span>
            </div>
          </div>`).join("")
      : `<div class="no-signals">${icon("check")}<span>No common phishing signals. The wording looks routine.</span></div>`;

    const linkHtml = links.length
      ? links.map((link) => {
          const flags = Array.isArray(link.flags) ? link.flags : [];
          return `
            <div class="link-item ${flags.length ? "" : "clean"}">
              <div class="link-top">
                ${icon(flags.length ? "alert" : "link")}
                <span class="link-domain">${escapeHtml(link.domain || "unknown link")}</span>
                ${flags.length ? `<span class="link-flag-count">${flags.length} flag${flags.length === 1 ? "" : "s"}</span>` : ""}
              </div>
              <div class="link-url">${escapeHtml(link.url || "")}</div>
              ${flags.length ? `<div class="link-flags">${flags.map((flag) => `<span class="flag">${escapeHtml(flag)}</span>`).join("")}</div>` : ""}
            </div>`;
        }).join("")
      : `<div class="no-signals">${icon("link")}<span>No links found in this message.</span></div>`;

    $("#detail-content").innerHTML = `
      <div class="detail-top">
        <span class="badge ${verdict.key}"><i class="dot"></i>${verdict.label}</span>
        <span class="detail-date">${escapeHtml(fullDate(email.received_at))}</span>
      </div>

      <div class="verdict-card ${verdict.key}">
        <div class="score-ring" aria-label="Risk score ${percent} percent">
          <svg viewBox="0 0 88 88" aria-hidden="true" focusable="false">
            <circle class="ring-bg" cx="44" cy="44" r="${radius}"></circle>
            <circle class="ring-fg" cx="44" cy="44" r="${radius}" stroke-dasharray="${circumference.toFixed(2)}" stroke-dashoffset="${offset.toFixed(2)}"></circle>
          </svg>
          <div class="score-center">
            <strong>${percent}<small>%</small></strong>
            <span>risk score</span>
          </div>
        </div>
        <div class="verdict-copy">
          <div class="eyebrow">PhishLens verdict</div>
          <h2>${verdict.headline}</h2>
          <p>${verdict.detail}</p>
        </div>
      </div>

      <div class="detail-sender">
        <span class="avatar ${avatarClass(email.from_name || email.from_email)}">${escapeHtml(initials(email.from_name || email.from_email))}</span>
        <div class="sender-meta">
          <strong>${escapeHtml(email.from_name || "Unknown sender")}</strong>
          <span>${escapeHtml(email.from_email || "Unknown address")}${email.to_email ? ` · to ${escapeHtml(email.to_email)}` : ""}</span>
        </div>
      </div>

      <h3 class="detail-subject">${escapeHtml(email.subject || "(no subject)")}</h3>
      <div class="detail-body">${formatBody(email.body)}</div>

      <div class="detail-section">
        <div class="section-head">
          <h4>Why this verdict</h4>
          <span>${signals.length} signal${signals.length === 1 ? "" : "s"}</span>
        </div>
        <div class="signal-list">${signalHtml}</div>
      </div>

      <div class="detail-section">
        <div class="section-head">
          <h4>Links in this message</h4>
          <span>${links.length} found</span>
        </div>
        <div class="link-list">${linkHtml}</div>
      </div>

      <div class="detail-footnote">${icon("info")}<span>Advisory only. If a message asks for money, passwords, or a sign-in code, confirm it with the sender through a channel you trust.</span></div>`;

    $("#detail-panel").scrollTop = 0;
  }

  function renderDetailPlaceholder() {
    $("#detail-content").innerHTML = `
      <div class="detail-placeholder">
        <span class="placeholder-icon">${icon("shield")}</span>
        <strong>Select an email</strong>
        <p>Choose a message to see its risk score, the signals we found, and every link inside it.</p>
      </div>`;
  }

  function renderDetailLoading() {
    $("#detail-content").innerHTML = `
      <div class="detail-placeholder">
        <span class="spinner"></span>
        <strong>Opening risk report</strong>
        <p>Reading the signals and links in this message.</p>
      </div>`;
  }

  function renderDetailError(message) {
    $("#detail-content").innerHTML = `
      <div class="detail-placeholder">
        <span class="placeholder-icon">${icon("alert")}</span>
        <strong>Could not open this email</strong>
        <p>${escapeHtml(message)} Try syncing again in a moment.</p>
      </div>`;
  }

  function openDetailDrawer() {
    $("#detail-panel").classList.add("open");
    $("#mobile-backdrop").hidden = false;
    document.body.classList.add("detail-open");
  }

  function closeDetailDrawer() {
    $("#detail-panel").classList.remove("open");
    $("#mobile-backdrop").hidden = true;
    document.body.classList.remove("detail-open");
  }

  /* ---------------------------------------------------------
     Sync
     --------------------------------------------------------- */

  function setSyncBusy(busy) {
    const button = $("#sync-btn");
    if (!button) return;
    button.disabled = busy;
    const svg = $("#sync-icon svg");
    if (svg) svg.classList.toggle("spin", busy);
    const label = $(".btn-text", button);
    if (label) label.textContent = busy ? "Checking…" : "Sync now";
  }

  async function syncNow({ auto = false } = {}) {
    if (state.syncing) return;
    state.syncing = true;
    setSyncBusy(true);

    try {
      const result = await api("/api/sync", { method: "POST" });
      const added = Number(result.new_emails) || 0;
      if (added > 0) state.detailCache.clear();
      await loadStatus();
      await refreshInbox();
      state.autoErrorShown = false;

      if (!auto) {
        showToast(result.message || "Inbox checked.", "success");
      } else if (added > 0) {
        showToast(result.message || `Inbox checked. ${added} new emails scanned.`, "success");
      }
    } catch (error) {
      if (!auto || !state.autoErrorShown) {
        showToast(error.message || "Could not check the inbox.", "error");
        state.autoErrorShown = true;
      }
    } finally {
      state.syncing = false;
      setSyncBusy(false);
    }
  }

  function startPolling() {
    if (state.pollTimer) window.clearInterval(state.pollTimer);
    state.pollTimer = window.setInterval(() => {
      if (state.status && state.status.connected && document.visibilityState === "visible" && !state.syncing) {
        syncNow({ auto: true });
      }
    }, 25000);

    document.addEventListener("visibilitychange", () => {
      if (document.visibilityState === "visible" && state.status && state.status.connected && !state.syncing) {
        syncNow({ auto: true });
      }
    });
  }

  async function disconnectGmail() {
    const button = $("#confirm-disconnect-btn");
    if (button) button.disabled = true;
    try {
      const result = await api("/api/disconnect", { method: "POST" });
      closeDialogById("disconnect-dialog");
      state.detailCache.clear();
      state.selectedId = null;
      await loadStatus();
      await refreshInbox();
      showToast(result.message || "Gmail disconnected. Demo inbox restored.", "success");
    } catch (error) {
      showToast(error.message || "Could not disconnect Gmail.", "error");
    } finally {
      if (button) button.disabled = false;
    }
  }

  /* ---------------------------------------------------------
     Threat lab
     --------------------------------------------------------- */

  async function ensureLab() {
    if (state.labLoaded || state.labLoading) return;
    state.labLoading = true;
    try {
      state.lab = await api("/api/lab");
      state.labLoaded = true;
      renderLab();
    } catch (error) {
      const wrap = $("#lab-chart-wrap");
      if (wrap) wrap.innerHTML = `<div class="chart-loading">${icon("alert")} Could not load lab results. Try a live drill.</div>`;
      showToast(error.message || "Could not load the threat lab.", "error");
    } finally {
      state.labLoading = false;
    }
  }

  function buildChartSvg(history) {
    const width = 760;
    const height = 300;
    const left = 46;
    const right = 20;
    const top = 26;
    const bottom = 42;
    const innerWidth = width - left - right;
    const innerHeight = height - top - bottom;
    const count = history.length;

    const xFor = (index) => (count === 1 ? left + innerWidth / 2 : left + (innerWidth * index) / (count - 1));
    const yFor = (value) => top + innerHeight * (1 - clamp01(value));

    const grid = [0, 0.25, 0.5, 0.75, 1].map((value) => {
      const y = yFor(value);
      return `<line class="chart-grid" x1="${left}" y1="${y.toFixed(1)}" x2="${width - right}" y2="${y.toFixed(1)}"></line>
        <text class="chart-axis-label" x="${left - 9}" y="${(y + 3.5).toFixed(1)}" text-anchor="end">${Math.round(value * 100)}%</text>`;
    }).join("");

    const meanPoints = history.map((row, index) => [xFor(index), yFor(row.attacked_evasion_rate)]);
    const anyPoints = history.map((row, index) => [xFor(index), yFor(row.evaded_by_any_restart)]);
    const pathFor = (points) => points
      .map((point, index) => `${index === 0 ? "M" : "L"} ${point[0].toFixed(1)} ${point[1].toFixed(1)}`)
      .join(" ");

    const baseline = yFor(0).toFixed(1);
    const areaPath = `M ${meanPoints[0][0].toFixed(1)} ${baseline} ${meanPoints
      .map((point) => `L ${point[0].toFixed(1)} ${point[1].toFixed(1)}`)
      .join(" ")} L ${meanPoints[meanPoints.length - 1][0].toFixed(1)} ${baseline} Z`;

    const anyDots = history.map((row, index) => {
      const point = anyPoints[index];
      return `<circle class="chart-point-any" cx="${point[0].toFixed(1)}" cy="${point[1].toFixed(1)}" r="4.2"><title>Round ${row.round} · any restart: ${pct(row.evaded_by_any_restart)}</title></circle>`;
    }).join("");

    const meanDots = history.map((row, index) => {
      const point = meanPoints[index];
      return `<circle class="chart-point-mean" cx="${point[0].toFixed(1)}" cy="${point[1].toFixed(1)}" r="5"><title>Round ${row.round} · mean: ${pct(row.attacked_evasion_rate)}</title></circle>`;
    }).join("");

    const valueLabels = history.map((row, index) => {
      const point = meanPoints[index];
      return `<text class="chart-value" x="${point[0].toFixed(1)}" y="${(point[1] + 18).toFixed(1)}" text-anchor="middle">${pct(row.attacked_evasion_rate, 0)}</text>`;
    }).join("");

    const xLabels = history.map((row, index) => {
      const x = xFor(index);
      return `<text class="chart-x-label" x="${x.toFixed(1)}" y="${height - 14}" text-anchor="middle">Round ${row.round}</text>`;
    }).join("");

    return `<svg viewBox="0 0 ${width} ${height}" role="presentation" focusable="false">
      <defs>
        <linearGradient id="evasionGradient" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="#1b6b53" stop-opacity="0.22"></stop>
          <stop offset="100%" stop-color="#1b6b53" stop-opacity="0"></stop>
        </linearGradient>
      </defs>
      ${grid}
      <path d="${areaPath}" fill="url(#evasionGradient)"></path>
      <path class="chart-line-any" d="${pathFor(anyPoints)}"></path>
      <path class="chart-line-mean" d="${pathFor(meanPoints)}"></path>
      ${anyDots}
      ${meanDots}
      ${valueLabels}
      ${xLabels}
    </svg>`;
  }

  function renderLab() {
    const report = state.lab;
    if (!report || !Array.isArray(report.history) || !report.history.length) return;

    const history = report.history;
    const baseline = history[0];
    const final = history[history.length - 1];
    const learned = history.reduce((total, row) => total + (Number(row.misses_added) || 0), 0);
    const deltaPoints = (Number(final.attacked_evasion_rate) - Number(baseline.attacked_evasion_rate)) * 100;

    $("#lab-baseline").textContent = pct(baseline.attacked_evasion_rate);
    $("#lab-baseline-sub").textContent = `Mean evasion · round 0 · ${pct(baseline.evaded_by_any_restart)} by any restart`;
    $("#lab-final").textContent = pct(final.attacked_evasion_rate);
    $("#lab-final-delta").textContent = Math.abs(deltaPoints) < 0.05
      ? "No change"
      : `${deltaPoints < 0 ? "↓" : "↑"} ${Math.abs(deltaPoints).toFixed(1)} pts`;
    $("#lab-final-sub").textContent = `${pct(final.evaded_by_any_restart)} any restart · round ${final.round}`;
    $("#lab-learned").textContent = learned;
    $("#lab-learned-sub").textContent = `${learned === 1 ? "variant" : "variants"} added over ${Number(report.rounds) || history.length - 1} rounds`;
    $("#lab-clean").textContent = pct(final.clean_test_accuracy);
    $("#lab-clean-sub").textContent = `${pct(final.phishing_recall)} phishing recall · ${pct(final.benign_false_positive_rate)} benign false positives`;

    const chartWrap = $("#lab-chart-wrap");
    chartWrap.innerHTML = buildChartSvg(history);
    chartWrap.setAttribute(
      "aria-label",
      `Line chart. Mean held-out evasion falls from ${pct(baseline.attacked_evasion_rate)} in round 0 to ${pct(final.attacked_evasion_rate)} in round ${final.round}. Evasion by any restart falls from ${pct(baseline.evaded_by_any_restart)} to ${pct(final.evaded_by_any_restart)}.`
    );

    const lastIndex = history.length - 1;
    $("#lab-table-body").innerHTML = history.map((row, index) => {
      const isFinal = index === lastIndex;
      const label = row.round === 0 ? "Round 0 · baseline" : `Round ${row.round}`;
      return `<tr class="${isFinal ? "final-row" : ""}">
        <td><span class="round-pill">${label}</span></td>
        <td>${Number(row.misses_added) || 0}</td>
        <td>${Number(row.training_examples) || 0}</td>
        <td>${pct(row.clean_test_accuracy)}</td>
        <td>${pct(row.phishing_recall)}</td>
        <td>${pct(row.benign_false_positive_rate)}</td>
        <td class="${isFinal ? "evasion-final" : ""}">${pct(row.attacked_evasion_rate)}</td>
        <td>${pct(row.evaded_by_any_restart)}</td>
      </tr>`;
    }).join("");
  }

  async function runLabDrill() {
    const button = $("#lab-run-btn");
    const note = $("#lab-run-note");
    if (!button || button.disabled) return;

    button.disabled = true;
    button.innerHTML = `${icon("loader", "spin")}<span class="btn-text">Running 5 rounds…</span>`;
    if (note) note.textContent = "The attacker is rewriting samples and the detector is retraining. This takes about eight seconds.";

    try {
      state.lab = await api("/api/lab/run", { method: "POST" });
      state.labLoaded = true;
      renderLab();
      if (note) note.textContent = "Fresh drill complete. The saved report was updated.";
      const final = state.lab.history[state.lab.history.length - 1];
      showToast(`Attack drill complete. Held-out evasion is now ${pct(final.attacked_evasion_rate)}.`, "success", 5000);
    } catch (error) {
      if (note) note.textContent = "The drill did not finish. Check the server and try again.";
      showToast(error.message || "Could not run the attack drill.", "error");
    } finally {
      button.disabled = false;
      button.innerHTML = `${icon("play")}<span class="btn-text">Run a live drill</span>`;
    }
  }

  /* ---------------------------------------------------------
     Views, routing, OAuth result messages
     --------------------------------------------------------- */

  function viewFromHash() {
    const raw = window.location.hash.replace(/^#\/?/, "").split("?")[0];
    return ["command", "lab", "how"].includes(raw) ? raw : "command";
  }

  function showView(view) {
    $$(".view").forEach((section) => {
      section.hidden = section.dataset.view !== view;
    });
    $$(".nav-item").forEach((link) => {
      const active = link.dataset.viewLink === view;
      link.classList.toggle("active", active);
      if (active) link.setAttribute("aria-current", "page");
      else link.removeAttribute("aria-current");
    });
    closeDetailDrawer();
    if (view === "lab") ensureLab();
    window.scrollTo({ top: 0, behavior: "auto" });
  }

  function handleOAuthMessage() {
    const params = new URLSearchParams(window.location.search);
    const gmailResult = params.get("gmail");
    if (!gmailResult) return;

    if (gmailResult === "connected") {
      showToast("Gmail connected. Your inbox is now under watch.", "success", 5000);
    } else if (gmailResult === "not_configured") {
      showToast("Gmail keys are not set yet. Follow the short guide to connect.", "info", 5000);
      openSetupDialog();
    } else if (gmailResult === "error") {
      const reason = params.get("reason");
      showToast(
        reason === "invalid_state"
          ? "Sign-in expired. Please try connecting Gmail again."
          : "Gmail sign-in did not finish. Please try again.",
        "error"
      );
    }
    window.history.replaceState({}, "", "/#/command");
  }

  /* ---------------------------------------------------------
     Events and boot
     --------------------------------------------------------- */

  function bindEvents() {
    $("#filter-chips").addEventListener("click", (event) => {
      const chip = event.target.closest(".chip");
      if (!chip) return;
      const nextFilter = chip.dataset.filter || "all";
      if (nextFilter === state.filter) return;
      state.filter = nextFilter;
      handleFilterChange();
    });

    $("#search-input").addEventListener("input", (event) => {
      state.search = event.target.value || "";
      handleFilterChange();
    });

    $("#email-list").addEventListener("click", (event) => {
      const row = event.target.closest(".email-row");
      if (!row) return;
      selectEmail(row.dataset.id, { open: true });
    });

    $("#sync-btn").addEventListener("click", () => syncNow());
    $("#connect-btn").addEventListener("click", connectGmail);
    $("#detail-close").addEventListener("click", closeDetailDrawer);
    $("#mobile-backdrop").addEventListener("click", closeDetailDrawer);
    $("#lab-run-btn").addEventListener("click", runLabDrill);
    $("#confirm-disconnect-btn").addEventListener("click", disconnectGmail);

    $("#open-guide-btn").addEventListener("click", () => {
      closeDialogById("setup-dialog");
      const scrollToSetup = () => {
        const target = $("#gmail-setup");
        if (target) target.scrollIntoView({ behavior: "smooth", block: "start" });
      };
      if (window.location.hash === "#/how") {
        scrollToSetup();
      } else {
        window.location.hash = "#/how";
        window.setTimeout(scrollToSetup, 180);
      }
    });

    document.addEventListener("click", (event) => {
      const closeButton = event.target.closest("[data-close-dialog]");
      if (closeButton) {
        closeDialogById(closeButton.dataset.closeDialog);
        return;
      }

      const copyButton = event.target.closest("[data-copy]");
      if (copyButton) {
        copyText(copyButton);
        return;
      }

      const actionButton = event.target.closest("[data-action]");
      if (!actionButton) return;
      const action = actionButton.dataset.action;
      if (action === "connect") connectGmail();
      else if (action === "setup") openSetupDialog();
      else if (action === "sync") syncNow();
      else if (action === "disconnect") openDialog($("#disconnect-dialog"));
    });

    $$("dialog.modal").forEach((dialog) => {
      dialog.addEventListener("click", (event) => {
        if (event.target === dialog) closeDialogById(dialog.id);
      });
    });

    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape") closeDetailDrawer();
    });

    window.addEventListener("resize", () => {
      if (window.innerWidth > 1180) closeDetailDrawer();
    });

    window.addEventListener("hashchange", () => showView(viewFromHash()));
  }

  async function init() {
    hydrateIcons(document);
    setupCopyButtons();
    bindEvents();
    showView(viewFromHash());
    startPolling();

    try {
      await loadStatus();
      await refreshInbox();
      state.autoErrorShown = false;
    } catch (error) {
      showToast(error.message || "Could not load the inbox. Make sure the server is running.", "error", 6000);
      const empty = $("#empty-list");
      empty.hidden = false;
      $("strong", empty).textContent = "Could not load the inbox.";
      $("p", empty).textContent = "Make sure the PhishLens server is running, then refresh this page.";
      renderDetailPlaceholder();
    }

    handleOAuthMessage();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
