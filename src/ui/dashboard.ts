import { html, raw } from "hono/html";

const BASE_STYLES = `
:root {
  color-scheme: light dark;
  --bg: #0b0f17;
  --surface: #131a26;
  --surface-2: #1a2434;
  --border: #263349;
  --text: #eef3fb;
  --muted: #98a8c0;
  --accent: #4f8cff;
  --accent-hover: #3b79ef;
  --ok: #22c55e;
  --warn: #f59e0b;
  --danger: #ef4444;
  --radius: 14px;
}
@media (prefers-color-scheme: light) {
  :root {
    --bg: #f4f6fb;
    --surface: #ffffff;
    --surface-2: #eef2f8;
    --border: #d7e0ec;
    --text: #111827;
    --muted: #55647a;
    --accent: #2563eb;
    --accent-hover: #1d4ed8;
    --ok: #16a34a;
    --warn: #d97706;
    --danger: #dc2626;
  }
}
* { box-sizing: border-box; }
body {
  margin: 0;
  font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.45;
  -webkit-font-smoothing: antialiased;
}
.wrap {
  max-width: 780px;
  margin: 0 auto;
  padding: 16px 14px 48px;
  display: flex;
  flex-direction: column;
  gap: 14px;
}
.topbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
}
.brand {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}
.brand h1 {
  margin: 0;
  font-size: 1.35rem;
  letter-spacing: -0.02em;
}
.pill {
  display: inline-flex;
  align-items: center;
  padding: 3px 10px;
  border-radius: 999px;
  font-size: 0.78rem;
  font-weight: 600;
  background: var(--surface-2);
  border: 1px solid var(--border);
  color: var(--muted);
}
.pill.ok { color: var(--ok); }
.pill.muted { color: var(--warn); }
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 16px;
  display: flex;
  flex-direction: column;
  gap: 12px;
}
.card h2 {
  margin: 0;
  font-size: 1.02rem;
}
.sub {
  margin: 0;
  font-size: 0.88rem;
  color: var(--muted);
}
.row {
  display: flex;
  gap: 8px;
  flex-wrap: wrap;
  align-items: center;
}
.col {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.grow { flex: 1 1 180px; min-width: 0; }
input, select {
  width: 100%;
  min-height: 44px;
  padding: 10px 12px;
  border-radius: 10px;
  border: 1px solid var(--border);
  background: var(--surface-2);
  color: var(--text);
  font-size: 0.96rem;
}
input:focus, select:focus {
  outline: 2px solid var(--accent);
  outline-offset: 1px;
}
.input-group {
  display: flex;
  align-items: stretch;
}
.input-group input {
  border-top-right-radius: 0;
  border-bottom-right-radius: 0;
}
.suffix {
  display: inline-flex;
  align-items: center;
  padding: 0 12px;
  background: var(--surface-2);
  border: 1px solid var(--border);
  border-left: 0;
  border-top-right-radius: 10px;
  border-bottom-right-radius: 10px;
  color: var(--muted);
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 0.85rem;
  white-space: nowrap;
}
button, .btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-height: 44px;
  padding: 0 14px;
  border-radius: 10px;
  border: 1px solid var(--border);
  background: var(--surface-2);
  color: var(--text);
  font-size: 0.92rem;
  font-weight: 600;
  cursor: pointer;
  text-decoration: none;
  white-space: nowrap;
}
button.primary, .btn.primary {
  background: var(--accent);
  border-color: var(--accent);
  color: #ffffff;
}
button.primary:hover, .btn.primary:hover { background: var(--accent-hover); }
button.danger {
  border-color: color-mix(in srgb, var(--danger) 55%, var(--border));
  color: var(--danger);
}
button.sm, .btn.sm {
  min-height: 36px;
  padding: 0 10px;
  font-size: 0.83rem;
}
button[aria-pressed="true"] {
  background: var(--accent);
  border-color: var(--accent);
  color: #ffffff;
}
.segmented {
  display: grid;
  grid-template-columns: repeat(3, 1fr);
  gap: 6px;
}
.stats-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
  gap: 8px;
}
.stat-tile {
  background: var(--surface-2);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 10px 12px;
  display: flex;
  flex-direction: column;
  gap: 2px;
}
.stat-value {
  font-size: 1.25rem;
  font-weight: 700;
  font-variant-numeric: tabular-nums;
}
.stat-label {
  font-size: 0.76rem;
  color: var(--muted);
}
.mono {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  word-break: break-all;
}
.alias-card {
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 12px;
  background: color-mix(in srgb, var(--surface-2) 55%, var(--surface));
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.alias-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.alias-email {
  font-weight: 700;
  font-size: 0.96rem;
}
.badges {
  display: flex;
  gap: 6px;
  flex-wrap: wrap;
}
.drawer {
  border-top: 1px solid var(--border);
  padding-top: 10px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.contact-item {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  padding: 8px 10px;
  border-radius: 8px;
  background: var(--surface);
  border: 1px solid var(--border);
}
.toast {
  position: fixed;
  bottom: 16px;
  left: 50%;
  transform: translateX(-50%);
  background: var(--surface);
  color: var(--text);
  border: 1px solid var(--accent);
  border-radius: 999px;
  padding: 10px 18px;
  font-size: 0.9rem;
  font-weight: 600;
  box-shadow: 0 8px 24px rgba(0, 0, 0, 0.35);
  z-index: 100;
  max-width: calc(100vw - 24px);
}
.hidden { display: none !important; }
details summary {
  cursor: pointer;
  font-weight: 700;
  list-style: none;
  display: flex;
  align-items: center;
  justify-content: space-between;
}
details summary::-webkit-details-marker { display: none; }
`;

const DASHBOARD_SCRIPT = `
(() => {
  const toastEl = document.getElementById("toast");
  const createForm = document.getElementById("quick-create-form");
  const localPartInput = document.getElementById("quick-local-part");
  const noteInput = document.getElementById("quick-note");
  const quickResultEl = document.getElementById("quick-create-result");
  const composeForm = document.getElementById("compose-form");
  const composeAliasSelect = document.getElementById("compose-alias");
  const composeRecipientInput = document.getElementById("compose-recipient");
  const composeSubjectInput = document.getElementById("compose-subject");
  const composeResultEl = document.getElementById("compose-result");
  const searchInput = document.getElementById("alias-search");
  const refreshBtn = document.getElementById("refresh-aliases");
  const aliasCountEl = document.getElementById("alias-count");
  const aliasListEl = document.getElementById("alias-list");
  const loadMoreBtn = document.getElementById("load-more-aliases");
  const catchAllModeBtns = document.querySelectorAll("[data-catchall-mode]");
  const trackerModeBtns = document.querySelectorAll("[data-tracker-mode]");
  const trackerModePillEl = document.getElementById("tracker-mode-pill");
  const statPixelsEl = document.getElementById("stat-pixels");
  const statParamsEl = document.getElementById("stat-params");
  const statRedirectsEl = document.getElementById("stat-redirects");
  const statEmailsCleanedEl = document.getElementById("stat-emails-cleaned");
  const ruleForm = document.getElementById("rule-form");
  const rulePatternInput = document.getElementById("rule-pattern");
  const ruleNoteInput = document.getElementById("rule-note");
  const rulesListEl = document.getElementById("rules-list");
  const blockedListEl = document.getElementById("blocked-list");

  let toastTimer = null;
  let searchTimer = null;
  let loadedAliases = [];
  let totalAliases = 0;

  function showToast(message) {
    if (!toastEl) return;
    toastEl.textContent = message;
    toastEl.classList.remove("hidden");
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
      toastEl.classList.add("hidden");
    }, 2800);
  }

  async function copyText(text, label) {
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        await navigator.clipboard.writeText(text);
        showToast(label || "Copied to clipboard");
        return;
      }
    } catch {
      // Clipboard API may be blocked in non-secure contexts; fall through to prompt notice.
    }
    showToast(text);
  }

  async function apiJson(url, options) {
    const res = await fetch(url, {
      credentials: "same-origin",
      ...options,
      headers: {
        "Content-Type": "application/json",
        ...(options && options.headers ? options.headers : {}),
      },
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || ("Request failed (" + res.status + ")"));
    }
    return data;
  }

  function makePill(text, extraClass) {
    const span = document.createElement("span");
    span.className = extraClass ? "pill " + extraClass : "pill";
    span.textContent = text;
    return span;
  }

  function updateComposeSelect(aliases) {
    if (!composeAliasSelect) return;
    const prevValue = composeAliasSelect.value;
    composeAliasSelect.replaceChildren();
    if (!aliases.length) {
      const opt = document.createElement("option");
      opt.value = "";
      opt.textContent = "Create an alias first";
      composeAliasSelect.appendChild(opt);
      return;
    }
    for (const alias of aliases) {
      const opt = document.createElement("option");
      opt.value = alias.id;
      opt.textContent = alias.note ? alias.email + " (" + alias.note + ")" : alias.email;
      composeAliasSelect.appendChild(opt);
    }
    if (prevValue && aliases.some((a) => a.id === prevValue)) {
      composeAliasSelect.value = prevValue;
    }
  }

  function renderContactsDrawer(drawer, contacts) {
    drawer.replaceChildren();
    if (!contacts.length) {
      const empty = document.createElement("p");
      empty.className = "sub";
      empty.textContent = "No known external contacts yet.";
      drawer.appendChild(empty);
      return;
    }

    for (const contact of contacts) {
      const item = document.createElement("div");
      item.className = "contact-item";

      const info = document.createElement("div");
      info.className = "col";

      const nameLine = document.createElement("strong");
      nameLine.textContent = contact.recipient_name
        ? contact.recipient_name + " <" + contact.recipient_email + ">"
        : contact.recipient_email;

      const raLine = document.createElement("span");
      raLine.className = "sub mono";
      const raEmail = "ra_" + contact.token + "@" + (document.body.dataset.aliasDomain || "");
      raLine.textContent = raEmail;

      info.appendChild(nameLine);
      info.appendChild(raLine);

      const actions = document.createElement("div");
      actions.className = "row";

      const copyBtn = document.createElement("button");
      copyBtn.type = "button";
      copyBtn.className = "sm";
      copyBtn.textContent = "Copy";
      copyBtn.addEventListener("click", () => copyText(raEmail, "Copied reverse-alias"));

      const mailLink = document.createElement("a");
      mailLink.className = "btn sm primary";
      mailLink.href = "mailto:" + raEmail;
      mailLink.textContent = "Mail";

      actions.appendChild(copyBtn);
      actions.appendChild(mailLink);
      item.appendChild(info);
      item.appendChild(actions);
      drawer.appendChild(item);
    }
  }

  function renderAliases(aliases) {
    if (!aliasListEl) return;
    aliasListEl.replaceChildren();
    if (!aliases.length) {
      const empty = document.createElement("p");
      empty.className = "sub";
      empty.textContent = "No aliases found.";
      aliasListEl.appendChild(empty);
      return;
    }

    for (const alias of aliases) {
      const card = document.createElement("div");
      card.className = "alias-card";

      const header = document.createElement("div");
      header.className = "alias-header";

      const emailEl = document.createElement("span");
      emailEl.className = "alias-email mono";
      emailEl.textContent = alias.email;

      const copyBtn = document.createElement("button");
      copyBtn.type = "button";
      copyBtn.className = "sm";
      copyBtn.textContent = "Copy";
      copyBtn.addEventListener("click", () => copyText(alias.email, "Copied " + alias.email));

      header.appendChild(emailEl);
      header.appendChild(copyBtn);

      const badges = document.createElement("div");
      badges.className = "badges";
      badges.appendChild(makePill(alias.enabled ? "Active" : "Muted", alias.enabled ? "ok" : "muted"));
      if (alias.source_hostname) {
        badges.appendChild(makePill(alias.source_hostname));
      }
      badges.appendChild(makePill("in: " + alias.inbound_count));
      badges.appendChild(makePill("out: " + alias.outbound_count));
      if (Number(alias.pixels_stripped_count || 0) > 0) {
        badges.appendChild(makePill("pixels: " + alias.pixels_stripped_count));
      }
      if (Number(alias.links_cleaned_count || 0) > 0) {
        badges.appendChild(makePill("links: " + alias.links_cleaned_count));
      }

      const noteRow = document.createElement("div");
      noteRow.className = "row";

      const noteField = document.createElement("input");
      noteField.type = "text";
      noteField.maxLength = 500;
      noteField.value = alias.note || "";
      noteField.placeholder = "Add note...";
      noteField.className = "grow";

      const saveNoteBtn = document.createElement("button");
      saveNoteBtn.type = "button";
      saveNoteBtn.className = "sm";
      saveNoteBtn.textContent = "Save Note";
      saveNoteBtn.addEventListener("click", async () => {
        try {
          await apiJson("/api/manage/aliases/" + encodeURIComponent(alias.id), {
            method: "PATCH",
            body: JSON.stringify({ note: noteField.value }),
          });
          showToast("Note saved");
          await loadAliases();
        } catch (err) {
          showToast(err.message);
        }
      });

      noteRow.appendChild(noteField);
      noteRow.appendChild(saveNoteBtn);

      const actionRow = document.createElement("div");
      actionRow.className = "row";

      const toggleBtn = document.createElement("button");
      toggleBtn.type = "button";
      toggleBtn.className = "sm";
      toggleBtn.textContent = alias.enabled ? "Mute" : "Enable";
      toggleBtn.addEventListener("click", async () => {
        try {
          await apiJson("/api/manage/aliases/" + encodeURIComponent(alias.id), {
            method: "PATCH",
            body: JSON.stringify({ enabled: !alias.enabled }),
          });
          showToast(alias.enabled ? "Alias muted" : "Alias enabled");
          await loadAliases();
        } catch (err) {
          showToast(err.message);
        }
      });

      const contactsBtn = document.createElement("button");
      contactsBtn.type = "button";
      contactsBtn.className = "sm";
      contactsBtn.textContent = "Known Contacts";

      const deleteBtn = document.createElement("button");
      deleteBtn.type = "button";
      deleteBtn.className = "sm danger";
      deleteBtn.textContent = "Delete";

      const confirmWrap = document.createElement("div");
      confirmWrap.className = "row hidden";

      const confirmDeleteBtn = document.createElement("button");
      confirmDeleteBtn.type = "button";
      confirmDeleteBtn.className = "sm danger";
      confirmDeleteBtn.textContent = "Confirm Delete";

      const cancelDeleteBtn = document.createElement("button");
      cancelDeleteBtn.type = "button";
      cancelDeleteBtn.className = "sm";
      cancelDeleteBtn.textContent = "Cancel";

      confirmWrap.appendChild(confirmDeleteBtn);
      confirmWrap.appendChild(cancelDeleteBtn);

      deleteBtn.addEventListener("click", () => {
        deleteBtn.classList.add("hidden");
        confirmWrap.classList.remove("hidden");
      });

      cancelDeleteBtn.addEventListener("click", () => {
        confirmWrap.classList.add("hidden");
        deleteBtn.classList.remove("hidden");
      });

      confirmDeleteBtn.addEventListener("click", async () => {
        try {
          await apiJson("/api/manage/aliases/" + encodeURIComponent(alias.id), {
            method: "DELETE",
          });
          showToast("Alias deleted & blocked");
          await Promise.all([loadAliases(), loadCatchAll()]);
        } catch (err) {
          showToast(err.message);
        }
      });

      const drawer = document.createElement("div");
      drawer.className = "drawer hidden";

      contactsBtn.addEventListener("click", async () => {
        if (!drawer.classList.contains("hidden")) {
          drawer.classList.add("hidden");
          return;
        }
        drawer.classList.remove("hidden");
        drawer.replaceChildren(makePill("Loading..."));
        try {
          const data = await apiJson(
            "/api/manage/aliases/" + encodeURIComponent(alias.id) + "/reverse-aliases",
            { method: "GET" },
          );
          renderContactsDrawer(drawer, data.reverse_aliases || []);
        } catch (err) {
          drawer.replaceChildren();
          showToast(err.message);
        }
      });

      actionRow.appendChild(toggleBtn);
      actionRow.appendChild(contactsBtn);
      actionRow.appendChild(deleteBtn);
      actionRow.appendChild(confirmWrap);

      card.appendChild(header);
      card.appendChild(badges);
      card.appendChild(noteRow);
      card.appendChild(actionRow);
      card.appendChild(drawer);
      aliasListEl.appendChild(card);
    }
  }

  function renderCatchAll(config) {
    for (const btn of trackerModeBtns) {
    btn.addEventListener("click", async () => {
      const mode = btn.getAttribute("data-tracker-mode");
      if (!mode) return;
      try {
        const updated = await apiJson("/api/manage/tracker-protection", {
          method: "PUT",
          body: JSON.stringify({ mode }),
        });
        renderTrackerProtection(updated);
        showToast("Tracker protection: " + updated.mode.replace("_", " "));
      } catch (err) {
        showToast(err.message);
      }
    });
  }

  for (const btn of catchAllModeBtns) {
      const mode = btn.getAttribute("data-catchall-mode");
      btn.setAttribute("aria-pressed", mode === config.mode ? "true" : "false");
    }

    if (rulesListEl) {
      rulesListEl.replaceChildren();
      const rules = config.rules || [];
      if (!rules.length) {
        const empty = document.createElement("p");
        empty.className = "sub";
        empty.textContent = "No wildcard rules yet.";
        rulesListEl.appendChild(empty);
      } else {
        for (const rule of rules) {
          const item = document.createElement("div");
          item.className = "contact-item";

          const info = document.createElement("div");
          info.className = "row";
          const patternEl = document.createElement("strong");
          patternEl.className = "mono";
          patternEl.textContent = rule.pattern;
          info.appendChild(patternEl);
          info.appendChild(makePill(rule.enabled ? "On" : "Off", rule.enabled ? "ok" : "muted"));
          if (rule.note) {
            const noteEl = document.createElement("span");
            noteEl.className = "sub";
            noteEl.textContent = rule.note;
            info.appendChild(noteEl);
          }

          const actions = document.createElement("div");
          actions.className = "row";

          const toggleRuleBtn = document.createElement("button");
          toggleRuleBtn.type = "button";
          toggleRuleBtn.className = "sm";
          toggleRuleBtn.textContent = rule.enabled ? "Disable" : "Enable";
          toggleRuleBtn.addEventListener("click", async () => {
            try {
              await apiJson("/api/manage/catch-all/rules/" + encodeURIComponent(rule.id), {
                method: "PATCH",
                body: JSON.stringify({ enabled: !rule.enabled }),
              });
              await loadCatchAll();
            } catch (err) {
              showToast(err.message);
            }
          });

          const delRuleBtn = document.createElement("button");
          delRuleBtn.type = "button";
          delRuleBtn.className = "sm danger";
          delRuleBtn.textContent = "Delete";
          delRuleBtn.addEventListener("click", async () => {
            try {
              await apiJson("/api/manage/catch-all/rules/" + encodeURIComponent(rule.id), {
                method: "DELETE",
              });
              await loadCatchAll();
            } catch (err) {
              showToast(err.message);
            }
          });

          actions.appendChild(toggleRuleBtn);
          actions.appendChild(delRuleBtn);
          item.appendChild(info);
          item.appendChild(actions);
          rulesListEl.appendChild(item);
        }
      }
    }

    if (blockedListEl) {
      blockedListEl.replaceChildren();
      const blocked = config.blocked_local_parts || [];
      if (!blocked.length) {
        const empty = document.createElement("p");
        empty.className = "sub";
        empty.textContent = "No blocked tombstones.";
        blockedListEl.appendChild(empty);
      } else {
        for (const localPart of blocked) {
          const item = document.createElement("div");
          item.className = "contact-item";

          const label = document.createElement("span");
          label.className = "mono";
          label.textContent = localPart;

          const unblockBtn = document.createElement("button");
          unblockBtn.type = "button";
          unblockBtn.className = "sm";
          unblockBtn.textContent = "Unblock";
          unblockBtn.addEventListener("click", async () => {
            try {
              await apiJson(
                "/api/manage/catch-all/blocked/" + encodeURIComponent(localPart),
                { method: "DELETE" },
              );
              showToast("Unblocked " + localPart);
              await loadCatchAll();
            } catch (err) {
              showToast(err.message);
            }
          });

          item.appendChild(label);
          item.appendChild(unblockBtn);
          blockedListEl.appendChild(item);
        }
      }
    }
  }

  async function loadAliases(append) {
    if (!aliasListEl) return;
    const search = searchInput ? searchInput.value.trim() : "";
    const offset = append ? loadedAliases.length : 0;
    const params = new URLSearchParams({ limit: "50", offset: String(offset) });
    if (search) params.set("search", search);
    try {
      const data = await apiJson("/api/manage/aliases?" + params.toString(), { method: "GET" });
      const page = data.aliases || [];
      totalAliases = Number(data.total || 0);
      loadedAliases = append ? loadedAliases.concat(page) : page;
      renderAliases(loadedAliases);
      if (aliasCountEl) {
        aliasCountEl.textContent = String(totalAliases);
      }
      if (loadMoreBtn) {
        if (loadedAliases.length < totalAliases) {
          loadMoreBtn.classList.remove("hidden");
        } else {
          loadMoreBtn.classList.add("hidden");
        }
      }
      if (!search) {
        updateComposeSelect(loadedAliases);
      }
    } catch (err) {
      showToast(err.message);
    }
  }

  function renderTrackerProtection(config) {
    const modeLabels = {
      disabled: "Off",
      pixels_only: "Pixels Only",
      full: "Full Protection",
    };
    const mode = config && config.mode ? config.mode : "full";
    for (const btn of trackerModeBtns) {
      const btnMode = btn.getAttribute("data-tracker-mode");
      btn.setAttribute("aria-pressed", btnMode === mode ? "true" : "false");
    }
    if (trackerModePillEl) {
      trackerModePillEl.textContent = modeLabels[mode] || mode;
      trackerModePillEl.className = mode === "disabled" ? "pill muted" : "pill ok";
    }
    const stats = (config && config.stats) || {};
    if (statPixelsEl) statPixelsEl.textContent = String(Number(stats.pixels_stripped || 0));
    if (statParamsEl) statParamsEl.textContent = String(Number(stats.params_stripped || 0));
    if (statRedirectsEl) statRedirectsEl.textContent = String(Number(stats.redirects_unwrapped || 0));
    if (statEmailsCleanedEl) statEmailsCleanedEl.textContent = String(Number(stats.emails_cleaned || 0));
  }

  async function loadTrackerProtection() {
    if (!trackerModeBtns.length && !statPixelsEl) return;
    try {
      const config = await apiJson("/api/manage/tracker-protection", { method: "GET" });
      renderTrackerProtection(config);
    } catch (err) {
      showToast(err.message);
    }
  }

  async function loadCatchAll() {
    if (!rulesListEl && !blockedListEl) return;
    try {
      const config = await apiJson("/api/manage/catch-all", { method: "GET" });
      renderCatchAll(config);
    } catch (err) {
      showToast(err.message);
    }
  }

  if (createForm) {
    createForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const payload = {
          local_part: localPartInput ? localPartInput.value.trim() : "",
          note: noteInput ? noteInput.value.trim() : "",
        };
        const data = await apiJson("/api/manage/aliases", {
          method: "POST",
          body: JSON.stringify(payload),
        });
        const alias = data.alias;
        if (localPartInput) localPartInput.value = "";
        if (noteInput) noteInput.value = "";
        if (quickResultEl && alias) {
          quickResultEl.replaceChildren();
          quickResultEl.classList.remove("hidden");

          const text = document.createElement("span");
          text.className = "mono grow";
          text.textContent = alias.email;

          const copyBtn = document.createElement("button");
          copyBtn.type = "button";
          copyBtn.className = "sm primary";
          copyBtn.textContent = "Copy";
          copyBtn.addEventListener("click", () => copyText(alias.email, "Copied " + alias.email));

          quickResultEl.appendChild(text);
          quickResultEl.appendChild(copyBtn);
          await copyText(alias.email, "Created & copied " + alias.email);
        }
        await loadAliases();
      } catch (err) {
        showToast(err.message);
      }
    });
  }

  if (composeForm) {
    composeForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const aliasId = composeAliasSelect ? composeAliasSelect.value : "";
        const recipientEmail = composeRecipientInput ? composeRecipientInput.value.trim() : "";
        const subject = composeSubjectInput ? composeSubjectInput.value.trim() : "";
        const data = await apiJson("/api/manage/reverse-alias", {
          method: "POST",
          body: JSON.stringify({
            alias_id: aliasId,
            recipient_email: recipientEmail,
            subject,
          }),
        });

        if (composeResultEl) {
          composeResultEl.replaceChildren();
          composeResultEl.classList.remove("hidden");

          const addr = document.createElement("span");
          addr.className = "mono grow";
          addr.textContent = data.reverse_alias;

          const copyBtn = document.createElement("button");
          copyBtn.type = "button";
          copyBtn.className = "sm";
          copyBtn.textContent = "Copy Reverse-Alias";
          copyBtn.addEventListener("click", () =>
            copyText(data.reverse_alias, "Copied reverse-alias"),
          );

          const mailLink = document.createElement("a");
          mailLink.className = "btn sm primary";
          mailLink.href = data.mailto_url;
          mailLink.textContent = "Open in Gmail / Mail App";

          composeResultEl.appendChild(addr);
          composeResultEl.appendChild(copyBtn);
          composeResultEl.appendChild(mailLink);
        }
      } catch (err) {
        showToast(err.message);
      }
    });
  }

  for (const btn of trackerModeBtns) {
    btn.addEventListener("click", async () => {
      const mode = btn.getAttribute("data-tracker-mode");
      if (!mode) return;
      try {
        const updated = await apiJson("/api/manage/tracker-protection", {
          method: "PUT",
          body: JSON.stringify({ mode }),
        });
        renderTrackerProtection(updated);
        showToast("Tracker protection: " + updated.mode.replace("_", " "));
      } catch (err) {
        showToast(err.message);
      }
    });
  }

  for (const btn of catchAllModeBtns) {
    btn.addEventListener("click", async () => {
      const mode = btn.getAttribute("data-catchall-mode");
      if (!mode) return;
      try {
        const updated = await apiJson("/api/manage/catch-all", {
          method: "PUT",
          body: JSON.stringify({ mode }),
        });
        renderCatchAll(updated);
        showToast("Catch-all mode: " + updated.mode);
      } catch (err) {
        showToast(err.message);
      }
    });
  }

  if (ruleForm) {
    ruleForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const pattern = rulePatternInput ? rulePatternInput.value.trim() : "";
        const note = ruleNoteInput ? ruleNoteInput.value.trim() : "";
        await apiJson("/api/manage/catch-all/rules", {
          method: "POST",
          body: JSON.stringify({ pattern, note }),
        });
        if (rulePatternInput) rulePatternInput.value = "";
        if (ruleNoteInput) ruleNoteInput.value = "";
        showToast("Rule added");
        await loadCatchAll();
      } catch (err) {
        showToast(err.message);
      }
    });
  }

  if (searchInput) {
    searchInput.addEventListener("input", () => {
      if (searchTimer) clearTimeout(searchTimer);
      searchTimer = setTimeout(() => {
        loadAliases();
      }, 200);
    });
  }

  if (refreshBtn) {
    refreshBtn.addEventListener("click", () => {
      loadAliases(false);
      loadCatchAll();
      loadTrackerProtection();
    });
  }

  if (loadMoreBtn) {
    loadMoreBtn.addEventListener("click", () => {
      loadAliases(true);
    });
  }

  const passkeyForm = document.getElementById("passkey-add-form");
  const passkeyLabelInput = document.getElementById("passkey-label");
  const passkeysListEl = document.getElementById("passkeys-list");

  function b64urlToBuf(str) {
    const pad = "=".repeat((4 - (str.length % 4)) % 4);
    const bin = atob(str.replace(/-/g, "+").replace(/_/g, "/") + pad);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes.buffer;
  }

  function bufToB64url(buf) {
    const bytes = new Uint8Array(buf);
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/, "");
  }

  async function loadPasskeys() {
    if (!passkeysListEl) return;
    try {
      const data = await apiJson("/api/manage/passkeys", { method: "GET" });
      const items = data.passkeys || [];
      passkeysListEl.replaceChildren();
      if (!items.length) {
        const empty = document.createElement("p");
        empty.className = "sub";
        empty.textContent = "No passkeys registered.";
        passkeysListEl.appendChild(empty);
        return;
      }
      for (const pk of items) {
        const row = document.createElement("div");
        row.className = "contact-item";
        const info = document.createElement("div");
        info.className = "col";
        const title = document.createElement("strong");
        title.textContent = pk.label || "Passkey";
        const meta = document.createElement("span");
        meta.className = "sub";
        meta.textContent =
          (pk.backed_up ? "Synced passkey" : pk.device_type) +
          (pk.last_used_at ? " • Last used " + pk.last_used_at.slice(0, 10) : " • Added " + pk.created_at.slice(0, 10));
        info.appendChild(title);
        info.appendChild(meta);
        row.appendChild(info);

        if (items.length > 1) {
          const delBtn = document.createElement("button");
          delBtn.type = "button";
          delBtn.className = "sm danger";
          delBtn.textContent = "Remove";
          delBtn.addEventListener("click", async () => {
            if (!confirm("Remove passkey '" + (pk.label || "Passkey") + "'?")) return;
            try {
              await apiJson("/api/manage/passkeys/" + encodeURIComponent(pk.id), {
                method: "DELETE",
              });
              showToast("Passkey removed");
              await loadPasskeys();
            } catch (err) {
              showToast(err.message);
            }
          });
          row.appendChild(delBtn);
        }
        passkeysListEl.appendChild(row);
      }
    } catch (err) {
      showToast(err.message);
    }
  }

  if (passkeyForm) {
    passkeyForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!window.PublicKeyCredential) {
        showToast("WebAuthn Passkeys are not supported in this browser");
        return;
      }
      try {
        const start = await apiJson("/api/auth/passkey/register/options", {
          method: "POST",
          body: JSON.stringify({}),
        });
        const opts = start.options;
        const publicKey = {
          ...opts,
          challenge: b64urlToBuf(opts.challenge),
          user: { ...opts.user, id: b64urlToBuf(opts.user.id) },
          excludeCredentials: (opts.excludeCredentials || []).map((cred) => ({
            ...cred,
            id: b64urlToBuf(cred.id),
          })),
        };
        const cred = await navigator.credentials.create({ publicKey });
        if (!cred) throw new Error("Passkey registration cancelled");
        const att = cred.response;
        const payload = {
          challengeId: start.challengeId,
          label: passkeyLabelInput ? passkeyLabelInput.value.trim() : "",
          response: {
            id: cred.id,
            rawId: bufToB64url(cred.rawId),
            type: cred.type,
            clientExtensionResults: cred.getClientExtensionResults(),
            authenticatorAttachment: cred.authenticatorAttachment || undefined,
            response: {
              clientDataJSON: bufToB64url(att.clientDataJSON),
              attestationObject: bufToB64url(att.attestationObject),
              transports: typeof att.getTransports === "function" ? att.getTransports() : [],
            },
          },
        };
        await apiJson("/api/auth/passkey/register/verify", {
          method: "POST",
          body: JSON.stringify(payload),
        });
        if (passkeyLabelInput) passkeyLabelInput.value = "";
        showToast("Passkey registered");
        await loadPasskeys();
      } catch (err) {
        showToast(err.message || "Passkey registration failed");
      }
    });
  }

  if (aliasListEl) {
    loadAliases(false);
    loadCatchAll();
    loadTrackerProtection();
    loadPasskeys();
  }
})();
`;

const PASSKEY_LOGIN_SCRIPT = `
(() => {
  const statusEl = document.getElementById("passkey-status");
  const signInBtn = document.getElementById("passkey-signin-btn");
  const registerForm = document.getElementById("passkey-bootstrap-form");
  const labelInput = document.getElementById("passkey-bootstrap-label");

  function setStatus(msg, isError) {
    if (!statusEl) return;
    statusEl.textContent = msg;
    statusEl.classList.remove("hidden");
    statusEl.style.color = isError ? "var(--danger)" : "var(--muted)";
  }

  function b64urlToBuf(str) {
    const pad = "=".repeat((4 - (str.length % 4)) % 4);
    const bin = atob(str.replace(/-/g, "+").replace(/_/g, "/") + pad);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes.buffer;
  }

  function bufToB64url(buf) {
    const bytes = new Uint8Array(buf);
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/, "");
  }

  async function postJson(url, body) {
    const res = await fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body || {}),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || ("Request failed (" + res.status + ")"));
    return data;
  }

  if (signInBtn) {
    signInBtn.addEventListener("click", async () => {
      if (!window.PublicKeyCredential) {
        setStatus("WebAuthn Passkeys are not supported in this browser.", true);
        return;
      }
      signInBtn.disabled = true;
      setStatus("Waiting for passkey...", false);
      try {
        const start = await postJson("/api/auth/passkey/login/options", {});
        const opts = start.options;
        const publicKey = {
          ...opts,
          challenge: b64urlToBuf(opts.challenge),
          allowCredentials: (opts.allowCredentials || []).map((cred) => ({
            ...cred,
            id: b64urlToBuf(cred.id),
          })),
        };
        const assertion = await navigator.credentials.get({ publicKey });
        if (!assertion) throw new Error("Passkey sign-in cancelled");
        const resp = assertion.response;
        await postJson("/api/auth/passkey/login/verify", {
          challengeId: start.challengeId,
          response: {
            id: assertion.id,
            rawId: bufToB64url(assertion.rawId),
            type: assertion.type,
            clientExtensionResults: assertion.getClientExtensionResults(),
            authenticatorAttachment: assertion.authenticatorAttachment || undefined,
            response: {
              clientDataJSON: bufToB64url(resp.clientDataJSON),
              authenticatorData: bufToB64url(resp.authenticatorData),
              signature: bufToB64url(resp.signature),
              userHandle: resp.userHandle ? bufToB64url(resp.userHandle) : undefined,
            },
          },
        });
        window.location.reload();
      } catch (err) {
        setStatus(err.message || "Passkey sign-in failed", true);
        signInBtn.disabled = false;
      }
    });
  }

  if (registerForm) {
    registerForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!window.PublicKeyCredential) {
        setStatus("WebAuthn Passkeys are not supported in this browser.", true);
        return;
      }
      setStatus("Creating passkey...", false);
      try {
        const start = await postJson("/api/auth/passkey/register/options", {});
        const opts = start.options;
        const publicKey = {
          ...opts,
          challenge: b64urlToBuf(opts.challenge),
          user: { ...opts.user, id: b64urlToBuf(opts.user.id) },
          excludeCredentials: (opts.excludeCredentials || []).map((cred) => ({
            ...cred,
            id: b64urlToBuf(cred.id),
          })),
        };
        const cred = await navigator.credentials.create({ publicKey });
        if (!cred) throw new Error("Passkey registration cancelled");
        const att = cred.response;
        await postJson("/api/auth/passkey/register/verify", {
          challengeId: start.challengeId,
          label: labelInput ? labelInput.value.trim() : "",
          response: {
            id: cred.id,
            rawId: bufToB64url(cred.rawId),
            type: cred.type,
            clientExtensionResults: cred.getClientExtensionResults(),
            authenticatorAttachment: cred.authenticatorAttachment || undefined,
            response: {
              clientDataJSON: bufToB64url(att.clientDataJSON),
              attestationObject: bufToB64url(att.attestationObject),
              transports: typeof att.getTransports === "function" ? att.getTransports() : [],
            },
          },
        });
        window.location.reload();
      } catch (err) {
        setStatus(err.message || "Passkey registration failed", true);
      }
    });
  }
})();
`;

/**
 * Renders the mobile-first, CSP-nonced `freelay` dashboard or Passkey login gate HTML page.
 *
 * All dynamic DOM rendering in the client script uses `document.createElement` + `textContent`
 * and `addEventListener` inside a single nonced `<script>` block with zero inline event handlers.
 */
export function renderDashboardHtml(opts: {
  authenticated: boolean;
  hasPasskeys?: boolean;
  tailscaleUser?: string | null;
  nonce: string;
  aliasDomain: string;
  publicBaseUrl: string | null;
}): string {
  const hasPasskeys = opts.hasPasskeys ?? true;
  if (!opts.authenticated) {
    const loginDoc = html`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>freelay — Sign In</title>
  <style>${raw(BASE_STYLES)}</style>
</head>
<body data-alias-domain="${opts.aliasDomain}">
  <main class="wrap">
    <header class="topbar">
      <div class="brand">
        <h1>freelay</h1>
        <span class="pill">@${opts.aliasDomain}</span>
        ${opts.tailscaleUser ? html`<span class="pill ok">Tailscale: ${opts.tailscaleUser}</span>` : html``}
      </div>
    </header>
    <section class="card">
      ${
        hasPasskeys
          ? html`<h2>Admin Sign In</h2>
            <p class="sub">Verify with your registered WebAuthn Passkey (Touch ID, Face ID, or security key).</p>
            <button id="passkey-signin-btn" type="button" class="primary">Sign In with Passkey</button>`
          : html`<h2>First-Time Passkey Setup</h2>
            <p class="sub">No passkeys are registered yet. Register your first WebAuthn Passkey on this Tailscale-protected admin instance.</p>
            <form id="passkey-bootstrap-form" class="col">
              <input
                id="passkey-bootstrap-label"
                type="text"
                maxlength="80"
                placeholder="Passkey label (e.g. MacBook Touch ID, iPhone)"
                required
              >
              <button type="submit" class="primary">Register Passkey</button>
            </form>`
      }
      <p id="passkey-status" class="sub hidden" role="status" aria-live="polite"></p>
    </section>
  </main>
  <script nonce="${opts.nonce}">${raw(PASSKEY_LOGIN_SCRIPT)}</script>
</body>
</html>`;
    return String(loginDoc);
  }

  const dashboardDoc = html`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>freelay — Email Alias Relay</title>
  <style>${raw(BASE_STYLES)}</style>
</head>
<body data-alias-domain="${opts.aliasDomain}" data-public-base-url="${opts.publicBaseUrl ?? ""}">
  <main class="wrap">
    <header class="topbar">
      <div class="brand">
        <h1>freelay</h1>
        <span class="pill">@${opts.aliasDomain}</span>
      </div>
      <form method="POST" action="/logout">
        <button type="submit" class="sm">Sign Out</button>
      </form>
    </header>

    <section class="card">
      <h2>Quick Create Alias</h2>
      <form id="quick-create-form" class="col">
        <div class="input-group">
          <input
            id="quick-local-part"
            type="text"
            placeholder="Custom local-part (leave blank for random)"
            autocomplete="off"
            autocapitalize="none"
          >
          <span class="suffix">@${opts.aliasDomain}</span>
        </div>
        <div class="row">
          <input
            id="quick-note"
            type="text"
            maxlength="500"
            placeholder="Optional note (e.g. Dentist, Chase 2026)"
            class="grow"
          >
          <button type="submit" class="primary">Create &amp; Copy</button>
        </div>
      </form>
      <div id="quick-create-result" class="contact-item hidden"></div>
    </section>

    <section class="card">
      <h2>Compose as Alias (Send Cold Email)</h2>
      <p class="sub">Generate a private reverse-alias for any external recipient to send from Gmail without leaking your real address.</p>
      <form id="compose-form" class="col">
        <select id="compose-alias" required></select>
        <input
          id="compose-recipient"
          type="email"
          placeholder="External recipient (e.g. support@vendor.com)"
          required
        >
        <div class="row">
          <input
            id="compose-subject"
            type="text"
            placeholder="Optional subject"
            class="grow"
          >
          <button type="submit" class="primary">Generate Reverse-Alias</button>
        </div>
      </form>
      <div id="compose-result" class="contact-item hidden"></div>
    </section>

    <section class="card">
      <details>
        <summary>
          <span>Tracker Protection</span>
          <span id="tracker-mode-pill" class="pill ok">Full Protection</span>
        </summary>
        <div class="col" style="margin-top: 12px;">
          <p class="sub">Strips spy tracking pixels, CSS beacons, and URL tracking parameters before mail reaches your inbox. Zero email content is stored.</p>
          <div class="segmented" role="group" aria-label="Tracker Protection Mode">
            <button type="button" data-tracker-mode="disabled" aria-pressed="false">Off</button>
            <button type="button" data-tracker-mode="pixels_only" aria-pressed="false">Pixels Only</button>
            <button type="button" data-tracker-mode="full" aria-pressed="false">Full Protection</button>
          </div>
          <div class="stats-grid" aria-label="Tracker Protection Metrics">
            <div class="stat-tile">
              <span id="stat-pixels" class="stat-value">0</span>
              <span class="stat-label">Spy Pixels Blocked</span>
            </div>
            <div class="stat-tile">
              <span id="stat-params" class="stat-value">0</span>
              <span class="stat-label">Params Stripped</span>
            </div>
            <div class="stat-tile">
              <span id="stat-redirects" class="stat-value">0</span>
              <span class="stat-label">Redirects Unwrapped</span>
            </div>
            <div class="stat-tile">
              <span id="stat-emails-cleaned" class="stat-value">0</span>
              <span class="stat-label">Emails Cleaned</span>
            </div>
          </div>
        </div>
      </details>
    </section>

    <section class="card">
      <details>
        <summary>
          <span>Catch-All Control Panel</span>
          <span class="pill">Live Policy</span>
        </summary>
        <div class="col" style="margin-top: 12px;">
          <div class="segmented" role="group" aria-label="Catch-All Mode">
            <button type="button" data-catchall-mode="disabled" aria-pressed="false">Off</button>
            <button type="button" data-catchall-mode="rules" aria-pressed="false">Wildcard Rules</button>
            <button type="button" data-catchall-mode="all" aria-pressed="false">Open Catch-All</button>
          </div>
          <form id="rule-form" class="row">
            <input
              id="rule-pattern"
              type="text"
              placeholder="Wildcard pattern (e.g. go-*, *.vip)"
              class="grow"
              required
            >
            <input
              id="rule-note"
              type="text"
              maxlength="500"
              placeholder="Rule note"
              class="grow"
            >
            <button type="submit">Add Rule</button>
          </form>
          <div id="rules-list" class="col"></div>
          <details>
            <summary>
              <span>Blocked (Deleted) Addresses</span>
              <span class="pill">Tombstones</span>
            </summary>
            <div id="blocked-list" class="col" style="margin-top: 8px;"></div>
          </details>
        </div>
      </details>
    </section>

    <section class="card">
      <details>
        <summary>
          <span>Passkeys &amp; Security</span>
          <span class="pill ok">WebAuthn</span>
        </summary>
        <div class="col" style="margin-top: 12px;">
          <form id="passkey-add-form" class="row">
            <input
              id="passkey-label"
              type="text"
              maxlength="80"
              placeholder="New passkey label (e.g. iPhone, YubiKey)"
              class="grow"
              required
            >
            <button type="submit" class="primary">Add Passkey</button>
          </form>
          <div id="passkeys-list" class="col"></div>
        </div>
      </details>
    </section>

    <section class="card">
      <div class="row">
        <div class="row grow">
          <h2>Aliases</h2>
          <span id="alias-count" class="pill">0</span>
        </div>
        <button id="refresh-aliases" type="button" class="sm">Refresh</button>
      </div>
      <input
        id="alias-search"
        type="search"
        placeholder="Search aliases, notes, or sources..."
        autocomplete="off"
      >
      <div id="alias-list" class="col"></div>
      <button id="load-more-aliases" type="button" class="hidden">Load More</button>
    </section>
  </main>

  <div id="toast" class="toast hidden" role="status" aria-live="polite"></div>
  <script nonce="${opts.nonce}">${raw(DASHBOARD_SCRIPT)}</script>
</body>
</html>`;
  return String(dashboardDoc);
}

/**
 * Renders the non-mutating RFC 8058 confirmation HTML page for `GET /api/unsubscribe/:token`.
 */
export function renderUnsubscribeHtml(opts: {
  nonce: string;
  valid: boolean;
  aliasEmail?: string;
  token?: string;
  muted?: boolean;
  errorMessage?: string;
}): string {
  const doc = html`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>freelay — Mute Alias</title>
  <style>${raw(BASE_STYLES)}</style>
</head>
<body>
  <main class="wrap">
    <header class="topbar">
      <div class="brand">
        <h1>freelay</h1>
        <span class="pill">1-Click Mute</span>
      </div>
    </header>
    <section class="card">
      ${
        opts.valid
          ? html`<h2>Mute Email Alias</h2>
            <p class="sub">
              Confirm muting <strong class="mono">${opts.aliasEmail ?? ""}</strong>.
              Future emails sent to this alias will be dropped silently without alerting the sender.
            </p>
            ${
              opts.muted
                ? html`<p class="pill muted">This alias is already muted.</p>`
                : html``
            }
            <form method="POST" action="/api/unsubscribe/${opts.token ?? ""}">
              <button type="submit" class="primary">Mute Alias</button>
            </form>`
          : html`<h2>Invalid Unsubscribe Link</h2>
            <p class="sub">${opts.errorMessage ?? "Unable to verify unsubscribe link."}</p>`
      }
    </section>
  </main>
</body>
</html>`;
  return String(doc);
}
