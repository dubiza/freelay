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
    });
  }

  if (loadMoreBtn) {
    loadMoreBtn.addEventListener("click", () => {
      loadAliases(true);
    });
  }

  if (aliasListEl) {
    loadAliases(false);
    loadCatchAll();
  }
})();
`;

/**
 * Renders the mobile-first, CSP-nonced `freelay` dashboard or login gate HTML page.
 *
 * All dynamic DOM rendering in the client script uses `document.createElement` + `textContent`
 * and `addEventListener` inside a single nonced `<script>` block with zero inline event handlers.
 */
export function renderDashboardHtml(opts: {
  authenticated: boolean;
  nonce: string;
  aliasDomain: string;
  publicBaseUrl: string | null;
}): string {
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
      </div>
    </header>
    <section class="card">
      <h2>Admin Sign In</h2>
      <p class="sub">Enter your ADMIN_API_KEY to manage aliases, reverse-aliases, and catch-all rules.</p>
      <form method="POST" action="/login" class="col">
        <input
          type="password"
          name="api_key"
          placeholder="ADMIN_API_KEY"
          required
          autocomplete="current-password"
        >
        <button type="submit" class="primary">Sign In</button>
      </form>
    </section>
  </main>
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
