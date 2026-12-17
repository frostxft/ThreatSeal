const el = (id) => document.getElementById(id);

const add = (parent, tag, text = "", cls = "") => {
  const node = document.createElement(tag);
  if (text !== "" && text !== null && text !== undefined) {
    node.textContent = String(text);
  }
  if (cls) node.className = cls;
  parent.append(node);
  return node;
};

const VALID_VERDICTS = new Set(["high", "medium", "low"]);
const ACTORS = ["JLM0364", "RKD0604", "TNM0961", "KLH0596", "FBA0348"];

function verdictClass(verdict) {
  const v = String(verdict || "").toLowerCase();
  return VALID_VERDICTS.has(v) ? v : "low";
}

function formatTs(ts) {
  if (!ts) return "";
  return String(ts).replace("T", " ").replace(/\+00:00$/, " UTC").replace(/Z$/, " UTC");
}

function shortHash(hex) {
  if (!hex) return "";
  const s = String(hex);
  return s.length > 16 ? s.slice(0, 12) + "…" + s.slice(-6) : s;
}

async function api(path, options) {
  const response = await fetch("/v1/api-sec" + path, options);
  if (!response.ok) {
    let detail = "The API security request failed or the input is invalid.";
    if (response.status === 413) {
      detail = "The submitted payload is too large.";
    } else if (response.status === 404) {
      detail = "The requested alert was not found.";
    } else {
      try {
        const body = await response.json();
        if (typeof body?.detail === "string" && body.detail.length < 200) {
          detail = body.detail;
        }
      } catch {
        // Keep generic message.
      }
    }
    throw new Error(detail);
  }
  return response.json();
}

async function sha256Hex(file) {
  if (!globalThis.crypto?.subtle?.digest) {
    throw new Error(
      "Client-side SHA-256 hashing is unavailable in this browser context. Paste the SHA-256 hash instead."
    );
  }
  const buffer = await file.arrayBuffer();
  const digest = await crypto.subtle.digest("SHA-256", buffer);
  const bytes = new Uint8Array(digest);
  let hex = "";
  for (const b of bytes) {
    hex += b.toString(16).padStart(2, "0");
  }
  return hex;
}

function addPills(parent, item) {
  const wrap = add(parent, "div", "", "apisec-pills");
  const v = verdictClass(item.verdict);
  const scoreText = item.score !== undefined && item.score !== null ? " · " + item.score : "";
  add(wrap, "span", v.toUpperCase() + scoreText, "apisec-pill " + v);
  if (item.synthetic) {
    add(wrap, "span", "SYNTHETIC", "apisec-pill");
  }
  if (item.matched_file?.renamed) {
    add(wrap, "span", "RENAMED", "apisec-pill high");
  }
}

function renderMatchedFile(parent, mf) {
  const card = add(parent, "div", "", "apisec-hash-card");
  const heading = mf.renamed
    ? "Sensitive file match — RENAMED"
    : "Sensitive file match";
  add(card, "h3", heading);
  if (mf.renamed) {
    add(
      card,
      "p",
      "Observed as " +
        (mf.observed_name || "unknown") +
        ", but its SHA-256 matches registered file " +
        (mf.name || "unknown") +
        "."
    );
  } else {
    add(card, "p", "File: " + (mf.name || mf.observed_name || "unknown"));
  }
  const meta = [
    mf.classification ? "Classification: " + mf.classification : "",
    mf.owner ? "Owner: " + mf.owner : "",
  ]
    .filter(Boolean)
    .join(" · ");
  if (meta) add(card, "p", meta);
  if (mf.description) add(card, "p", mf.description);
  if (mf.sha256) {
    const p = add(card, "p", "SHA-256: ");
    add(p, "code", mf.sha256, "apisec-mono");
  }
}

function init() {
  const apiTab = el("api-tab");
  const apiView = el("api-sec-view");
  const caseView = el("case-view");
  const emailView = el("email-view");
  const casesTab = el("cases-tab");
  const emailTab = el("email-tab");
  const simBtn = el("apisec-sim-btn");
  const checkBtn = el("apisec-check-btn");
  const clearBtn = el("apisec-clear-btn");
  const summaryEl = el("apisec-summary");
  const verdictSelect = el("apisec-verdict");
  const statusEl = el("apisec-status");
  const alertsEl = el("apisec-alerts");
  const inspectionEl = el("apisec-inspection");
  const simPanel = el("apisec-sim-panel");
  const checkPanel = el("apisec-check-panel");

  if (!apiTab || !apiView || !inspectionEl || !simPanel || !checkPanel) {
    return;
  }

  let listRequest = 0;
  let detailRequest = 0;
  let selectedId = null;
  let scenariosCache = [];
  let simBuilt = false;
  let checkBuilt = false;
  let hashesTableBody = null;

  function setMode(mode) {
    // Strictly ONE right-pane mode visible at a time.
    inspectionEl.hidden = mode !== "inspection";
    simPanel.hidden = mode !== "sim";
    checkPanel.hidden = mode !== "check";
    if (simBtn) simBtn.setAttribute("aria-pressed", String(mode === "sim"));
    if (checkBtn) checkBtn.setAttribute("aria-pressed", String(mode === "check"));
    if (mode !== "inspection") {
      selectedId = null;
    }
    syncQueueSelection();
  }

  function syncQueueSelection() {
    if (!alertsEl) return;
    for (const btn of alertsEl.querySelectorAll("button")) {
      btn.setAttribute("aria-pressed", String(Boolean(selectedId) && btn.dataset.id === selectedId));
    }
  }

  function showPlaceholder() {
    inspectionEl.replaceChildren();
    add(
      inspectionEl,
      "p",
      "Select an API alert from the queue, simulate traffic, or check a raw HTTP request / file hash.",
      "apisec-placeholder"
    );
  }

  function renderAlert(item) {
    inspectionEl.replaceChildren();
    const title = [item.method, item.endpoint].filter(Boolean).join(" ") || item.id || "API alert";
    add(inspectionEl, "h2", title);
    addPills(inspectionEl, item);

    const who = [item.display_name, item.actor].filter(Boolean).join(" (") +
      (item.display_name && item.actor ? ")" : "");
    const metaParts = [
      who,
      item.status !== undefined && item.status !== null ? "HTTP " + item.status : "",
      formatTs(item.ts),
      item.device_fingerprint ? "Device: " + item.device_fingerprint : "",
      item.scenario ? "Scenario: " + item.scenario : "",
    ].filter(Boolean);
    add(inspectionEl, "p", metaParts.join(" · "), "apisec-meta");

    if (typeof item.linked_case_url === "string" && item.linked_case_url.startsWith("/?actor=")) {
      const link = add(inspectionEl, "a", "Open linked investigation", "apisec-case-link");
      link.href = item.linked_case_url;
    }

    if (item.matched_file) {
      renderMatchedFile(inspectionEl, item.matched_file);
    }

    add(inspectionEl, "h3", "Why this was flagged");
    const reasons = Array.isArray(item.reasons) ? item.reasons : [];
    if (reasons.length) {
      const list = add(inspectionEl, "ul", "", "apisec-reasons");
      for (const reason of reasons) {
        const li = add(list, "li");
        add(li, "strong", reason.plain_title || reason.code || "Signal");
        const sev = verdictClass(reason.severity || item.verdict);
        const pts = reason.points !== undefined ? " (+" + reason.points + ")" : "";
        add(li, "span", sev + pts, "apisec-pill " + sev);
        add(li, "p", reason.plain_summary || reason.explanation || "");
      }
    } else {
      add(inspectionEl, "p", "No configured security signals matched this request.");
    }

    if (item.raw_http) {
      add(inspectionEl, "h3", "Raw HTTP");
      add(inspectionEl, "pre", item.raw_http, "apisec-pre");
    }
  }

  async function openAlert(item) {
    const request = ++detailRequest;
    selectedId = item.id;
    setMode("inspection");
    selectedId = item.id;
    syncQueueSelection();
    inspectionEl.replaceChildren();
    add(inspectionEl, "p", "Loading alert details…", "apisec-placeholder");
    try {
      const full = await api("/alerts/" + encodeURIComponent(item.id));
      if (request === detailRequest) renderAlert(full);
    } catch (error) {
      if (request === detailRequest) {
        inspectionEl.replaceChildren();
        add(inspectionEl, "p", error.message);
      }
    }
  }

  function formatSummary(data) {
    if (!data || typeof data !== "object") return "API security ready.";
    const total = data.total_alerts ?? data.total ?? data.alerts ?? 0;
    const high = data.high ?? data.by_verdict?.high ?? 0;
    const medium = data.medium ?? data.by_verdict?.medium ?? 0;
    const low = data.low ?? data.by_verdict?.low ?? 0;
    const hashes = data.sensitive_files ?? data.hash_count ?? data.hashes;
    const parts = [
      total + " alerts",
      high + " high",
      medium + " medium",
      low + " low",
    ];
    if (hashes !== undefined) parts.push(hashes + " protected file hashes");
    if (data.scenario_count !== undefined) parts.push(data.scenario_count + " scenarios");
    return parts.join(" · ");
  }

  async function refreshSummary() {
    if (!summaryEl) return;
    try {
      const data = await api("/summary");
      summaryEl.textContent = formatSummary(data);
    } catch {
      summaryEl.textContent = "Unable to load API security summary.";
    }
  }

  async function refreshAlerts() {
    if (!alertsEl || !statusEl) return;
    const request = ++listRequest;
    alertsEl.replaceChildren();
    statusEl.textContent = "Loading API alerts…";
    const verdict = verdictSelect ? verdictSelect.value : "all";
    const params = new URLSearchParams();
    if (verdict && verdict !== "all") params.set("verdict", verdict);
    const qs = params.toString() ? "?" + params.toString() : "";
    try {
      const items = await api("/alerts" + qs);
      if (request !== listRequest) return;
      const list = Array.isArray(items) ? items : [];
      statusEl.textContent = list.length
        ? list.length + (list.length === 1 ? " alert in this view" : " alerts in this view")
        : "No API alerts in this view.";
      for (const item of list) {
        const row = add(alertsEl, "button", "");
        row.type = "button";
        row.dataset.id = item.id;
        row.setAttribute("aria-pressed", String(item.id === selectedId));
        const head = add(row, "div", "", "apisec-row-head");
        const label = [item.method, item.endpoint].filter(Boolean).join(" ") || item.id;
        add(head, "strong", label);
        addPills(row, item);
        const sub = [
          item.display_name || item.actor,
          item.top_reason || "No configured signals",
        ]
          .filter(Boolean)
          .join(" · ");
        add(row, "small", sub);
        row.addEventListener("click", () => openAlert(item));
      }
    } catch (error) {
      if (request === listRequest) {
        statusEl.textContent = error.message;
      }
    }
  }

  async function refreshAll() {
    await Promise.all([refreshSummary(), refreshAlerts()]);
  }

  function buildSimPanel() {
    if (simBuilt) return;
    simBuilt = true;
    simPanel.replaceChildren();
    add(simPanel, "h2", "Simulate API traffic");
    add(
      simPanel,
      "p",
      "Generate synthetic requests to test BOLA, device fingerprint, and sensitive file hash detection.",
      "apisec-meta"
    );

    const form = add(simPanel, "form");
    const scenLabel = add(form, "label", "Scenario");
    scenLabel.htmlFor = "apisec-sim-scenario";
    const scenSelect = add(form, "select");
    scenSelect.id = "apisec-sim-scenario";

    const descEl = add(form, "p", "", "apisec-desc");

    for (const s of scenariosCache) {
      const opt = add(scenSelect, "option", s.title || s.id);
      opt.value = s.id;
    }
    const updateDesc = () => {
      const found = scenariosCache.find((s) => s.id === scenSelect.value);
      descEl.textContent = found?.description || "";
    };
    scenSelect.addEventListener("change", updateDesc);
    updateDesc();

    const actorLabel = add(form, "label", "Actor");
    actorLabel.htmlFor = "apisec-sim-actor";
    const actorSelect = add(form, "select");
    actorSelect.id = "apisec-sim-actor";
    for (const actor of ACTORS) {
      const opt = add(actorSelect, "option", actor);
      opt.value = actor;
    }

    const submit = add(form, "button", "Run simulation");
    submit.type = "submit";

    const simStatus = add(simPanel, "p", "", "apisec-meta");
    simStatus.setAttribute("role", "status");
    const resultsWrap = add(simPanel, "div", "", "apisec-sim-results");

    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      submit.disabled = true;
      simStatus.textContent = "Running simulation…";
      resultsWrap.replaceChildren();
      try {
        const res = await api("/generate", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            scenario: scenSelect.value,
            actor: actorSelect.value,
            record: true,
          }),
        });
        const generated = Array.isArray(res.alerts) ? res.alerts : [];
        simStatus.textContent =
          "Generated " + (res.generated_count ?? generated.length) + " synthetic events.";
        for (const alert of generated) {
          const btn = add(resultsWrap, "button");
          btn.type = "button";
          add(btn, "strong", [alert.method, alert.endpoint].filter(Boolean).join(" ") || alert.id);
          addPills(btn, alert);
          add(btn, "small", alert.top_reason || "No configured signals");
          btn.addEventListener("click", () => {
            selectedId = alert.id;
            setMode("inspection");
            selectedId = alert.id;
            syncQueueSelection();
            renderAlert(alert);
          });
        }
        await refreshAll();
      } catch (error) {
        simStatus.textContent = error.message;
      } finally {
        submit.disabled = false;
      }
    });
  }

  async function refreshHashesTable() {
    if (!hashesTableBody) return;
    hashesTableBody.replaceChildren();
    const loadingRow = add(hashesTableBody, "tr");
    const loadingCell = add(loadingRow, "td", "Loading registered hashes…");
    loadingCell.colSpan = 4;
    try {
      const items = await api("/hashes");
      hashesTableBody.replaceChildren();
      const list = Array.isArray(items) ? items : [];
      if (!list.length) {
        const tr = add(hashesTableBody, "tr");
        const td = add(tr, "td", "No sensitive file hashes registered.");
        td.colSpan = 4;
        return;
      }
      for (const entry of list) {
        const tr = add(hashesTableBody, "tr");
        add(tr, "td", entry.name || "");
        add(tr, "td", entry.classification || "");
        add(tr, "td", entry.owner || "");
        const hashTd = add(tr, "td", "", "apisec-mono");
        hashTd.title = entry.sha256 || "";
        add(hashTd, "code", shortHash(entry.sha256));
      }
    } catch (error) {
      hashesTableBody.replaceChildren();
      const tr = add(hashesTableBody, "tr");
      const td = add(tr, "td", error.message);
      td.colSpan = 4;
    }
  }

  function buildCheckPanel() {
    if (checkBuilt) return;
    checkBuilt = true;
    checkPanel.replaceChildren();

    // Form A: Raw HTTP analysis
    add(checkPanel, "h2", "Check raw HTTP request");
    const httpForm = add(checkPanel, "form");
    const rawLabel = add(httpForm, "label", "Raw HTTP/1.1 request");
    rawLabel.htmlFor = "apisec-raw-http";
    const rawInput = add(httpForm, "textarea");
    rawInput.id = "apisec-raw-http";
    rawInput.rows = 7;
    rawInput.required = true;
    rawInput.placeholder =
      "GET /api/v1/contracts/1001 HTTP/1.1\nHost: api.dtaa.internal\nX-Actor: JLM0364\nX-Object-Owner: RKD0604";

    const recLabel = add(httpForm, "label", "", "apisec-checkbox");
    const recBox = add(recLabel, "input");
    recBox.type = "checkbox";
    recBox.id = "apisec-record-box";
    add(recLabel, "span", "Record to queue");

    const httpSubmit = add(httpForm, "button", "Analyze HTTP");
    httpSubmit.type = "submit";
    const httpStatus = add(httpForm, "p", "", "apisec-meta");
    httpStatus.setAttribute("role", "status");

    httpForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      const request = ++detailRequest;
      httpSubmit.disabled = true;
      httpStatus.textContent = "Analyzing HTTP request…";
      try {
        const result = await api("/analyze", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            raw_http: rawInput.value,
            record: recBox.checked,
          }),
        });
        if (request === detailRequest) {
          httpStatus.textContent = "Analysis complete.";
          selectedId = recBox.checked ? result.id : null;
          setMode("inspection");
          selectedId = recBox.checked ? result.id : null;
          renderAlert(result);
          if (recBox.checked) {
            await refreshAll();
          }
        }
      } catch (error) {
        httpStatus.textContent = error.message;
      } finally {
        httpSubmit.disabled = false;
      }
    });

    add(checkPanel, "hr", "", "apisec-divider");

    // Form B: Sensitive file hash check
    add(checkPanel, "h2", "Check sensitive file hash");
    const hashForm = add(checkPanel, "form");

    const fileLabel = add(hashForm, "label", "Select file (hashed locally via SHA-256)");
    fileLabel.htmlFor = "apisec-hash-file";
    const fileInput = add(hashForm, "input");
    fileInput.id = "apisec-hash-file";
    fileInput.type = "file";

    const hexLabel = add(hashForm, "label", "Or paste SHA-256 hash");
    hexLabel.htmlFor = "apisec-hash-input";
    const hexInput = add(hashForm, "input");
    hexInput.id = "apisec-hash-input";
    hexInput.type = "text";
    hexInput.placeholder = "64-character hex SHA-256 digest";

    const nameLabel = add(hashForm, "label", "Observed filename (optional)");
    nameLabel.htmlFor = "apisec-hash-name";
    const nameInput = add(hashForm, "input");
    nameInput.id = "apisec-hash-name";
    nameInput.type = "text";
    nameInput.placeholder = "e.g. 7ESLQOMY.zip";

    const hashSubmit = add(hashForm, "button", "Check hash");
    hashSubmit.type = "submit";
    const hashStatus = add(hashForm, "p", "", "apisec-meta");
    hashStatus.setAttribute("role", "status");
    const hashResult = add(checkPanel, "div");

    fileInput.addEventListener("change", () => {
      const file = fileInput.files?.[0];
      if (file && !nameInput.value) {
        nameInput.value = file.name;
      }
    });

    hashForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      hashSubmit.disabled = true;
      hashResult.replaceChildren();
      hashStatus.textContent = "Checking hash…";
      try {
        let sha256 = hexInput.value.trim();
        const file = fileInput.files?.[0];
        if (!sha256 && file) {
          sha256 = await sha256Hex(file);
          hexInput.value = sha256;
        }
        if (!sha256) {
          throw new Error("Enter a SHA-256 hash or select a file.");
        }
        const payload = {
          sha256,
          file_name: nameInput.value.trim() || file?.name || null,
        };
        const res = await api("/hashes/check", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        hashStatus.textContent = "Check complete.";
        if (res.matched && res.entry) {
          renderMatchedFile(hashResult, {
            ...res.entry,
            observed_name: payload.file_name,
            renamed: Boolean(res.renamed),
          });
        } else {
          const card = add(hashResult, "div", "", "apisec-hash-card clean");
          add(card, "h3", "No match in sensitive file registry");
          const p = add(card, "p", "SHA-256: ");
          add(p, "code", res.sha256 || sha256, "apisec-mono");
        }
      } catch (error) {
        hashStatus.textContent = error.message;
      } finally {
        hashSubmit.disabled = false;
      }
    });

    add(checkPanel, "hr", "", "apisec-divider");
    add(checkPanel, "h3", "Registered sensitive files");
    const tableWrap = add(checkPanel, "div", "", "apisec-table-wrap");
    const table = add(tableWrap, "table", "", "apisec-table");
    const thead = add(table, "thead");
    const headRow = add(thead, "tr");
    add(headRow, "th", "Name");
    add(headRow, "th", "Classification");
    add(headRow, "th", "Owner");
    add(headRow, "th", "SHA-256");
    hashesTableBody = add(table, "tbody");
  }

  function showApiView() {
    if (caseView) caseView.hidden = true;
    if (emailView) emailView.hidden = true;
    apiView.hidden = false;
    if (casesTab) casesTab.setAttribute("aria-pressed", "false");
    if (emailTab) emailTab.setAttribute("aria-pressed", "false");
    apiTab.setAttribute("aria-pressed", "true");
    const url = new URL(location.href);
    url.searchParams.set("view", "api");
    history.replaceState(null, "", url);
    refreshAll();
  }

  function hideApiView() {
    apiView.hidden = true;
    apiTab.setAttribute("aria-pressed", "false");
  }

  if (simBtn) {
    simBtn.addEventListener("click", async () => {
      ++detailRequest;
      if (!scenariosCache.length) {
        try {
          const data = await api("/scenarios");
          scenariosCache = Array.isArray(data) ? data : Object.values(data || {});
        } catch {
          scenariosCache = [];
        }
      }
      buildSimPanel();
      setMode("sim");
    });
  }

  if (checkBtn) {
    checkBtn.addEventListener("click", () => {
      ++detailRequest;
      buildCheckPanel();
      setMode("check");
      refreshHashesTable();
    });
  }

  if (clearBtn) {
    clearBtn.addEventListener("click", async () => {
      clearBtn.disabled = true;
      try {
        const res = await api("/simulated", { method: "DELETE" });
        if (statusEl) {
          statusEl.textContent = "Cleared " + (res.deleted ?? 0) + " simulated alerts.";
        }
        selectedId = null;
        setMode("inspection");
        showPlaceholder();
        await refreshAll();
      } catch (error) {
        if (statusEl) statusEl.textContent = error.message;
      } finally {
        clearBtn.disabled = false;
      }
    });
  }

  if (verdictSelect) {
    verdictSelect.addEventListener("change", refreshAlerts);
  }

  apiTab.addEventListener("click", showApiView);
  if (casesTab) casesTab.addEventListener("click", hideApiView);
  if (emailTab) emailTab.addEventListener("click", hideApiView);

  setMode("inspection");
  showPlaceholder();

  // Probe availability: hide #api-tab if API security routes are disabled.
  api("/summary")
    .then((data) => {
      const views = el("views");
      if (views) views.hidden = false;
      apiTab.hidden = false;
      if (summaryEl) summaryEl.textContent = formatSummary(data);
      if (new URL(location.href).searchParams.get("view") === "api") {
        showApiView();
      }
    })
    .catch(() => {
      apiTab.hidden = true;
      hideApiView();
    });
}

init();
