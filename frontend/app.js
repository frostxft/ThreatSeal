import { custodyBar } from "./vault.js";
import { get, adminFetch } from "./api.js";
import { eventRange } from "./date-controls.js";
import {
  renderBaselineChart,
  renderCampaignTimeline,
  renderEvidenceGraph,
  renderStageStrip,
} from "./visuals.js";

const STAGES = ["S0", "S1", "S2", "S3", "S4"];
const ACTOR_RE = /\b[A-Z]{3}\d{4}\b/g;
const MS_PER_DAY = 86400000;

const EVIDENCE_TABS = [
  { id: "destinations", label: "Destinations", sources: new Set(["http", "email"]) },
  { id: "usb_files", label: "USB & Files", sources: new Set(["device", "file"]) },
  { id: "logons", label: "Logons", sources: new Set(["logon"]) },
  { id: "all", label: "All", sources: null },
];

const byId = (id) => document.getElementById(id);

function el(tag, text, cls) {
  const node = document.createElement(tag);
  if (text != null) node.textContent = String(text);
  if (cls) node.className = cls;
  return node;
}

const queue = byId("queue");
const detail = byId("detail");
const search = byId("search");
const countEl = byId("count");
const stageFiltersEl = byId("stage-filters");
const summaryEl = byId("summary");

let leads = [];
let leadMap = new Map();
let activeStage = null;
let selected = "";
let request = 0;
let lastQueueKey = "";
const caseCache = new Map();
let custodyMap = new Map();
let custodySig = "";

function signedInAdminId() {
  try {
    return JSON.parse(sessionStorage.getItem("threatseal.admin"))?.actor || "";
  } catch {
    return "";
  }
}

async function refreshCustodyMap() {
  try {
    const rows = await get("audit/custody");
    custodyMap = new Map(
      (Array.isArray(rows) ? rows : []).map((r) => [r.actor, r]),
    );
    custodySig = (Array.isArray(rows) ? rows : [])
      .map((r) => `${r.actor}:${r.custodian_id}:${r.status}`)
      .join(",");
    if (leads.length) renderQueue();
  } catch {
    /* keep prior custody map */
  }
}

document.addEventListener("custody-change", refreshCustodyMap);
document.addEventListener("analyst-change", () => {
  if (leads.length) renderQueue();
  document
    .querySelector(".vt-custody")
    ?.dispatchEvent(new Event("case-open"));
});
document.addEventListener("desk-view", (e) => {
  if (e.detail === "cases") refreshCustodyMap();
});

function normalizeLead(item) {
  const actor = String(item.actor || "").toUpperCase();
  const stages = Array.isArray(item.stages)
    ? item.stages.map((s) => String(s).toUpperCase()).filter((s) => STAGES.includes(s))
    : [];
  const stageCount = Array.isArray(item.stages)
    ? stages.length
    : Number(item.signals ?? 0);
  return {
    actor,
    display_name: item.display_name || null,
    role: item.role || null,
    department: item.department || item.dept || null,
    score: Number(item.score ?? 0),
    day: item.peak_day || item.day,
    stages,
    stageCount,
    reason: item.top_reason || item.reason || "Unusual activity",
    departing: Boolean(item.departure || item.departure_window),
    window: item.window || null,
    model_agreement: item.model_agreement ?? null,
    findingDays: null,
  };
}

function makeStageBadge(stage) {
  const code = String(stage || "").toUpperCase();
  const mod = STAGES.includes(code) ? "badge--" + code.toLowerCase() : "";
  return el("span", code, ("badge " + mod).trim());
}

function isWatchlisted(event) {
  if (!event) return false;
  if (event.tags != null) {
    if (Array.isArray(event.tags) && event.tags.length > 0) return true;
    if (typeof event.tags === "string" && event.tags.trim().length > 0) return true;
  }
  if (event.competitor_flag) return true;

  return false;
}

function formatScore(value) {
  const num = Number(value);
  return Number.isFinite(num) ? num.toFixed(1) : "0.0";
}

function clampWindow(win, fallbackDay) {
  const startStr = win?.from || fallbackDay;
  const endStr = win?.to || fallbackDay;
  const startMs = Date.parse(startStr);
  const endMs = Date.parse(endStr);
  if (Number.isNaN(startMs) || Number.isNaN(endMs) || endMs < startMs) {
    return { from: fallbackDay, to: fallbackDay };
  }
  const diffDays = Math.round((endMs - startMs) / MS_PER_DAY);
  if (diffDays <= 59) {
    return { from: startStr, to: endStr };
  }
  const clampedStart = new Date(endMs - 59 * MS_PER_DAY).toISOString().slice(0, 10);
  return { from: clampedStart, to: endStr };
}

function extractRelatedActors(reason, currentActor) {
  const found = new Set();
  const sources = [
    reason.plain_summary,
    reason.explanation,
    typeof reason.evidence === "string" ? reason.evidence : "",
  ];
  for (const text of sources) {
    if (!text) continue;
    const matches = String(text).match(ACTOR_RE);
    if (!matches) continue;
    for (const id of matches) {
      if (id !== currentActor && leadMap.has(id)) {
        found.add(id);
      }
    }
  }
  return Array.from(found);
}

function makeActorLink(actorId, day, labelOverride) {
  const target = leadMap.get(actorId.toUpperCase());
  const text =
    labelOverride ||
    (target?.display_name ? actorId + " (" + target.display_name + ")" : actorId);
  const btn = el("button", text, "actor-link");
  btn.type = "button";
  btn.addEventListener("click", (event) => {
    event.stopPropagation();
    openCase(actorId, day || target?.day);
  });
  return btn;
}

function renderStageFilters() {
  stageFiltersEl.replaceChildren();
  const items = [
    { value: null, label: "All" },
    ...STAGES.map((s) => ({ value: s, label: s })),
  ];
  for (const item of items) {
    const btn = el("button", item.label, "pill");
    btn.type = "button";
    btn.dataset.stage = item.value ?? "";
    btn.setAttribute("aria-pressed", String(activeStage === item.value));
    btn.addEventListener("click", () => {
      activeStage = item.value;
      for (const pill of stageFiltersEl.querySelectorAll(".pill")) {
        pill.setAttribute("aria-pressed", String(pill === btn));
      }
      renderQueue();
    });
    stageFiltersEl.append(btn);
  }
}

function renderQueue() {
  const term = search.value.trim().toLowerCase();
  const matches = leads.filter((item) => {
    if (activeStage && !item.stages.includes(activeStage)) return false;
    if (!term) return true;
    return (
      item.actor.toLowerCase().includes(term) ||
      (item.display_name || "").toLowerCase().includes(term)
    );
  });

  countEl.textContent = String(matches.length);

  const me = signedInAdminId();
  const key = me + "|" + custodySig + "|" + matches.map((m) => m.actor).join("\0");
  if (key === lastQueueKey && queue.children.length > 0 && matches.length > 0) {
    for (const btn of queue.querySelectorAll(".queue-item")) {
      btn.setAttribute("aria-pressed", String(btn.dataset.actor === selected));
    }
    return;
  }

  const activeEl = document.activeElement;
  const hadFocusInQueue = Boolean(activeEl && queue.contains(activeEl));
  const focusedActor = hadFocusInQueue ? activeEl.dataset?.actor || selected : null;
  const scrollTop = queue.scrollTop;

  lastQueueKey = key;
  queue.replaceChildren();

  if (!matches.length) {
    queue.append(
      el(
        "p",
        leads.length
          ? "No matches. Try another name or account ID."
          : "No findings in this snapshot.",
        "empty-note queue-empty",
      ),
    );
    return;
  }

  let focusTarget = null;
  const frag = document.createDocumentFragment();

  for (const item of matches) {
    const button = el("button", null, "queue-item");
    button.type = "button";
    button.dataset.actor = item.actor;
    button.setAttribute("aria-pressed", String(selected === item.actor));

    const topRow = el("span", null, "queue-item__top");
    topRow.append(
      el("span", item.display_name || item.actor, "queue-item__name"),
      el("span", formatScore(item.score) + " pts", "queue-item__score mono"),
    );

    const subParts = [
      item.display_name ? item.actor : null,
      item.role,
      item.department,
    ].filter(Boolean);
    const subRow = subParts.length
      ? el("span", subParts.join(" · "), "queue-item__sub mono-dim")
      : null;

    const badgesRow =
      item.departing || item.stages.length
        ? el("span", null, "queue-item__badges")
        : null;
    if (badgesRow) {
      if (item.departing) {
        badgesRow.append(el("span", "DEPARTING", "badge badge--departing"));
      }
      for (const stage of item.stages) {
        badgesRow.append(makeStageBadge(stage));
      }
    }

    const reasonRow = el("span", item.reason, "queue-item__reason");
    const stageLabel =
      item.stageCount + (item.stageCount === 1 ? " stage" : " stages");
    const metaRow = el(
      "span",
      [item.day, stageLabel].filter(Boolean).join(" · "),
      "queue-item__meta mono-dim",
    );
    const custody = custodyMap.get(item.actor);
    const custodyText = custody?.custodian_id
      ? (custody.custodian_id === me
          ? "Investigating: You (" + custody.custodian_id + ")"
          : "Investigating: " +
            (custody.custodian_name || custody.custodian_id) +
            " (" +
            custody.custodian_id +
            ")") +
        " · " +
        String(custody.status || "open").replaceAll("_", " ").toUpperCase()
      : "Unassigned";
    const custodyRow = el("span", custodyText, "queue-item__meta mono-dim");

    button.append(topRow);
    if (subRow) button.append(subRow);
    if (badgesRow) button.append(badgesRow);
    button.append(reasonRow, metaRow, custodyRow);

    button.addEventListener("click", () => openCase(item.actor, item.day));
    frag.append(button);

    if (focusedActor && item.actor === focusedActor) {
      focusTarget = button;
    }
  }

  queue.append(frag);
  queue.scrollTop = scrollTop;

  if (hadFocusInQueue && focusTarget) {
    focusTarget.focus({ preventScroll: true });
  }
}

function eventRow(event, hit, currentActor, currentDay) {
  const row = el("article", null, hit ? "event-row event-row--hit" : "event-row");

  const summaryLine = el("div", null, "event-row__summary");
  const isDest = event.source === "http" || event.source === "email";
  if (isDest && isWatchlisted(event)) {
    summaryLine.append(el("span", "WATCHLIST", "badge badge--watchlist"));
  }
  if (event.source) {
    summaryLine.append(
      el("span", String(event.source).toUpperCase(), "badge badge--source"),
    );
  }
  summaryLine.append(
    el("span", event.summary ?? event.detail ?? "", "event-row__text"),
  );

  const metaLine = el("div", null, "event-row__meta mono-dim");
  const ts = event.ts ? String(event.ts).replace("T", " ") : "";
  const pc = event.pc || "";
  const prefix = [ts, pc].filter(Boolean).join(" · ");
  if (prefix) metaLine.append(document.createTextNode(prefix));

  const evActor = event.actor ? String(event.actor).toUpperCase() : "";
  const actorLabel = [event.display_name, evActor].filter(Boolean).join(" · ");
  if (actorLabel) {
    if (prefix) metaLine.append(document.createTextNode(" · "));
    if (evActor && evActor !== currentActor && leadMap.has(evActor)) {
      metaLine.append(makeActorLink(evActor, currentDay, actorLabel));
    } else {
      metaLine.append(document.createTextNode(actorLabel));
    }
  }

  row.append(summaryLine, metaLine);
  if (event.source === "email" && event.id) {
    const link = el("a", "Inspect email", "btn btn--outline btn--sm");
    link.href = "/?view=email&id=" + encodeURIComponent(event.id);
    row.append(link);
  }

  if (event.detail && event.summary && event.detail !== event.summary) {
    const raw = el("details", null, "mono-dim");
    raw.append(el("summary", "Source detail"), el("code", event.detail, "guid"));
    row.append(raw);
  }
  if (event.id) {
    row.append(el("code", String(event.id), "guid"));
  }

  return row;
}

async function fetchCaseDetail(actor) {
  if (caseCache.has(actor)) return caseCache.get(actor);
  try {
    const result = await get("cases/" + encodeURIComponent(actor));
    caseCache.set(actor, result);
    return result;
  } catch (error) {
    if (error.status === 404 || error.status === 503) {
      caseCache.set(actor, null);
      return null;
    }
    throw error;
  }
}

async function openCase(rawActor, day) {
  const actor = String(rawActor || "").toUpperCase();
  if (!actor) return;

  const lead = leadMap.get(actor) || null;
  const targetDay = day || lead?.day || "";
  const seq = ++request;

  selected = actor;
  const prevScroll = queue.scrollTop;
  renderQueue();
  queue.scrollTop = prevScroll;

  const url = new URL(location.href);
  const view = document.getElementById("case-view");
  view.dataset.actor = actor;
  view.dataset.day = targetDay;
  if (!view.hidden && !url.searchParams.has("view")) {
    url.searchParams.set("actor", actor);
    if (targetDay) url.searchParams.set("day", targetDay);
    history.replaceState(null, "", url);
  }

  detail.replaceChildren(el("p", "Loading records…", "empty-note"));

  const path = "investigate/" + encodeURIComponent(actor);

  try {
    const [caseDetail, data] = await Promise.all([
      fetchCaseDetail(actor).catch((err) => {
        if (err.status === 404 || err.status === 503) return null;
        return null;
      }),
      get(path + "?day=" + encodeURIComponent(targetDay)).catch((err) => {
        if (err.status === 404) return null;
        throw err;
      }),
    ]);

    if (seq !== request) return;

    const displayName =
      data?.display_name ?? caseDetail?.display_name ?? lead?.display_name ?? actor;
    const role = data?.role ?? caseDetail?.role ?? lead?.role ?? null;
    const department =
      data?.department ?? caseDetail?.department ?? caseDetail?.dept ?? lead?.department ?? null;
    const departing = Boolean(
      caseDetail?.departure || caseDetail?.departure_window || lead?.departing,
    );
    const agreement = caseDetail?.model_agreement ?? lead?.model_agreement ?? null;

    // Header
    const header = el("div", null, "case-head");
    const titleBlock = el("div", null, "case-head__info");
    const titleRow = el("div", null, "case-head__title-row");
    titleRow.append(el("h1", displayName, "detail-h1"));

    if (departing) {
      titleRow.append(el("span", "DEPARTING", "badge badge--departing"));
    }
    if (agreement != null && Number.isFinite(Number(agreement))) {
      const percentile = (Number(agreement) * 100).toFixed(2);
      const badge = el("span", "Anomaly percentile: " + percentile, "badge badge--ai");
      badge.title = "Peak day compared with Isolation Forest scores in the training period.";
      titleRow.append(badge);
    }

    titleBlock.append(titleRow);
    const subParts = [actor, role, department].filter(Boolean);
    if (subParts.length) {
      titleBlock.append(el("p", subParts.join(" · "), "case-subtitle mono-dim"));
    }
    const adLink = el("a", "View AD profile", "btn btn--outline btn--sm");
    adLink.href = "/?view=ad&actor=" + encodeURIComponent(actor);
    header.append(titleBlock, adLink);

    // Date bar & export controls
    const dateBar = el("div", null, "date-bar");

    const selector = el("select", null, "select-line");
    selector.setAttribute("aria-label", "Finding date");
    const days = data?.days ?? lead?.findingDays ?? (lead?.day ? [lead.day] : []);
    if (data && lead) lead.findingDays = days;
    if (!days.includes(targetDay)) {
      const placeholder = new Option("Flagged dates", "", true, true);
      placeholder.disabled = true;
      selector.append(placeholder);
    }
    for (const d of days) {
      selector.append(new Option(d, d, false, d === targetDay));
    }
    selector.addEventListener("change", () => {
      if (selector.value) openCase(actor, selector.value);
    });

    const customDate = el("input", null, "input-line input-line--date");
    customDate.type = "date";
    customDate.value = targetDay;
    customDate.setAttribute("aria-label", "Custom activity date");
    customDate.addEventListener("change", () => {
      if (customDate.value) openCase(actor, customDate.value);
    });

    const dateControls = el("div", null, "date-bar__dates");
    dateControls.append(selector, customDate);
    dateBar.append(dateControls);

    const receipt = el("p", "", "receipt mono");
    receipt.setAttribute("role", "status");

    if (data) {
      let lastChecksum = "";
      let copyTimer = null;

      const exportBtn = el("button", "Export case", "btn btn--solid btn--sm");
      exportBtn.type = "button";

      const copyBtn = el("button", "Copy SHA-256", "btn btn--outline btn--sm");
      copyBtn.type = "button";
      copyBtn.disabled = true;

      exportBtn.addEventListener("click", async () => {
        exportBtn.disabled = true;
        try {
          const response = await adminFetch(
            "/v1/" + path + "/export?day=" + encodeURIComponent(targetDay),
          );
          if (!response.ok) throw new Error("Export failed");
          const blob = await response.blob();
          const objectUrl = URL.createObjectURL(blob);
          const link = el("a");
          link.href = objectUrl;
          link.download = actor + "-" + targetDay + ".json";
          link.click();
          setTimeout(() => URL.revokeObjectURL(objectUrl), 30000);

          const checksum = response.headers.get("X-Checksum-SHA256") || "";
          const prev = response.headers.get("X-Prev-Checksum-SHA256");
          const chain = !prev ? "" : prev === "genesis" ? " Chain genesis." : " Chained from " + prev + ".";
          lastChecksum = checksum;
          copyBtn.disabled = !checksum;
          receipt.textContent = checksum
            ? "SHA-256: " + checksum + " — Save separately to verify this file later." + chain
            : "Export downloaded.";
        } catch {
          receipt.textContent = "Export failed. Please try again.";
        } finally {
          exportBtn.disabled = false;
        }
      });

      copyBtn.addEventListener("click", async () => {
        if (!lastChecksum) return;
        try {
          await navigator.clipboard.writeText(lastChecksum);
          copyBtn.textContent = "Copied";
          clearTimeout(copyTimer);
          copyTimer = setTimeout(() => {
            copyBtn.textContent = "Copy SHA-256";
          }, 2000);
        } catch {
          copyBtn.textContent = "Copy failed";
          clearTimeout(copyTimer);
          copyTimer = setTimeout(() => {
            copyBtn.textContent = "Copy SHA-256";
          }, 2000);
        }
      });

      const actions = el("div", null, "date-bar__actions");
      const simulate = el("a", "Simulate API", "btn btn--outline btn--sm simulate-case");
      simulate.href = "/?view=api&sim_actor=" + encodeURIComponent(actor);
      simulate.hidden = byId("api-tab").hidden;
      actions.append(simulate, exportBtn, copyBtn);
      dateBar.append(actions);
    }

    const bodyNodes = [header, custodyBar(actor), dateBar, receipt];

    // Narrative above the fold
    if (caseDetail?.narrative) {
      const box = el("div", null, "narrative-box");
      box.append(
        el("span", "[ CASE SUMMARY ]", "chip"),
        el("p", caseDetail.narrative, "narrative-box__text"),
      );
      bodyNodes.push(box);
    }

    // Score clarity chips
    const peakBaseline = caseDetail?.score ?? data?.peak_score ?? lead?.score ?? null;
    const dayStage = data?.stage_score ?? null;
    const dayBaseline = data?.score ?? null;

    const scoreEntries = [
      { label: "Peak baseline", value: peakBaseline },
      { label: "Day stage score", value: dayStage },
      { label: "Day baseline", value: dayBaseline },
    ].filter((entry) => entry.value != null && Number.isFinite(Number(entry.value)));

    if (scoreEntries.length) {
      const scoreGrid = el("div", null, "score-grid");
      for (const entry of scoreEntries) {
        const chip = el("div", null, "score-chip");
        chip.append(
          el("span", entry.label, "score-chip__label mono-dim"),
          el("span", formatScore(entry.value), "score-chip__value mono"),
        );
        scoreGrid.append(chip);
      }
      bodyNodes.push(scoreGrid);
    }

    // Top visuals: stage strip & campaign timeline (when scored case detail exists)
    if (caseDetail) {
      const topViz = el("div", null, "viz-stack");
      const stageStripEl = el("div", null, "viz-panel");
      const timelineEl = el("div", null, "viz-panel");
      topViz.append(stageStripEl, timelineEl);
      bodyNodes.push(topViz);

      try {
        renderStageStrip(stageStripEl, caseDetail.stages || []);
      } catch {
        stageStripEl.hidden = true;
      }
      try {
        renderCampaignTimeline(timelineEl, caseDetail.timeline || [], targetDay, (d) =>
          openCase(actor, d),
        );
      } catch {
        timelineEl.hidden = true;
      }
    }

    // Empty day branch
    if (!data) {
      const emptyBanner = el(
        "p",
        "No recorded activity on " + targetDay + ".",
        "empty-note empty-banner",
      );
      bodyNodes.push(
        emptyBanner,
        ...eventRange(path, targetDay, (e, hit) => eventRow(e, hit, actor, targetDay), {
          onRangeLoaded: () => {
            emptyBanner.hidden = true;
          },
        }),
      );
      detail.replaceChildren(...bodyNodes);
      return;
    }

    // Signal cards
    const reasons = Array.isArray(data.reasons) ? data.reasons : [];
    const signalButtons = [];

    if (reasons.length) {
      const sigSection = el("section", null, "signal-section");
      sigSection.append(el("h2", "Flagged signals", "section-label"));
      const sigGrid = el("div", null, "signal-grid");

      reasons.forEach((reason, index) => {
        const wrap = el("div", null, "signal-card-wrap");
        const btn = el("button", null, "signal-card");
        btn.type = "button";
        btn.setAttribute("aria-pressed", "false");

        const cardTop = el("span", null, "signal-card__top");
        if (reason.stage) {
          cardTop.append(makeStageBadge(reason.stage));
        }
        const pts = Number(reason.points ?? reason.contribution ?? 0);
        cardTop.append(
          el("span", "impact +" + formatScore(pts), "badge badge--impact"),
        );

        const titleText = reason.plain_title ?? reason.title ?? "Signal";
        const summaryText =
          reason.plain_summary ??
          reason.explanation ??
          (reason.points === 40
            ? "Same workstation within 10 minutes of connection."
            : reason.points === 45
              ? "At least one attachment addressed outside dtaa.com."
              : "Timing alone cannot confirm a shared file.");

        btn.append(
          cardTop,
          el("span", titleText, "signal-card__title"),
          el("span", summaryText, "signal-card__summary muted"),
        );

        btn.addEventListener("click", () => {
          const isPressed = btn.getAttribute("aria-pressed") === "true";
          activeFilter = isPressed ? -1 : index;
          renderEvidence();
        });

        signalButtons.push(btn);
        wrap.append(btn);

        const related = extractRelatedActors(reason, actor);
        if (related.length) {
          const relRow = el("div", null, "signal-actors mono-dim");
          relRow.append(document.createTextNode("Related: "));
          related.forEach((id, idx) => {
            if (idx > 0) relRow.append(document.createTextNode(", "));
            relRow.append(makeActorLink(id, targetDay));
          });
          wrap.append(relRow);
        }

        sigGrid.append(wrap);
      });

      sigSection.append(sigGrid);
      bodyNodes.push(sigSection);
    }

    // Grouped evidence section
    const evidenceSection = el("section", null, "evidence-section");
    const evidenceHead = el("div", null, "evidence-head");
    const evidenceTitle = el("h2", "Evidence", "section-label");
    const toggleAllBtn = el("button", "Show all activity", "btn btn--outline btn--sm");
    toggleAllBtn.type = "button";
    evidenceHead.append(evidenceTitle, toggleAllBtn);

    const tabsBar = el("div", null, "evidence-tabs");
    tabsBar.setAttribute("role", "group");
    tabsBar.setAttribute("aria-label", "Evidence categories");

    const tabButtons = new Map();
    for (const tab of EVIDENCE_TABS) {
      const btn = el("button", tab.label + " (0)", "pill");
      btn.type = "button";
      btn.dataset.tab = tab.id;
      btn.setAttribute("aria-pressed", "false");
      btn.addEventListener("click", () => {
        activeTab = tab.id;
        renderEvidence();
      });
      tabButtons.set(tab.id, btn);
      tabsBar.append(btn);
    }

    const eventsContainer = el("div", null, "event-list");
    evidenceSection.append(evidenceHead, tabsBar, eventsContainer);
    bodyNodes.push(evidenceSection);

    const allEvents = Array.isArray(data.events) ? data.events : [];
    let activeFilter = -1;
    let showContext = reasons.length === 0;

    // Pick initial tab: Destinations if it has matched rows, else All
    const initialHitKeys = new Set(
      reasons.flatMap((r) => r.refs || []).map((ref) => JSON.stringify(ref)),
    );
    const hasInitialDest = allEvents.some((e) => {
      const hit = initialHitKeys.has(JSON.stringify([e.source, e.id]));
      if (!hit && !showContext) return false;
      return e.source === "http" || e.source === "email";
    });
    let activeTab = hasInitialDest ? "destinations" : "all";

    function renderEvidence() {
      const keys = new Set(
        reasons
          .flatMap((r, i) => (activeFilter < 0 || activeFilter === i ? r.refs || [] : []))
          .map((ref) => JSON.stringify(ref)),
      );

      signalButtons.forEach((btn, i) => {
        btn.setAttribute("aria-pressed", String(i === activeFilter));
      });

      const pool = [];
      for (const e of allEvents) {
        const hit = keys.has(JSON.stringify([e.source, e.id]));
        if (!hit && !showContext) continue;
        pool.push({ event: e, hit });
      }

      // Update tab counts & active states
      for (const tab of EVIDENCE_TABS) {
        const count = tab.sources
          ? pool.filter((item) => tab.sources.has(item.event.source)).length
          : pool.length;
        const btn = tabButtons.get(tab.id);
        btn.textContent = tab.label + " (" + count + ")";
        btn.setAttribute("aria-pressed", String(activeTab === tab.id));
      }

      const currentTabDef = EVIDENCE_TABS.find((t) => t.id === activeTab) || EVIDENCE_TABS[3];
      let visible = currentTabDef.sources
        ? pool.filter((item) => currentTabDef.sources.has(item.event.source))
        : pool.slice();

      if (activeTab === "destinations" || activeTab === "all") {
        visible.sort((a, b) => {
          const wa = isWatchlisted(a.event) ? 0 : 1;
          const wb = isWatchlisted(b.event) ? 0 : 1;
          if (wa !== wb) return wa - wb;
          return String(a.event.ts || "").localeCompare(String(b.event.ts || ""));
        });
      }

      evidenceTitle.textContent =
        (showContext ? "Activity" : "Evidence") + " (" + pool.length + ")";
      toggleAllBtn.textContent =
        showContext || activeFilter >= 0 ? "Reset evidence" : "Show all activity";

      eventsContainer.replaceChildren();
      if (!visible.length) {
        eventsContainer.append(
          el("p", "No records in this category.", "empty-note"),
        );
        return;
      }

      const frag = document.createDocumentFragment();
      for (const item of visible) {
        frag.append(eventRow(item.event, item.hit, actor, targetDay));
      }
      eventsContainer.append(frag);
    }

    toggleAllBtn.addEventListener("click", () => {
      if (showContext || activeFilter >= 0) {
        activeFilter = -1;
        showContext = false;
      } else {
        showContext = true;
      }
      renderEvidence();
    });

    renderEvidence();

    // Async visualizations (evidence flow graph + baseline chart)
    let graphEl = null;
    let seriesEl = null;
    if (caseDetail) {
      const bottomViz = el("div", null, "viz-stack");
      graphEl = el("div", null, "viz-panel");
      seriesEl = el("div", null, "viz-panel");
      bottomViz.append(graphEl, seriesEl);
      bodyNodes.push(bottomViz);
    }

    // Event range section
    bodyNodes.push(
      ...eventRange(path, targetDay, (e, hit) => eventRow(e, hit, actor, targetDay)),
    );

    detail.replaceChildren(...bodyNodes);

    if (caseDetail && graphEl && seriesEl) {
      const win = clampWindow(caseDetail.window, targetDay);
      const qs = new URLSearchParams({ from: win.from, to: win.to }).toString();

      get("graph/" + encodeURIComponent(actor) + "?" + qs)
        .then((graphData) => {
          if (seq !== request) return;
          renderEvidenceGraph(graphEl, graphData, actor);
        })
        .catch(() => {
          if (seq === request) graphEl.hidden = true;
        });

      get("actors/" + encodeURIComponent(actor) + "/series?" + qs)
        .then((seriesData) => {
          if (seq !== request) return;
          renderBaselineChart(seriesEl, seriesData, targetDay);
        })
        .catch(() => {
          if (seq === request) seriesEl.hidden = true;
        });
    }
  } catch (error) {
    if (seq === request) {
      detail.replaceChildren(el("p", error.message, "empty-note"));
    }
  }
}

// Wait for the landing search before choosing the first account.
const desk = byId("desk-app");
if (desk.hidden) {
  await new Promise((resolve) => desk.addEventListener("desk-open", resolve, { once: true }));
}
try {
  const summary = await get("summary");
  if (!summary?.events) {
    summaryEl.textContent =
      "No snapshot loaded. Import CERT data and restart the server.";
  } else {
    const rejectedCount = Object.values(summary.rejected || {}).reduce(
      (sum, n) => sum + Number(n || 0),
      0,
    );
    summaryEl.textContent = [
      summary.release,
      summary.start.slice(0, 10) + " to " + summary.end.slice(0, 10),
      summary.accounts + " accounts",
      Number(summary.events).toLocaleString() + " events",
      rejectedCount + " rejected",
      summary.missing?.length ? "Missing " + summary.missing.join(", ") : "",
    ]
      .filter(Boolean)
      .join("  ·  ");

    let rawLeads = [];
    try {
      rawLeads = await get("cases?limit=300");
    } catch {
      rawLeads = [];
    }
    if (!Array.isArray(rawLeads) || !rawLeads.length) {
      rawLeads = await get("suspects");
    }

    leads = (Array.isArray(rawLeads) ? rawLeads : []).map(normalizeLead);
    leadMap = new Map(leads.map((l) => [l.actor, l]));

    renderStageFilters();
    search.addEventListener("input", renderQueue);
    renderQueue();
    refreshCustodyMap();

    const params = new URLSearchParams(location.search);
    const paramActor = params.get("actor")?.toUpperCase() || "";
    const match = paramActor
      ? leads.find((l) => l.actor === paramActor)
      : null;

    if (leads.length) {
      const firstResult = queue.querySelector(".queue-item");
      const initial = match || leadMap.get(firstResult?.dataset.actor);
      const requested = params.get("day");
      const initialDay = match && requested >= summary.start.slice(0, 10) &&
        requested <= summary.end.slice(0, 10) ? requested : initial?.day;
      if (initial && ["comms", "vault"].includes(params.get("view"))) {
        byId("cases-tab").addEventListener("click", () => {
          if (!byId("case-view").dataset.actor) openCase(initial.actor, initialDay).catch((error) => {
            detail.textContent = error.message;
          });
        }, { once: true });
      } else if (initial) await openCase(initial.actor, initialDay);
      else detail.replaceChildren(el("p", "No matching account. Adjust the queue search.", "empty-note"));
    }
  }
} catch (error) {
  summaryEl.textContent = error.message;
}
