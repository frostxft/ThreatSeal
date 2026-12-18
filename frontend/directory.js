import { updateQuarantine } from "./admin-session.js";
import { get, recordView } from "./api.js";
const byId = (id) => document.getElementById(id);
const card = byId("ad-card"),
  list = byId("ad-list"),
  role = byId("ad-role"),
  status = byId("ad-status"),
  search = byId("ad-search");
const views = {
  cases: "case-view",
  email: "email-view",
  api: "api-sec-view",
  ad: "ad-view",
  check: "check-view",
  comms: "comms-view",
  vault: "vault-view",
};
let chosen = "",
  revision = 0,
  selection = 0;
function add(parent, tag, text, cls = "") {
  const el = document.createElement(tag);
  el.className = cls;
  el.textContent = text;
  parent.append(el);
  return el;
}
function button(parent, label, fn, cls = "btn btn--outline btn--sm") {
  const btn = add(parent, "button", label, cls);
  btn.type = "button";
  btn.onclick = fn;
  return btn;
}
function navigate(view) {
  const url = new URL(location.href);
  for (const [key, id] of Object.entries(views)) {
    byId(id).hidden = view !== key;
    byId(key + "-tab").setAttribute("aria-pressed", String(view === key));
  }
  if (view === "cases") {
    url.searchParams.delete("view");
    const current = byId("case-view").dataset;
    for (const key of ["actor", "day"]) {
      if (current[key]) url.searchParams.set(key, current[key]);
      else url.searchParams.delete(key);
    }
  } else url.searchParams.set("view", view);
  if (view !== "email") url.searchParams.delete("id");
  if (view !== "api") url.searchParams.delete("sim_actor");
  if (view === "ad") {
    chosen = chosen || url.searchParams.get("actor") || "";
    url.searchParams.delete("day");
    url.hash = "";
  }
  if (["check","comms","vault"].includes(view)) {
    url.searchParams.delete("day");
    url.hash = "";
  }
  history.replaceState(null, "", url);
  if (view === "check") document.dispatchEvent(new Event("check-open"));
  document.dispatchEvent(new Event(view === "comms" ? "comms-open" : "comms-close"));
  recordView("dashboard.view",view);
  document.dispatchEvent(new CustomEvent("desk-view",{detail:view}));
  if (view === "ad") load(chosen);
}
for (const view of Object.keys(views))
  byId(view + "-tab").addEventListener("click", () => navigate(view));
const initialView = new URL(location.href).searchParams.get("view");
if (["ad", "check", "comms", "vault"].includes(initialView)) navigate(initialView);
else if (initialView || new URL(location.href).searchParams.has("actor") || new URL(location.href).searchParams.has("desk"))
  recordView("dashboard.view", initialView || "cases");

async function load(actor = "") {
  const token = ++revision;
  ++selection;
  const query = new URLSearchParams({
    q: search.value,
    role: role.value,
    status: status.value,
    limit: 1000,
  });
  try {
    const { summary: s, users } = await get("directory?" + query);
    if (token !== revision) return;
    byId("ad-summary").textContent =
      s.total.toLocaleString("en-US") +
      " employees · " +
      s.active +
      " active · " +
      s.departed +
      " departed · " +
      s.privileged +
      " privileged · " +
      s.quarantined +
      " quarantined";
    if (role.options.length === 1)
      for (const value of s.roles) role.add(new Option(value, value));
    list.replaceChildren();
    for (const u of users) {
      const btn = button(
        list,
        u.display_name || u.actor,
        () => select(u.actor),
        "ad-row",
      );
      btn.dataset.actor = u.actor;
      add(btn, "small", [u.actor, u.role, u.status].join(" · "));
    }
    if (actor || users.length) await select(actor || users[0].actor);
    else
      card.textContent = s.total
        ? "No matching employees."
        : "Directory snapshot unavailable.";
  } catch (e) {
    if (token === revision) card.textContent = e.detail || e.message;
  }
}
for (const field of [search, role, status])
  field.addEventListener("input", () => load());
async function select(actor) {
  const token = ++selection;
  card.textContent = "Loading employee…";
  try {
    const user = await get("directory/" + encodeURIComponent(actor));
    if (token !== selection || byId("ad-view").hidden) return;
    chosen = user.actor;
    const url = new URL(location.href);
    url.searchParams.set("actor", chosen);
    history.replaceState(null, "", url);
    for (const row of list.children)
      row.setAttribute("aria-pressed", String(row.dataset.actor === chosen));
    card.replaceChildren();
    add(card, "h1", user.display_name || user.actor, "detail-h1");
    const labels = add(card, "div", "", "ad-actions");
    for (const label of [
      user.status,
      user.privilege,
      user.in_scored_cohort
        ? "Peak score " + user.peak_score
        : "Directory-only",
    ])
      add(labels, "span", label.toUpperCase(), "email-badge");
    const fields = add(card, "dl", "", "ad-fields");
    for (const [key, value] of Object.entries({
      Account: user.actor,
      Mailbox: user.email,
      Role: user.role,
      Department: user.department,
      Team: user.team,
      Supervisor: user.supervisor_name || user.supervisor,
      "Usual PC": user.usual_pc,
      "LDAP coverage": user.first_month + " → " + user.last_seen_month,
    })) {
      add(fields, "dt", key);
      const dd = add(fields, "dd", "");
      if (key === "Supervisor" && user.supervisor)
        button(dd, value, () => select(user.supervisor), "actor-link");
      else dd.textContent = value || "—";
    }
    const actions = add(card, "div", "", "ad-actions");
    if (user.linked_case_url)
      add(actions, "a", "Open case", "btn btn--solid btn--sm").href =
        user.linked_case_url;
    const toggle = button(
      actions,
      user.quarantined ? "Release quarantine" : "Cut access (Quarantine)",
      async () => {
        toggle.disabled = true;
        try {
          if (
            (await updateQuarantine(user.actor, user.quarantined)) &&
            token === selection
          )
            await load(user.actor);
          toggle.disabled = false;
        } catch (e) {
          toggle.disabled = false;
          add(actions, "small", e.message);
        }
      },
    );
    add(
      actions,
      "a",
      "Open in Check status →",
      "btn btn--outline btn--sm",
    ).href = "/?view=check&actor=" + encodeURIComponent(user.actor);
  } catch (e) {
    if (token === selection) card.textContent = e.detail || e.message;
  }
}
