import { get } from "./api.js";
import { eventRange } from "./date-controls.js";
const el = (tag, text, cls) => {
  const node = document.createElement(tag);
  if (text != null) node.textContent = text;
  if (cls) node.className = cls;
  return node;
};
const byId = (id) => document.getElementById(id);
const queue = byId("queue"),
  detail = byId("detail"),
  search = byId("search");
let leads = [],
  selected = "",
  request = 0;
function list() {
  const matches = leads.filter((l) =>
    [l.actor, l.display_name ?? ""].some((text) => text.toLowerCase().includes(search.value.trim().toLowerCase())),
  );
  byId("count").textContent = matches.length;
  queue.replaceChildren();
  if (!matches.length)
    queue.append(
      el(
        "p",
        leads.length
          ? "No matches. Try another account ID."
          : "No findings in this snapshot.",
      ),
    );
  for (const item of matches) {
    const button = el("button");
    button.append(
      el("strong", Number(item.score).toFixed(1) + " pts"),
      el("b", item.display_name ?? item.actor),
      item.display_name ? el("small", item.actor) : document.createTextNode(""),
      el("small", item.reason),
      el("small", item.day + " · " + item.signals + (item.signals === 1 ? " signal" : " signals")),
    );
    button.setAttribute("aria-pressed", selected === item.actor);
    button.onclick = () => openCase(item.actor, item.day);
    queue.append(button);
  }
}
function eventRow(e, hit) {
  const row = el("article", null, hit ? "hit" : "");
  row.append(
    el(hit ? "mark" : "b", e.summary ?? e.detail),
    el("small", e.ts.replace("T", " ") + " · " + e.pc),
    el("small", [e.display_name, e.actor, e.source].filter(Boolean).join(" · ")),
    el("code", "Ref: " + e.id),
  );
  return row;
}

async function openCase(actor, day) {
  const seq = ++request;
  selected = actor;
  const scroll = queue.scrollTop;
  list();
  queue.scrollTop = scroll;
  detail.textContent = "Loading records…";
  const query = new URLSearchParams(location.search);
  query.set("actor", actor);
  query.set("day", day);
  history.replaceState(null, "", "?" + query);
  const path = "investigate/" + encodeURIComponent(actor);
  try {
    let data;
    try {
      data = await get(path + "?day=" + encodeURIComponent(day));
    } catch (error) {
      if (error.status !== 404) throw error;
    }
    if (seq !== request) return;
    const head = el("div", null, "row"),
      selector = el("select");
    selector.setAttribute("aria-label", "Finding date");
    const lead = leads.find((item) => item.actor === actor);
    const days = data?.days ?? lead?.findingDays ?? (lead ? [lead.day] : []);
    if (data && lead) lead.findingDays = days;
    if (!days.includes(day)) {
      selector.append(new Option("Flagged dates", "", true, true));
      selector.firstChild.disabled = true;
    }
    for (const d of days)
      selector.append(new Option(d, d, false, d === day));
    selector.onchange = () => openCase(actor, selector.value);
    const custom = el("input");
    custom.type = "date";
    custom.value = day;
    custom.setAttribute("aria-label", "Custom activity date");
    custom.onchange = () => { if (custom.value) openCase(actor, custom.value); };
    head.append(el("h1", data?.display_name ?? lead?.display_name ?? actor), selector, custom);
    if (!data) {
      detail.replaceChildren(head, el("p", "No recorded activity on " + day),
        ...eventRange(path, day, eventRow));
      return;
    }
    const save = el("button", "Export case");
    const receipt = el("p", null, "receipt");
    save.onclick = async () => {
      try {
        const response = await fetch("/v1/" + path + "/export?day=" + day);
        if (!response.ok) throw Error();
        const url = URL.createObjectURL(await response.blob());
        const link = el("a");
        link.href = url;
        link.download = actor + "-" + day + ".json";
        link.click();
        setTimeout(() => URL.revokeObjectURL(url), 30000);
        const prev = response.headers.get("X-Prev-Checksum-SHA256");
        const chainNote =
          prev && prev !== "genesis"
            ? " (chained from " + prev.slice(0, 12) + "…)"
            : " (chain genesis)";
        receipt.textContent =
          "Save this SHA-256 separately to check the file later: " +
          response.headers.get("X-Checksum-SHA256") +
          chainNote;
      } catch {
        receipt.textContent = "Export failed. Please try again.";
      }
    };
    const simBtn = el("button", "Simulate API");
    simBtn.type = "button";
    simBtn.onclick = () => {
      location.href = "/?view=api&sim_actor=" + encodeURIComponent(actor);
    };
    head.append(simBtn, save);
    detail.replaceChildren(
      head,
      el("small", data.display_name ? [actor, data.role, data.department].filter(Boolean).join(" · ") : ""),
      receipt,
      el(
        "p",
        data.score === 0 && data.stage_score > 0
          ? "Today’s risk activity: " + Number(data.stage_score).toFixed(1) +
            (data.peak_score == null ? "" : " · Highest day on record: " + Number(data.peak_score).toFixed(1)) +
            " · Needs human review."
          : "Activity score: " + Number(data.score).toFixed(1) +
            (data.ranking_method ? "" : " / 100") +
            " · Unusual compared to this person’s normal routine — needs human review.",
      ),
    );
    const reasons = el("div"),
      tools = el("div", null, "row timeline"),
      events = el("div"),
      all = el("button", "Show all activity"),
      title = el("h2");
    tools.append(title, all);
    detail.append(reasons, tools, events, ...eventRange(path, day, eventRow));
    const buttons = [];
    function render(filter = -1, context = false) {
      const keys = new Set(
        data.reasons
          .flatMap((r, i) => (filter < 0 || filter === i ? r.refs : []))
          .map((ref) => JSON.stringify(ref)),
      );
      buttons.forEach((b, i) => b.setAttribute("aria-pressed", i === filter));
      events.replaceChildren();
      for (const e of data.events) {
        const hit = keys.has(JSON.stringify([e.source, e.id]));
        if (!hit && !context) continue;
        events.append(eventRow(e, hit));
      }
      title.textContent =
        (context ? "Activity" : "Evidence") +
        " (" +
        events.childElementCount +
        ")";
      all.textContent =
        context || filter >= 0 ? "Reset evidence" : "Show all activity";
      all.onclick = () => render(-1, !context && filter < 0);
    }
    data.reasons.forEach((r, i) => {
      const b = el("button", null, "reason");
      b.append(
        el("strong", "+" + Number(r.points).toFixed(1)),
        el("b", r.plain_title ?? r.title),
        el(
          "small",
          (r.plain_summary ?? r.explanation) ?? (r.points === 40
            ? "Same workstation within 10 minutes of connection."
            : r.points === 45
              ? "At least one attachment addressed outside dtaa.com."
              : "Timing alone cannot confirm a shared file."),
        ),
      );
      b.onclick = () =>
        render(b.getAttribute("aria-pressed") === "true" ? -1 : i);
      buttons.push(b);
      reasons.append(b);
    });
    render(-1, data.reasons.length === 0);
  } catch (error) {
    if (seq === request) detail.textContent = error.message;
  }
}
try {
  const summary = await get("summary");
  if (!summary.events)
    byId("summary").textContent =
      "No snapshot loaded. Import CERT data and restart the server.";
  else {
    byId("summary").textContent = [
      summary.release,
      summary.start.slice(0, 10) + " to " + summary.end.slice(0, 10),
      summary.accounts + " accounts",
      summary.events.toLocaleString() + " events",
      Object.values(summary.rejected).reduce((a, b) => a + b, 0) + " rejected",
      summary.missing.length ? "Missing " + summary.missing.join(", ") : "",
    ]
      .filter(Boolean)
      .join("  ·  ");
    leads = await get("suspects");
    search.oninput = list;
    list();
    const params = new URLSearchParams(location.search);
    const match = leads.find((l) => l.actor === params.get("actor"));
    const requestedDay = params.get("day");
    const minDay = summary.start.slice(0, 10);
    const maxDay = summary.end.slice(0, 10);
    const validDay =
      requestedDay && requestedDay >= minDay && requestedDay <= maxDay
        ? requestedDay
        : null;
    if (leads.length)
      await openCase(
        (match || leads[0]).actor,
        (match && validDay) || (match || leads[0]).day,
      );
  }
} catch (error) {
  byId("summary").textContent = error.message;
}
