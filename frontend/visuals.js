/* Forensic visualizations — offline-safe inline SVG & DOM builders (textContent only). */

const SVG_NS = "http://www.w3.org/2000/svg";

const STAGES = [
  { code: "S0", label: "Precursor" },
  { code: "S1", label: "Access" },
  { code: "S2", label: "Collection" },
  { code: "S3", label: "Transfer" },
  { code: "S4", label: "Misuse" },
];

const GRAPH_COLUMNS = [
  { key: "actor", title: "ACTOR", types: new Set(["actor"]) },
  { key: "pc", title: "WORKSTATION", types: new Set(["pc"]) },
  { key: "artifact", title: "DEVICE / FILE / EMAIL", types: new Set(["device", "file", "email"]) },
  { key: "domain", title: "DOMAIN", types: new Set(["domain"]) },
];

function svgEl(tag, attrs = {}, text = null) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v !== null && v !== undefined) node.setAttribute(k, String(v));
  }
  if (text !== null && text !== undefined) node.textContent = String(text);
  return node;
}

function htmlEl(tag, cls, text = null) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== null && text !== undefined) node.textContent = String(text);
  return node;
}

function truncate(str, max) {
  const s = String(str ?? "");
  return s.length > max ? s.slice(0, Math.max(1, max - 1)) + "…" : s;
}

function fmtNum(val) {
  if (typeof val !== "number" || !Number.isFinite(val)) return "0";
  return Math.abs(val) >= 100 || Number.isInteger(val) ? String(Math.round(val)) : val.toFixed(1);
}

function humanizeFeature(name) {
  return String(name ?? "").replace(/_/g, " ");
}

export function renderStageStrip(container, activeStages = []) {
  if (!container) return;
  container.replaceChildren();
  const active = new Set((activeStages || []).map((s) => String(s).toUpperCase()));
  const strip = htmlEl("div", "stage-strip");
  strip.setAttribute("role", "list");
  strip.setAttribute("aria-label", "Campaign stages");

  for (const stage of STAGES) {
    const isActive = active.has(stage.code);
    const cell = htmlEl("div", "stage-cell" + (isActive ? " stage-cell--active" : ""));
    cell.setAttribute("role", "listitem");
    cell.dataset.stage = stage.code;
    cell.setAttribute("aria-label", `${stage.code} ${stage.label}: ${isActive ? "active" : "inactive"}`);

    cell.append(htmlEl("span", "stage-cell__code", stage.code));
    cell.append(htmlEl("span", "stage-cell__label", stage.label));
    strip.append(cell);
  }
  container.append(strip);
}

export function renderCampaignTimeline(container, timeline = [], selectedDay, onSelectDay) {
  if (!container) return;
  container.replaceChildren();

  if (!Array.isArray(timeline) || timeline.length === 0) {
    container.append(htmlEl("p", "viz-empty", "No campaign timeline available."));
    return;
  }

  const values = timeline.map((item) => Math.max(Number(item.self_score) || 0, Number(item.score) || 0));
  const maxVal = Math.max(...values, 0.0001);

  const strip = htmlEl("div", "timeline-strip");
  strip.setAttribute("role", "group");
  strip.setAttribute("aria-label", "Campaign timeline");

  timeline.forEach((item, idx) => {
    const val = values[idx];
    const pct = Math.max(6, Math.round((val / maxVal) * 100));
    const isSelected = Boolean(selectedDay && item.day === selectedDay);
    const isDeparture = Boolean(item.departure_window);

    const btn = htmlEl(
      "button",
      "timeline-bar" + (isSelected ? " timeline-bar--selected" : "") + (isDeparture ? " timeline-bar--departure" : ""),
    );
    btn.type = "button";
    btn.dataset.day = item.day || "";
    btn.setAttribute("aria-pressed", String(isSelected));

    const label = `${item.day} — score ${val.toFixed(1)}` + (isDeparture ? " (departure window)" : "");
    btn.title = label;
    btn.setAttribute("aria-label", label);

    if (isDeparture) {
      btn.append(htmlEl("span", "timeline-bar__tick"));
    }

    const track = htmlEl("span", "timeline-bar__track");
    const fill = htmlEl("span", "timeline-bar__fill");
    fill.style.height = `${pct}%`;
    track.append(fill);
    btn.append(track);

    btn.addEventListener("click", () => {
      if (typeof onSelectDay === "function" && item.day) {
        onSelectDay(item.day);
      }
    });
    strip.append(btn);
  });

  container.append(strip);

  const axis = htmlEl("div", "timeline-axis");
  axis.append(htmlEl("span", null, timeline[0].day || ""));
  if (timeline.length > 2) {
    const mid = timeline[Math.floor(timeline.length / 2)];
    axis.append(htmlEl("span", null, mid.day || ""));
  }
  if (timeline.length > 1) {
    axis.append(htmlEl("span", null, timeline[timeline.length - 1].day || ""));
  }
  container.append(axis);
}

export function renderEvidenceGraph(container, graphData, focalActor) {
  if (!container) return;
  container.replaceChildren();

  const allNodes = graphData?.nodes;
  const allEdges = graphData?.edges || [];
  if (!Array.isArray(allNodes) || allNodes.length === 0) {
    container.append(htmlEl("p", "viz-empty", "No linked evidence graph for this window."));
    return;
  }

  const sources = { email: "Email", file: "Files", device: "USB", http: "Web", logon: "Logons" };
  const records = new Map();
  for (const edge of allEdges) {
    for (const event of edge.observations) records.set(event.ref.join("/"), event);
  }
  const events = [...records.values()].sort((a, b) => a.ts.localeCompare(b.ts));
  const types = Object.keys(sources).filter((type) => events.some((e) => e.ref[0] === type));
  if (!types.length) {
    container.append(htmlEl("p", "viz-empty", "No linked records for this window."));
    return;
  }
  let type = types[0];
  let index = 0;
  const button = (text, action) => {
    const btn = htmlEl("button", "btn btn--outline btn--sm", text);
    btn.type = "button";
    btn.onclick = action;
    return btn;
  };
  const header = htmlEl("div", "graph-toolbar");
  const open = button("Expand ↗", expand);
  header.append(htmlEl("h2", "section-label", "Evidence graph"), open);
  const preview = htmlEl("button", "graph-preview");
  preview.type = "button";
  preview.setAttribute("aria-label", "Expand evidence graph");
  preview.onclick = expand;
  const note = htmlEl("p", "viz-note");
  container.append(header, preview, note);

  function draw(target, selection, info = null) {
    const refs = new Set(selection.map((e) => e.ref.join("/")));
    const edges = allEdges
      .map((edge) => ({
        ...edge,
        observations: edge.observations.filter((e) => refs.has(e.ref.join("/"))),
      }))
      .filter((edge) => edge.observations.length);
    const ids = new Set(edges.flatMap((e) => [e.from, e.to]));
    target.replaceChildren();
    drawGraph(
      target,
      allNodes.filter((n) => ids.has(n.id)),
      edges,
      focalActor,
      info,
    );
  }
  if (location.hash === "#graph")
    requestAnimationFrame(() => preview.scrollIntoView({ block: "center" }));
  const initial = events.filter((e) => e.ref[0] === type).slice(0, 2);
  draw(preview, initial);
  note.textContent =
    sources[type] + " preview · Expand to explore all " + events.length + " linked events";

  function expand() {
    const dialog = htmlEl("dialog", "graph-dialog");
    dialog.setAttribute("aria-label", "Expanded evidence graph");
    const top = htmlEl("div", "graph-toolbar");
    const close = button("Close ×", () => dialog.close());
    top.append(
      htmlEl("h2", "", (graphData.display_name || focalActor) + " · Evidence graph"),
      close,
    );
    const controls = htmlEl("div", "graph-toolbar");
    const filters = htmlEl("div", "graph-buttons");
    const pager = htmlEl("div", "graph-buttons");
    const canvas = htmlEl("div", "graph-canvas");
    const info = htmlEl("div", "graph-info");
    const hint = "Select a node to trace its connections and inspect the source records.";
    const counter = htmlEl("span", "mono");
    const previous = button("←", () => {
      index--;
      refresh();
    });
    const next = button("→", () => {
      index++;
      refresh();
    });
    previous.setAttribute("aria-label", "Previous events");
    next.setAttribute("aria-label", "Next events");
    pager.append(previous, counter, next);
    for (const key of types) {
      const count = events.filter((e) => e.ref[0] === key).length;
      const filter = button(sources[key] + " " + count, () => {
        type = key;
        index = 0;
        refresh();
      });
      filter.dataset.source = key;
      filters.append(filter);
    }
    controls.append(filters, pager);
    dialog.append(top, controls, canvas, info);
    container.append(dialog);
    function refresh() {
      const items = events.filter((e) => e.ref[0] === type);
      const size = 7;
      const pages = Math.ceil(items.length / size);
      counter.textContent = index + 1 + " / " + pages;
      pager.hidden = pages === 1;
      previous.disabled = index === 0;
      next.disabled = index + 1 === pages;
      for (const btn of filters.children)
        btn.setAttribute("aria-pressed", String(btn.dataset.source === type));
      info.textContent = hint;
      draw(canvas, items.slice(index * size, (index + 1) * size), info);
      canvas.scrollTop = 0;
    }
    dialog.onclose = () => dialog.remove();
    dialog.showModal();
    refresh();
  }
}

function drawGraph(container, visibleNodes, visibleEdges, focalActor, info) {
  const focalUpper = String(focalActor || "")
    .replace(/^actor:/i, "")
    .toUpperCase();
  const isFocalNode = (n) =>
    n.type === "actor" &&
    (String(n.label || "").toUpperCase() === focalUpper || n.id === focalActor);
  const isForeignPc = (n) =>
    n.type === "pc" &&
    Boolean(n.usual_account) &&
    String(n.usual_account).toUpperCase() !== focalUpper;

  // Count each record once even when it connects multiple domains.
  const nodeRefs = new Map();
  for (const edge of visibleEdges) {
    for (const id of [edge.from, edge.to]) {
      if (!nodeRefs.has(id)) nodeRefs.set(id, new Set());
      for (const event of edge.observations) nodeRefs.get(id).add(event.ref.join("/"));
    }
  }

  const focalIds = new Set(visibleNodes.filter(isFocalNode).map((n) => n.id));

  const firstSeen = new Map();
  for (const edge of visibleEdges) {
    for (const event of edge.observations) {
      if (!firstSeen.has(edge.to) || event.ts < firstSeen.get(edge.to))
        firstSeen.set(edge.to, event.ts);
    }
  }
  // Bucket into ordered vertical columns.
  const columns = GRAPH_COLUMNS.map((col) => ({
    ...col,
    nodes: visibleNodes
      .filter((n) => col.types.has(n.type))
      .sort((a, b) => {
        if (isFocalNode(a) !== isFocalNode(b)) return isFocalNode(a) ? -1 : 1;
        if (isForeignPc(a) !== isForeignPc(b)) return isForeignPc(a) ? -1 : 1;
        return (firstSeen.get(a.id) || "").localeCompare(firstSeen.get(b.id) || "");
      }),
  })).filter((col) => col.nodes.length > 0);

  // Place any unknown node types in a trailing column so nothing disappears silently.
  const knownTypes = new Set(GRAPH_COLUMNS.flatMap((c) => [...c.types]));
  const extras = visibleNodes.filter((n) => !knownTypes.has(n.type));
  if (extras.length) {
    columns.push({ key: "other", title: "OTHER", nodes: extras });
  }

  const W = info ? 1120 : 820;
  const padX = 16;
  const padTop = 32;
  const padBottom = 16;
  const colGap = info ? 62 : 38;
  const colCount = columns.length;
  const nodeW = Math.min(260, Math.floor((W - padX * 2 - colGap * (colCount - 1)) / colCount));
  const totalColsW = colCount * nodeW + (colCount - 1) * colGap;
  const startX = Math.floor((W - totalColsW) / 2);
  const nodeH = 48;
  const gapY = 12;
  const maxRows = Math.max(...columns.map((c) => c.nodes.length), 1);
  const H = Math.max(150, padTop + maxRows * nodeH + Math.max(0, maxRows - 1) * gapY + padBottom);

  const positions = new Map();
  columns.forEach((col, ci) => {
    const x = startX + ci * (nodeW + colGap);
    const colHeight = col.nodes.length * nodeH + Math.max(0, col.nodes.length - 1) * gapY;
    const availHeight = H - padTop - padBottom;
    const offsetY = padTop + Math.floor((availHeight - colHeight) / 2);
    col.x = x;
    col.nodes.forEach((node, ri) => {
      positions.set(node.id, {
        node,
        x,
        y: offsetY + ri * (nodeH + gapY),
        w: nodeW,
        h: nodeH,
        colIndex: ci,
      });
    });
  });

  const wrap = htmlEl("span", "graph-wrap");
  const svg = svgEl("svg", {
    class: "evidence-graph",
    viewBox: `0 0 ${W} ${H}`,
    role: info ? "group" : "img",
    "aria-label": `Evidence flow graph with ${visibleNodes.length} nodes and ${visibleEdges.length} edges`,
  });

  // Column headers.
  const headerGroup = svgEl("g", { class: "graph-headers" });
  for (const col of columns) {
    headerGroup.append(svgEl("text", { x: col.x, y: 18, class: "graph-col-title" }, col.title));
  }
  svg.append(headerGroup);

  // Edges layer (under nodes).
  const edgeGroup = svgEl("g", { class: "graph-edges" });
  for (const edge of visibleEdges) {
    const src = positions.get(edge.from);
    const dst = positions.get(edge.to);
    if (!src || !dst) continue;

    const fromRight = src.colIndex <= dst.colIndex;
    const x1 = fromRight ? src.x + src.w : src.x;
    const y1 = src.y + src.h / 2;
    const x2 = fromRight ? dst.x : dst.x + dst.w;
    const y2 = dst.y + dst.h / 2;
    const dx = Math.max(18, Math.abs(x2 - x1) * 0.45);
    const c1x = fromRight ? x1 + dx : x1 - dx;
    const c2x = fromRight ? x2 - dx : x2 + dx;

    const isForeignEdge = focalIds.has(edge.from) && isForeignPc(dst.node);
    const count = Array.isArray(edge.observations) ? edge.observations.length : 1;

    const path = svgEl("path", {
      d: `M ${x1} ${y1} C ${c1x} ${y1}, ${c2x} ${y2}, ${x2} ${y2}`,
      class: "graph-edge" + (isForeignEdge ? " graph-edge--danger" : ""),
      fill: "none",
    });
    path.append(
      svgEl(
        "title",
        {},
        `${src.node.label} → ${dst.node.label} (${edge.relation || "linked"}, ${count})`,
      ),
    );
    edgeGroup.append(path);
  }
  svg.append(edgeGroup);

  // Nodes layer.
  const nodeGroup = svgEl("g", { class: "graph-nodes" });
  const maxChars = Math.max(12, Math.floor((nodeW - 18) / 7.5));
  for (const pos of positions.values()) {
    const { node, x, y, w, h } = pos;
    const focal = isFocalNode(node);
    const foreign = isForeignPc(node);

    const g = svgEl("g", {
      class:
        "graph-node" + (focal ? " graph-node--focal" : "") + (foreign ? " graph-node--danger" : ""),
    });

    const rect = svgEl("rect", {
      x,
      y,
      width: w,
      height: h,
      rx: 0,
      ry: 0,
      class: "graph-node__box",
    });
    g.append(rect);

    const observation = visibleEdges.find((e) => e.to === node.id)?.observations[0];
    const primary =
      node.type === "email" && observation
        ? "Email · " + observation.ts.slice(0, 10)
        : node.display_name || node.label || node.id;
    let secondary = "";
    if (node.type === "email" && observation) {
      secondary =
        observation.ts.slice(11, 19) +
        " · " +
        (observation.detail || "").split(" · ").pop().replace("attachment(s)", "attached");
    } else if (foreign) {
      secondary = `usual: ${node.usual_account}`;
    } else if (node.display_name && node.label && node.display_name !== node.label) {
      secondary = node.label;
    } else if (node.type === "pc" && node.usual_account) {
      secondary = `usual: ${node.usual_account}`;
    } else {
      secondary = node.type;
    }

    g.append(
      svgEl(
        "text",
        { x: x + 9, y: y + 19, class: "graph-node__label" },
        truncate(primary, maxChars),
      ),
    );
    g.append(
      svgEl(
        "text",
        {
          x: x + 9,
          y: y + 36,
          class: "graph-node__sub" + (foreign ? " graph-node__sub--danger" : ""),
        },
        truncate(secondary, maxChars + 2),
      ),
    );

    const tipParts = [`${node.type}: ${node.label}`];
    if (node.display_name) tipParts.push(node.display_name);
    if (node.usual_account) {
      tipParts.push(
        `usual account: ${node.usual_account}` +
          (node.usual_account_name ? ` (${node.usual_account_name})` : ""),
      );
    }
    const wCount = nodeRefs.get(node.id)?.size || 0;
    if (wCount) tipParts.push(`${wCount} observation${wCount === 1 ? "" : "s"}`);
    g.append(svgEl("title", {}, tipParts.join(" · ")));

    if (info) {
      g.setAttribute("tabindex", "0");
      g.setAttribute("role", "button");
      g.setAttribute("aria-label", tipParts.join(" · "));
      const trace = () => {
        const selected = new Map();
        for (const e of visibleEdges) {
          if (e.from === node.id || e.to === node.id)
            for (const event of e.observations) selected.set(event.ref.join("/"), event);
        }
        const linked = new Set();
        visibleEdges.forEach((edge, i) => {
          const hit = edge.observations.some((o) => selected.has(o.ref.join("/")));
          edgeGroup.children[i].classList.toggle("trace", hit);
          if (hit) {
            linked.add(edge.from);
            linked.add(edge.to);
          }
        });
        [...positions.keys()].forEach((id, i) => {
          nodeGroup.children[i].classList.toggle("muted", !linked.has(id));
          nodeGroup.children[i].classList.toggle("chosen", id === node.id);
        });
        info.replaceChildren();
        for (const event of selected.values()) {
          const line = htmlEl("div", "graph-record");
          line.append(
            htmlEl("span", "", event.ts.replace("T", " ")),
            htmlEl("span", "", event.summary),
            htmlEl("code", "", event.ref[1]),
          );
          info.append(line);
        }
        info.scrollTop = 0;
      };
      g.addEventListener("click", trace);
      g.onkeydown = (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          trace();
        }
      };
    }
    nodeGroup.append(g);
  }
  svg.append(nodeGroup);

  wrap.append(svg);
  container.append(wrap);
}

export function renderBaselineChart(container, seriesData, selectedDay) {
  if (!container) return;
  container.replaceChildren();

  const days = seriesData?.days;
  if (!Array.isArray(days) || days.length === 0) {
    container.append(htmlEl("p", "viz-empty", "No baseline series available for this window."));
    return;
  }

  const featureNames = Object.keys(days[0]?.features || {});
  if (featureNames.length === 0) {
    container.append(htmlEl("p", "viz-empty", "No baseline features available for this window."));
    return;
  }

  const targetDayEntry = days.find((d) => d.day === selectedDay) || days[days.length - 1];

  // Pick default feature: highest own.z on selectedDay, else highest value, else first non-zero.
  let defaultFeature = featureNames[0];
  let bestZ = -Infinity;
  let bestVal = -Infinity;
  for (const name of featureNames) {
    const f = targetDayEntry?.features?.[name];
    const z = f?.own?.z;
    if (typeof z === "number" && Number.isFinite(z) && z > bestZ) {
      bestZ = z;
      defaultFeature = name;
    }
  }
  if (bestZ === -Infinity) {
    for (const name of featureNames) {
      const v = Number(targetDayEntry?.features?.[name]?.value) || 0;
      if (v > bestVal) {
        bestVal = v;
        defaultFeature = name;
      }
    }
    if (bestVal <= 0) {
      const nonZero = featureNames.find((name) =>
        days.some((d) => (Number(d.features?.[name]?.value) || 0) > 0),
      );
      if (nonZero) defaultFeature = nonZero;
    }
  }

  const wrap = htmlEl("div", "chart-wrap");
  const controls = htmlEl("div", "chart-controls");
  const selectLabel = htmlEl("label", "sr-only", "Select baseline feature");
  const selectId = "baseline-feature-" + Math.random().toString(36).slice(2, 8);
  selectLabel.htmlFor = selectId;

  const select = htmlEl("select", "chart-select");
  select.id = selectId;
  for (const name of featureNames) {
    const opt = document.createElement("option");
    opt.value = name;
    opt.textContent = humanizeFeature(name);
    if (name === defaultFeature) opt.selected = true;
    select.append(opt);
  }
  controls.append(selectLabel, select);
  wrap.append(controls);

  const svgHost = htmlEl("div", "chart-svg-host");
  const caption = htmlEl("p", "chart-caption");
  wrap.append(svgHost, caption);
  container.append(wrap);

  function draw(featureName) {
    svgHost.replaceChildren();

    const points = days.map((d) => {
      const f = d.features?.[featureName] || {};
      const val = Number(f.value) || 0;
      const own = f.own && typeof f.own === "object" ? f.own : null;
      return { day: d.day, value: val, own };
    });

    let yMin = Infinity;
    let yMax = -Infinity;
    for (const p of points) {
      yMin = Math.min(yMin, p.value);
      yMax = Math.max(yMax, p.value);
      if (p.own) {
        if (Number.isFinite(p.own.lower)) yMin = Math.min(yMin, p.own.lower);
        if (Number.isFinite(p.own.upper)) yMax = Math.max(yMax, p.own.upper);
        if (Number.isFinite(p.own.median)) {
          yMin = Math.min(yMin, p.own.median);
          yMax = Math.max(yMax, p.own.median);
        }
      }
    }
    if (!Number.isFinite(yMin) || !Number.isFinite(yMax)) {
      yMin = 0;
      yMax = 1;
    }
    if (yMin === yMax) {
      yMin = Math.max(0, yMin - 1);
      yMax = yMax + 1;
    }

    const W = 760;
    const H = 200;
    const m = { top: 14, right: 18, bottom: 28, left: 46 };
    const plotW = W - m.left - m.right;
    const plotH = H - m.top - m.bottom;

    const xAt = (i) =>
      points.length === 1 ? m.left + plotW / 2 : m.left + (i / (points.length - 1)) * plotW;
    const yAt = (v) => m.top + plotH - ((v - yMin) / (yMax - yMin)) * plotH;

    const svg = svgEl("svg", {
      class: "baseline-chart",
      viewBox: `0 0 ${W} ${H}`,
      role: "img",
      "aria-label": `Baseline versus observed chart for ${humanizeFeature(featureName)}`,
    });

    // Horizontal grid hairlines (min, mid, max).
    const yMid = (yMin + yMax) / 2;
    for (const [val, isBase] of [
      [yMax, false],
      [yMid, false],
      [yMin, true],
    ]) {
      const y = yAt(val);
      svg.append(
        svgEl("line", {
          x1: m.left,
          y1: y,
          x2: W - m.right,
          y2: y,
          class: isBase ? "chart-axis-line" : "chart-grid-line",
        }),
      );
      svg.append(
        svgEl("text", { x: m.left - 8, y: y + 3, class: "chart-axis-label", "text-anchor": "end" }, fmtNum(val)),
      );
    }

    // Group contiguous segments where own !== null.
    const segments = [];
    let current = [];
    points.forEach((p, i) => {
      if (p.own) {
        current.push({ ...p, i });
      } else if (current.length) {
        segments.push(current);
        current = [];
      }
    });
    if (current.length) segments.push(current);

    for (const seg of segments) {
      if (seg.length === 1) {
        const s = seg[0];
        const x = xAt(s.i);
        const yU = yAt(s.own.upper);
        const yL = yAt(s.own.lower);
        svg.append(
          svgEl("rect", {
            x: x - 4,
            y: Math.min(yU, yL),
            width: 8,
            height: Math.max(1, Math.abs(yL - yU)),
            class: "chart-band",
          }),
        );
        svg.append(
          svgEl("line", {
            x1: x - 5,
            y1: yAt(s.own.median),
            x2: x + 5,
            y2: yAt(s.own.median),
            class: "chart-median",
          }),
        );
      } else {
        const upperPts = seg.map((s) => `${xAt(s.i).toFixed(1)},${yAt(s.own.upper).toFixed(1)}`);
        const lowerPts = [...seg].reverse().map((s) => `${xAt(s.i).toFixed(1)},${yAt(s.own.lower).toFixed(1)}`);
        svg.append(
          svgEl("polygon", {
            points: [...upperPts, ...lowerPts].join(" "),
            class: "chart-band",
          }),
        );
        const medPts = seg.map((s) => `${xAt(s.i).toFixed(1)},${yAt(s.own.median).toFixed(1)}`).join(" ");
        svg.append(svgEl("polyline", { points: medPts, fill: "none", class: "chart-median" }));
      }
    }

    // Selected day vertical hairline.
    const selIdx = points.findIndex((p) => p.day === selectedDay);
    if (selIdx >= 0) {
      const sx = xAt(selIdx);
      svg.append(
        svgEl("line", {
          x1: sx,
          y1: m.top,
          x2: sx,
          y2: m.top + plotH,
          class: "chart-selected-line",
        }),
      );
    }

    // Observed value polyline.
    if (points.length > 1) {
      const linePts = points.map((p, i) => `${xAt(i).toFixed(1)},${yAt(p.value).toFixed(1)}`).join(" ");
      svg.append(svgEl("polyline", { points: linePts, fill: "none", class: "chart-observed" }));
    }

    // Sharp square markers.
    points.forEach((p, i) => {
      const isSel = i === selIdx;
      const size = isSel ? 8 : 5;
      const half = size / 2;
      const marker = svgEl("rect", {
        x: xAt(i) - half,
        y: yAt(p.value) - half,
        width: size,
        height: size,
        rx: 0,
        ry: 0,
        class: "chart-marker" + (isSel ? " chart-marker--selected" : ""),
      });
      const zText =
        p.own && Number.isFinite(p.own.z) ? ` · median ${fmtNum(p.own.median)} · z ${p.own.z.toFixed(1)}` : "";
      marker.append(svgEl("title", {}, `${p.day}: ${fmtNum(p.value)}${zText}`));
      svg.append(marker);
    });

    // X-axis first / selected / last date labels.
    const labelY = H - 8;
    const firstX = xAt(0);
    const lastX = xAt(points.length - 1);
    svg.append(
      svgEl("text", { x: firstX, y: labelY, class: "chart-axis-label", "text-anchor": "start" }, points[0].day),
    );
    if (points.length > 1) {
      svg.append(
        svgEl(
          "text",
          { x: lastX, y: labelY, class: "chart-axis-label", "text-anchor": "end" },
          points[points.length - 1].day,
        ),
      );
    }
    if (selIdx > 0 && selIdx < points.length - 1) {
      const sx = xAt(selIdx);
      if (sx - firstX > 82 && lastX - sx > 82) {
        svg.append(
          svgEl(
            "text",
            { x: sx, y: labelY, class: "chart-axis-label chart-axis-label--selected", "text-anchor": "middle" },
            points[selIdx].day,
          ),
        );
      }
    }

    svgHost.append(svg);

    // Caption line.
    const focus = selIdx >= 0 ? points[selIdx] : points[points.length - 1];
    if (focus.own && Number.isFinite(focus.own.median) && Number.isFinite(focus.own.z)) {
      caption.textContent = `${focus.day} · value ${fmtNum(focus.value)} · own median ${fmtNum(focus.own.median)} · z ${focus.own.z.toFixed(1)}`;
    } else {
      caption.textContent = `${focus.day} · value ${fmtNum(focus.value)} · insufficient history`;
    }
  }

  select.addEventListener("change", () => draw(select.value));
  draw(defaultFeature);
}
