import { get, postJson } from "./api.js";

const HEX64 = /^[a-fA-F0-9]{64}$/;
const el = (id) => document.getElementById(id);

function add(parent, tag, text, cls) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== null && text !== undefined) node.textContent = String(text);
  parent.append(node);
  return node;
}

function shortHash(value) {
  if (!value) return "none";
  const s = String(value);
  return s.length > 16 ? s.slice(0, 16) + "…" : s;
}

function addKv(parent, label, value, title) {
  const row = add(parent, "p", "", "audit-box__kv");
  add(row, "strong", label + ": ");
  const span = add(row, "span", value);
  if (title) span.title = title;
}

function setBoxState(box, state) {
  box.classList.remove("audit-box--ok", "audit-box--err");
  if (state === "ok") box.classList.add("audit-box--ok");
  if (state === "err") box.classList.add("audit-box--err");
}

function renderMessage(box, state, title, detail) {
  box.replaceChildren();
  setBoxState(box, state);
  if (title) add(box, "p", title, "audit-box__title");
  if (detail) add(box, "p", detail, "audit-box__kv");
}

const openBtn = el("audit-chain-btn");
const modal = el("audit-modal");
const closeBtn = el("audit-modal-close");
const expectedInput = el("audit-expected-head");
const refreshBtn = el("audit-refresh-btn");
const chainStatus = el("audit-chain-status");
const recentList = el("audit-recent-list");
const fileInput = el("audit-file-input");
const fileName = el("audit-file-name");
const fileText = el("audit-file-text");
const verifyFileBtn = el("audit-verify-file-btn");
const fileResult = el("audit-file-result");

if (openBtn && modal && closeBtn) {
  let chainReq = 0;
  let fileReq = 0;
  let exactFileText = null;

  function readExpectedHead(targetBox) {
    const raw = (expectedInput?.value || "").trim();
    if (!raw) return { valid: true, value: null };
    if (!HEX64.test(raw)) {
      renderMessage(
        targetBox,
        "err",
        "Validation error",
        "Expected head must be 64 hexadecimal characters.",
      );
      return { valid: false, value: null };
    }
    return { valid: true, value: raw };
  }

  function renderRecent(entries) {
    recentList.replaceChildren();
    const items = Array.isArray(entries) ? entries.slice(0, 10) : [];
    if (items.length === 0) {
      add(recentList, "div", "No exports recorded yet.", "audit-entry");
      return;
    }
    for (const entry of items) {
      const row = add(recentList, "div", "", "audit-entry");
      const metaText =
        entry.actor || entry.day
          ? [entry.actor || "unknown", entry.day || ""].filter(Boolean).join(" · ")
          : "legacy entry";
      add(row, "span", metaText, "audit-entry__meta");
      add(row, "span", entry.exported_at || "legacy entry", "audit-entry__time");

      const hashes = add(row, "div", "", "audit-entry__hashes");
      const shaWrap = add(hashes, "span", "sha256 ");
      const shaCode = add(shaWrap, "code", shortHash(entry.export_sha256));
      if (entry.export_sha256) shaCode.title = entry.export_sha256;

      const prevWrap = add(hashes, "span", "prev ");
      const prevCode = add(prevWrap, "code", shortHash(entry.prev_export_sha256));
      if (entry.prev_export_sha256) prevCode.title = entry.prev_export_sha256;
    }
  }

  async function verifyChain() {
    const expected = readExpectedHead(chainStatus);
    if (!expected.valid) return;

    const req = ++chainReq;
    renderMessage(chainStatus, null, "Checking", "Verifying local export chain…");
    recentList.replaceChildren();
    if (refreshBtn) refreshBtn.disabled = true;

    try {
      const query = expected.value
        ? "?expected_head=" + encodeURIComponent(expected.value)
        : "";
      const data = await get("exports/verify" + query);
      if (req !== chainReq) return;

      chainStatus.replaceChildren();
      setBoxState(chainStatus, data.ok ? "ok" : "err");
      add(
        chainStatus,
        "p",
        data.ok ? "Chain verified" : "Chain verification failed",
        "audit-box__title",
      );
      addKv(chainStatus, "Exports", String(data.count ?? 0));
      addKv(chainStatus, "Head", data.head || "none (empty chain)", data.head || undefined);
      if (data.expected_head_match !== null && data.expected_head_match !== undefined) {
        addKv(
          chainStatus,
          "Expected head match",
          data.expected_head_match ? "yes" : "no",
        );
      }
      if (data.error) {
        addKv(chainStatus, "Error", data.error);
      }
      renderRecent(data.recent);
    } catch (error) {
      if (req !== chainReq) return;
      renderMessage(
        chainStatus,
        "err",
        "Verification unavailable",
        error.detail || error.message,
      );
    } finally {
      if (req === chainReq && refreshBtn) refreshBtn.disabled = false;
    }
  }

  async function verifyFile() {
    const expected = readExpectedHead(fileResult);
    if (!expected.valid) return;

    const payloadText = exactFileText !== null ? exactFileText : fileText?.value || "";
    if (!payloadText) {
      renderMessage(
        fileResult,
        "err",
        "No file supplied",
        "Select a downloaded case JSON file or paste its exact UTF-8 text.",
      );
      return;
    }

    const req = ++fileReq;
    renderMessage(fileResult, null, "Checking", "Computing SHA-256 and checking chain…");
    if (verifyFileBtn) verifyFileBtn.disabled = true;

    try {
      const data = await postJson("exports/verify-file", {
        case_json: payloadText,
        expected_head: expected.value,
      });
      if (req !== fileReq) return;

      fileResult.replaceChildren();
      setBoxState(fileResult, data.ok ? "ok" : "err");
      add(
        fileResult,
        "p",
        data.ok ? "Export verified in chain" : "Export verification failed",
        "audit-box__title",
      );
      addKv(fileResult, "In chain", data.in_chain ? "yes" : "no");
      addKv(fileResult, "SHA-256", data.sha256 || "none", data.sha256 || undefined);
      addKv(
        fileResult,
        "Previous export",
        data.prev_export_sha256 || "none",
        data.prev_export_sha256 || undefined,
      );
      addKv(fileResult, "Chain head", data.head || "none", data.head || undefined);
      if (data.error) {
        addKv(fileResult, "Error", data.error);
      }
    } catch (error) {
      if (req !== fileReq) return;
      renderMessage(
        fileResult,
        "err",
        "Verification unavailable",
        error.detail || error.message,
      );
    } finally {
      if (req === fileReq && verifyFileBtn) verifyFileBtn.disabled = false;
    }
  }

  function openModal() {
    modal.hidden = false;
    closeBtn.focus();
    verifyChain();
  }

  function closeModal() {
    if (modal.hidden) return;
    modal.hidden = true;
    openBtn.focus();
  }

  openBtn.addEventListener("click", openModal);
  closeBtn.addEventListener("click", closeModal);
  modal.addEventListener("click", (event) => {
    if (event.target === modal) closeModal();
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && !modal.hidden) {
      event.preventDefault();
      closeModal();
    }
  });

  if (refreshBtn) refreshBtn.addEventListener("click", verifyChain);

  if (fileInput) {
    fileInput.addEventListener("change", async () => {
      const file = fileInput.files?.[0];
      if (!file) {
        exactFileText = null;
        if (fileName) fileName.textContent = "No file selected";
        return;
      }
      if (fileName) fileName.textContent = file.name;
      try {
        const text = await file.text();
        exactFileText = text;
        if (fileText) fileText.value = text;
      } catch {
        exactFileText = null;
        renderMessage(fileResult, "err", "Read error", "Could not read the selected file.");
      }
    });
  }

  if (fileText) {
    fileText.addEventListener("input", () => {
      // Once edited manually, submit the exact textarea contents instead of the prior file buffer.
      exactFileText = null;
      if (fileName) fileName.textContent = "Pasted text";
    });
  }

  if (verifyFileBtn) verifyFileBtn.addEventListener("click", verifyFile);
}
