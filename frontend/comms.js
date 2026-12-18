import { adminFetch } from "./api.js";
const byId = (name) => document.getElementById("cm-" + name);
const form = byId("form"),
  stream = byId("stream"),
  traffic = byId("traffic"),
  inbox = byId("inbox"),
  rejected = byId("rejected");
let timer,
  notice,
  generation = 0,
  revision = 0,
  running = false;
function add(parent, tag, text, cls = "") {
  const node = document.createElement(tag);
  node.className = cls;
  node.textContent = text;
  parent.append(node);
  return node;
}
function toast(text, bad = true) {
  const box = byId("toast");
  box.textContent = text;
  box.className = bad ? "cm-bad" : "cm-ok";
  box.hidden = false;
  clearTimeout(notice);
  notice = setTimeout(() => (box.hidden = true), 4000);
}
function button(parent, label, action) {
  const b = add(parent, "button", label, "btn btn--outline");
  b.onclick = async () => {
    b.disabled = true;
    try {
      await action();
    } catch (error) {
      toast(error.message);
    } finally {
      b.disabled = false;
    }
  };
}
async function request(path, method = "GET", data) {
  const response = await adminFetch("/v1/comms/" + path, {
    method,
    cache: "no-store",
    headers: data ? { "Content-Type": "application/json" } : {},
    body: JSON.stringify(data),
  });
  const result = await response.json();
  if (!response.ok)
    throw Error(
      response.status +
        " · " +
        (typeof result.detail === "string"
          ? result.detail
          : "Check the request fields"),
    );
  return result;
}
function offices(rows) {
  const list = byId("offices");
  list.replaceChildren();
  for (const field of ["from_branch", "to_branch"]) {
    const select = form.elements[field];
    const prior = select.value;
    select.replaceChildren();
    for (const row of rows)
      select.add(new Option(row.display_name, row.branch_id));
    select.value = prior || (field === "from_branch" ? "SCRANTON" : "STAMFORD");
  }
  for (const row of rows) {
    const active = row.status === "active";
    const line = add(list, "div", "", "cm-row");
    const info = add(line, "div", "");
    add(info, "strong", row.display_name + "  ");
    add(
      info,
      "small",
      active ? "Active" : "Revoked",
      active ? "cm-ok" : "cm-bad",
    );
    add(
      info,
      "small",
      row.cert_verified ? " · Cert verified" : " · Invalid certificate",
      row.cert_verified ? "cm-ok" : "cm-bad",
    );
    const fp = row.fingerprints.sign;
    add(info, "code", "Signing key · " + fp.slice(0, 16) + "…").title = fp;
    button(line, active ? "Revoke" : "Trust", async () => {
      await request(
        "branches/" + row.branch_id + (active ? "/revoke" : "/trust"),
        "POST",
      );
      await refresh();
    });
  }
}
function envelopes(rows) {
  inbox.replaceChildren();
  if (!rows.length) add(inbox, "p", "No encrypted messages yet.");
  for (const m of rows) {
    const card = add(inbox, "article", "");
    const heading = add(card, "div", "", "cm-row");
    add(heading, "strong", m.from_branch + " → " + m.to_branch);
    add(
      heading,
      "small",
      m.sender_actor +
        " · " +
        new Date(m.ts * 1000).toLocaleString() +
        " · Signature verified",
      "cm-ok",
    );
    add(card, "code", "Ciphertext · " + m.ciphertext_preview + "…");
    add(
      card,
      "p",
      `Hybrid PQC encrypted · ML-DSA-65 signed · ${m.total_wire_bytes.toLocaleString()} B on wire`,
    );
    const details = add(card, "details");
    add(details, "summary", "Show PQC details");
    add(
      details,
      "small",
      `X25519 ${m.x25519_bytes} B · ML-KEM-768 CT ${m.mlkem_ct_bytes} B · ML-DSA-65 sig ${m.mldsa_sig_bytes} B · AES-GCM CT ${m.ciphertext_bytes} B · Shannon entropy ${m.entropy} bits/byte`,
    );
    const actions = add(card, "div", "", "cm-actions");
    const plain = add(card, "pre", "");
    const decryptBtn = add(
      actions,
      "button",
      "Decrypt as " + m.to_branch,
      "btn btn--solid",
    );
    function hide() {
      plain.hidden = true;
      plain.textContent = "";
      decryptBtn.textContent = "Decrypt as " + m.to_branch;
    }
    hide();
    async function decrypt(branch) {
      hide();
      const result = await request(
        "messages/" + m.msg_id + "/decrypt",
        "POST",
        { as_branch: branch },
      );
      if (!card.isConnected) return;
      plain.textContent = result.subject + "\n" + result.body;
      plain.hidden = false;
      decryptBtn.textContent = "Hide message";
    }
    decryptBtn.onclick = async () => {
      if (!plain.hidden) {
        hide();
        return;
      }
      decryptBtn.disabled = true;
      try {
        await decrypt(m.to_branch);
      } catch (error) {
        toast(error.message);
      } finally {
        decryptBtn.disabled = false;
      }
    };
    button(actions, "Test wrong branch", () =>
      decrypt(m.to_branch === "SCRANTON" ? "NASHUA" : "SCRANTON"),
    );
    button(actions, "Test replay attack", async () => {
      hide();
      try {
        await request("relay", "POST", m.raw_envelope);
      } finally {
        await refresh();
      }
    });
  }
}
function renderRejected(rows) {
  const count = byId("rejected-count");
  if (count) count.textContent = rows.length + " blocked";
  if (!rejected) return;
  rejected.replaceChildren();
  if (!rows.length) {
    add(rejected, "p", "No rejected or tampered envelopes yet.");
    return;
  }
  for (const r of rows) {
    const card = add(rejected, "article", "", "cm-rej-card");
    const head = add(card, "div", "", "cm-row");
    const left = add(head, "div", "");
    add(left, "strong", r.from_branch + " → " + r.to_branch);
    add(left, "span", (r.kind || "denied").toUpperCase(), "cm-badge cm-bad");
    add(head, "small", (r.ts_utc || "").replace("T", " ").slice(0, 19) + " UTC");

    let summary = r.reason;
    if (r.kind === "rogue") {
      summary = `Signed by an unregistered ML-DSA-65 key — does not match ${r.from_branch}'s trusted certificate.`;
    } else if (r.kind === "tampered" && r.tamper_diff) {
      summary = `Ciphertext byte ${r.tamper_diff.offset} modified (${r.tamper_diff.original_hex} → ${r.tamper_diff.tampered_hex}) — ML-DSA-65 signature & AES-GCM tag rejected.`;
    } else if (r.kind === "replay") {
      summary = `Duplicate nonce (${r.nonce || "—"}) — this exact envelope was already accepted earlier.`;
    }
    add(card, "p", summary, "cm-bad");

    const kv = add(card, "dl", "", "cm-kv");
    const row = (label, value, cls = "") => {
      if (!value) return;
      add(kv, "dt", label);
      add(kv, "dd", value, cls);
    };
    row(
      "Sender / Alert",
      r.sender_actor + (r.alert_id ? " · " + r.alert_id : ""),
    );
    row(
      `Expected key (${r.from_branch})`,
      r.expected_signer_fingerprint,
    );
    if (r.actual_signer_fingerprint) {
      row(
        r.signer_key_match === false ? "Received key (ROGUE)" : "Received key",
        r.signer_key_match === false
          ? r.actual_signer_fingerprint + "  (MISMATCH)"
          : r.actual_signer_fingerprint + "  (key ok · payload altered)",
        r.signer_key_match === false ? "cm-bad" : "",
      );
    }
    if (r.payload_sha256_before && r.payload_sha256_after) {
      row("SHA-256 before tamper", r.payload_sha256_before);
      row("SHA-256 after tamper", r.payload_sha256_after, "cm-bad");
    }

    if (r.ciphertext_full || r.raw_envelope) {
      const details = add(card, "details");
      add(
        details,
        "summary",
        `Inspect full rejected ciphertext & packet (${(r.total_wire_bytes || 0).toLocaleString()} B)`,
      );
      add(
        details,
        "p",
        "Plaintext cannot be decrypted because AES-256-GCM and ML-DSA-65 reject altered or forged envelopes. Full encrypted wire payload shown below:",
      );
      const packet = {
        msg_id: r.msg_id,
        kind: r.kind,
        from_branch: r.from_branch,
        to_branch: r.to_branch,
        sender_actor: r.sender_actor,
        kem_alg: r.kem_alg,
        sig_alg: r.sig_alg,
        nonce: r.nonce,
        expected_signer_fingerprint: r.expected_signer_fingerprint,
        actual_signer_fingerprint: r.actual_signer_fingerprint,
        signer_key_match: r.signer_key_match,
        tamper_diff: r.tamper_diff,
        payload_sha256_before: r.payload_sha256_before,
        payload_sha256_after: r.payload_sha256_after,
        envelope_sha256: r.envelope_sha256,
        ciphertext_full_base64: r.ciphertext_full,
        signature_preview_base64: r.signature_preview,
        sizes_bytes: {
          x25519: r.x25519_bytes,
          mlkem_ct: r.mlkem_ct_bytes,
          mldsa_sig: r.mldsa_sig_bytes,
          aes_gcm_ct: r.ciphertext_bytes,
          total_wire: r.total_wire_bytes,
        },
      };
      add(details, "pre", JSON.stringify(packet, null, 2));
    }
  }
}
async function refresh() {
  const id = ++revision;
  try {
    const [registry, messages, blocked] = await Promise.all([
      request("branches"),
      request("messages"),
      request("rejected"),
    ]);
    if (id !== revision) return;
    offices(registry);
    envelopes(messages);
    renderRejected(blocked);
  } catch (error) {
    toast(error.message);
  }
}
async function send(data, label) {
  const route = data.from_branch + " → " + data.to_branch + " · " + label;
  if (!traffic.dataset.started) {
    traffic.replaceChildren();
    traffic.dataset.started = "1";
  }
  try {
    const message = await request("send", "POST", data);
    add(
      traffic,
      "li",
      route + " · Verified · " + message.total_wire_bytes + " B",
      "cm-ok",
    );
    await refresh();
    return true;
  } catch (error) {
    add(traffic, "li", route + " · BLOCKED · " + error.message, "cm-bad");
    toast(label + " · " + error.message);
    await refresh();
    return false;
  } finally {
    while (traffic.children.length > 12) traffic.firstChild.remove();
  }
}
form.onsubmit = async (event) => {
  event.preventDefault();
  const flag = event.submitter?.value;
  if (flag === "simulate_tamper" || flag === "simulate_rogue") {
    if (!form.elements.subject.value.trim())
      form.elements.subject.value =
        flag === "simulate_tamper" ? "One-byte tamper test" : "Rogue branch test";
    if (!form.elements.body.value.trim())
      form.elements.body.value =
        flag === "simulate_tamper"
          ? "Simulated ciphertext bit-flip before signature check."
          : "Simulated message signed by an unregistered key.";
  }
  const data = Object.fromEntries(new FormData(form));
  if (flag) data[flag] = true;
  if (await send(data, event.submitter?.textContent || "Send")) {
    for (const field of ["subject", "body"])
      if (form.elements[field].value === data[field])
        form.elements[field].value = "";
  }
};
const samples = [
  [
    "SCRANTON",
    "STAMFORD",
    "Dispatch",
    "The paper shipment leaves loading bay two at noon.",
  ],
  [
    "CORPORATE",
    "NASHUA",
    "Forecast",
    "Please confirm the revised quarterly order estimate.",
  ],
  [
    "STAMFORD",
    "SCRANTON",
    "Receiving",
    "Dock two is reserved for the afternoon delivery.",
  ],
  [
    "NASHUA",
    "CORPORATE",
    "Stock review",
    "The warehouse count matches the revised forecast.",
  ],
  [
    "SCRANTON",
    "NASHUA",
    "One-byte tamper",
    "Updated delivery route.",
    "simulate_tamper",
  ],
  [
    "STAMFORD",
    "CORPORATE",
    "Rogue branch",
    "Request for the supplier list.",
    "simulate_rogue",
  ],
];
function stop(status = "Idle") {
  generation++;
  running = false;
  clearTimeout(timer);
  stream.textContent = "Start Live Stream";
  byId("state").textContent = status;
}
stream.onclick = () => {
  if (running) {
    stop("Stopped");
    return;
  }
  running = true;
  stream.textContent = "Stop";
  traffic.replaceChildren();
  const current = ++generation;
  async function tick(index) {
    const [from_branch, to_branch, subject, body, flag] = samples[index];
    byId("state").textContent =
      "Live · " + (index + 1) + " / " + samples.length;
    const data = {
      from_branch,
      to_branch,
      subject,
      body,
      sender_actor: form.elements.sender_actor.value,
    };
    if (flag) data[flag] = true;
    await send(data, subject);
    if (current !== generation) return;
    if (index + 1 === samples.length) stop("Complete");
    else timer = setTimeout(() => tick(index + 1), 1200);
  }
  tick(0);
};
byId("clear").onclick = async () => {
  if (
    !confirm(
      "Delete all demo messages and reset replay protection for those envelopes?",
    )
  )
    return;
  stop();
  try {
    await request("messages", "DELETE");
    traffic.replaceChildren();
    await refresh();
  } catch (error) {
    toast(error.message);
  }
};
byId("refresh").onclick = refresh;
document.addEventListener("comms-open", refresh);
function close() {
  stop();
  revision++;
  inbox.replaceChildren();
  byId("toast").hidden = true;
  form.elements.subject.value = "";
  form.elements.body.value = "";
}
document.addEventListener("comms-close", close);
window.addEventListener("pagehide", close);
