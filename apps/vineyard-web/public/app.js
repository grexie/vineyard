/**
 * vineyard.grexie.com — Privacy-First Decentralised Search Frontend
 *
 * - Zero search history persistence (never saved in localStorage or sent to Grexie).
 * - Links directly to one or more self-hosted `vineyardd` instances using WebAuthn Passkeys
 *   (ES256 P-256 or Ed25519) or optional bearer tokens kept strictly in sessionStorage.
 * - Streams live Solid-verified search results over POST /v1/search/stream (NDJSON).
 */

const $ = (id) => document.getElementById(id);

const NODES_STORAGE_KEY = "vineyard_linked_nodes_v1";
const ACTIVE_NODE_KEY = "vineyard_active_node_v1";
const PASSKEY_META_KEY = "vineyard_passkey_meta_v1";
const SESSION_PREFIX = "vineyard_session_v1_";

const state = {
  nodes: [],
  activeNodeId: null,
  mode: "auto",
  publicGatewayUrl: null,
  lastPasskeyCommand: "",
};

// --- Base64URL & Hex Helpers ---
function bytesToHex(buf) {
  const arr = new Uint8Array(buf);
  return Array.from(arr, (b) => b.toString(16).padStart(2, "0")).join("");
}

function bytesToB64Url(buf) {
  const arr = new Uint8Array(buf);
  let bin = "";
  for (let i = 0; i < arr.length; i++) bin += String.fromCharCode(arr[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64UrlToBytes(b64url) {
  const padded = b64url.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (b64url.length % 4)) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// --- Linked Node Persistence (endpoints/labels only; NEVER search queries) ---
function loadNodes() {
  try {
    const raw = localStorage.getItem(NODES_STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed) && parsed.length > 0) {
        state.nodes = parsed;
      }
    }
  } catch {}

  if (state.nodes.length === 0) {
    state.nodes = [
      {
        id: "local-default",
        label: "Local vineyardd",
        url: "http://127.0.0.1:7432",
        authMethod: "none",
      },
    ];
  }

  const savedActive = localStorage.getItem(ACTIVE_NODE_KEY);
  state.activeNodeId =
    state.nodes.find((n) => n.id === savedActive)?.id || state.nodes[0].id;
}

function saveNodes() {
  localStorage.setItem(NODES_STORAGE_KEY, JSON.stringify(state.nodes));
  if (state.activeNodeId) {
    localStorage.setItem(ACTIVE_NODE_KEY, state.activeNodeId);
  }
}

function activeNode() {
  return state.nodes.find((n) => n.id === state.activeNodeId) || null;
}

function getSessionToken(nodeId) {
  return sessionStorage.getItem(SESSION_PREFIX + nodeId) || "";
}

function setSessionToken(nodeId, token) {
  if (token) sessionStorage.setItem(SESSION_PREFIX + nodeId, token);
  else sessionStorage.removeItem(SESSION_PREFIX + nodeId);
}

function authHeaders(node) {
  const headers = { "content-type": "application/json" };
  const tok = getSessionToken(node.id);
  if (tok) headers["authorization"] = `Bearer ${tok}`;
  return headers;
}

// --- WebAuthn Passkey Creation (for authorizing this browser on self-hosted vineyardd) ---
async function createPasskeyForVineyardd() {
  if (!window.PublicKeyCredential || !navigator.credentials) {
    showStatus("WebAuthn Passkeys are not supported in this browser.", true);
    return;
  }

  const rpId = window.location.hostname || "localhost";
  const challenge = new Uint8Array(32);
  crypto.getRandomValues(challenge);
  const userId = new Uint8Array(16);
  crypto.getRandomValues(userId);

  try {
    const cred = await navigator.credentials.create({
      publicKey: {
        rp: { name: "Vineyard Search", id: rpId },
        user: {
          id: userId,
          name: "vineyard-owner",
          displayName: "Vineyard Node Owner",
        },
        challenge,
        pubKeyCredParams: [
          { type: "public-key", alg: -7 }, // ES256 (P-256) — Touch ID / Face ID / Windows Hello
          { type: "public-key", alg: -8 }, // Ed25519
        ],
        authenticatorSelection: {
          residentKey: "preferred",
          userVerification: "required",
        },
        timeout: 60000,
        attestation: "none",
      },
    });

    if (!cred || !cred.response) {
      throw new Error("Passkey creation was cancelled");
    }

    const credId = bytesToB64Url(cred.rawId);
    const spkiBuf = cred.response.getPublicKey?.();
    const algNum = cred.response.getPublicKeyAlgorithm?.() ?? -7;

    if (!spkiBuf) {
      throw new Error("Browser did not expose SPKI public key (requires modern Chrome/Safari/Firefox)");
    }

    const algPrefix = algNum === -8 ? "ed25519" : "es256";
    const pubHex = `${algPrefix}:${bytesToHex(spkiBuf)}`;
    const origin = window.location.origin;

    localStorage.setItem(
      PASSKEY_META_KEY,
      JSON.stringify({ credentialId: credId, alg: algPrefix, rpId })
    );

    const cmd = `vineyardd --bind 127.0.0.1:7432 \\\n  --passkey "${credId}:${pubHex}" \\\n  --allow-origin "${origin}"`;
    state.lastPasskeyCommand = cmd;

    $("passkey-alg-label").textContent = `Passkey Created (${algPrefix.toUpperCase()} · RP ID: ${rpId})`;
    $("passkey-cmd").textContent = cmd;
    $("passkey-output").classList.remove("hidden");
    showStatus("Passkey created. Start your self-hosted vineyardd with the --passkey flag shown in the modal.");
  } catch (err) {
    showStatus(`Passkey creation failed: ${err.message}`, true);
  }
}

// --- WebAuthn Passkey Sign-In against Active Self-Hosted vineyardd ---
async function signInWithPasskey(node = activeNode()) {
  if (!node) {
    openModal();
    return;
  }
  if (!window.PublicKeyCredential || !navigator.credentials) {
    showStatus("WebAuthn Passkeys are not supported in this browser.", true);
    return;
  }

  try {
    showStatus(`Requesting Passkey challenge from ${node.label}...`);
    const chResp = await fetch(`${node.url}/v1/auth/challenge`, { method: "POST" });
    if (!chResp.ok) {
      throw new Error(`Challenge endpoint returned HTTP ${chResp.status}`);
    }
    const ch = await chResp.json();

    const allowCredentials = (ch.allow_credential_ids || []).map((id) => ({
      type: "public-key",
      id: b64UrlToBytes(id),
    }));

    const assertion = await navigator.credentials.get({
      publicKey: {
        challenge: b64UrlToBytes(ch.challenge_b64url),
        rpId: window.location.hostname || "localhost",
        allowCredentials: allowCredentials.length > 0 ? allowCredentials : undefined,
        userVerification: "required",
        timeout: 60000,
      },
    });

    if (!assertion || !assertion.response) {
      throw new Error("Passkey sign-in cancelled");
    }

    const verifyPayload = {
      challenge_id: ch.challenge_id,
      credential_id: bytesToB64Url(assertion.rawId),
      authenticator_data_b64url: bytesToB64Url(assertion.response.authenticatorData),
      client_data_json_b64url: bytesToB64Url(assertion.response.clientDataJSON),
      signature_b64url: bytesToB64Url(assertion.response.signature),
    };

    const verResp = await fetch(`${node.url}/v1/auth/verify`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(verifyPayload),
    });
    const verData = await verResp.json();
    if (!verResp.ok) {
      throw new Error(verData.error || `HTTP ${verResp.status}`);
    }

    setSessionToken(node.id, verData.token);
    showStatus(`Signed in to ${node.label} with Passkey (session expires at ${new Date(verData.expires_at * 1000).toLocaleTimeString()}).`);
    await refreshActiveNodeStatus();
    renderNodesList();
  } catch (err) {
    showStatus(`Passkey sign-in failed: ${err.message}`, true);
  }
}

// --- Node Health, DHT Telemetry & Provider Discovery ---
async function refreshActiveNodeStatus() {
  const node = activeNode();
  const dot = $("active-node-dot");
  const label = $("active-node-label");

  if (!node) {
    dot.className = "dot err";
    label.textContent = "No node linked";
    return;
  }

  $("chip-endpoint").textContent = `Endpoint: ${node.url}`;
  label.textContent = node.label;

  try {
    const healthResp = await fetch(`${node.url}/health`);
    if (!healthResp.ok) throw new Error(`HTTP ${healthResp.status}`);
    const health = await healthResp.json();

    const meResp = await fetch(`${node.url}/v1/auth/me`, {
      headers: authHeaders(node),
    });
    const me = meResp.ok ? await meResp.json() : { authenticated: !health.auth_required };

    if (health.auth_required && !me.authenticated) {
      dot.className = "dot warn";
      $("chip-auth").textContent = "Auth: Passkey sign-in required";
      $("chip-dht").textContent = "DHT: locked";
      $("chip-providers").textContent = "Providers: locked";
      $("btn-passkey-signin").textContent = "Sign in with Passkey";
      return;
    }

    dot.className = "dot ok";
    $("chip-auth").textContent = health.auth_required
      ? "Auth: Passkey session active"
      : "Auth: Local open";
    $("btn-passkey-signin").textContent = health.auth_required
      ? "Passkey Active ✓"
      : "Passkey Sign-In";

    const [statsResp, provResp] = await Promise.all([
      fetch(`${node.url}/v1/dht/stats`, { headers: authHeaders(node) }),
      fetch(`${node.url}/v1/providers`, { headers: authHeaders(node) }),
    ]);

    if (statsResp.ok) {
      const s = await statsResp.json();
      $("chip-dht").textContent = `DHT: ${s.known_peers} peers · ${s.stored_documents} docs`;
    }
    if (provResp.ok) {
      const providers = await provResp.json();
      $("chip-providers").textContent =
        providers.length > 0
          ? `Local providers: ${providers.map((p) => p.name).join(", ")}`
          : "Local providers: DHT-only";
      const sel = $("provider-select");
      const current = sel.value;
      sel.innerHTML = `<option value="">Auto fallback</option>`;
      for (const p of providers) {
        const opt = document.createElement("option");
        opt.value = p.name;
        opt.textContent = p.name;
        sel.appendChild(opt);
      }
      sel.value = current;
    }
  } catch (err) {
    dot.className = "dot err";
    $("chip-auth").textContent = "Node unreachable (start vineyardd or link another URL)";
    $("chip-dht").textContent = "DHT: offline";
    $("chip-providers").textContent = "Providers: —";
  }
}

// --- Streaming Verified Search (NDJSON /v1/search/stream) ---
async function executeSearch(query) {
  const node = activeNode();
  if (!node) {
    openModal();
    return;
  }

  const resultsList = $("results-list");
  resultsList.innerHTML = "";
  $("quickstart").classList.add("hidden");
  showStatus(`Assessing privacy locally & querying ${node.label}...`);

  const payload = {
    query,
    options: {
      mode: state.mode,
      limit: 10,
      provider: $("provider-select").value || null,
      publish_discoveries: $("chk-publish").checked,
    },
  };

  try {
    const resp = await fetch(`${node.url}/v1/search/stream`, {
      method: "POST",
      headers: authHeaders(node),
      body: JSON.stringify(payload),
    });

    if (resp.status === 401) {
      showStatus("Authentication required on this vineyardd instance. Click Passkey Sign-In.", true);
      return;
    }
    if (!resp.ok) {
      const errText = await resp.text();
      throw new Error(`HTTP ${resp.status}: ${errText}`);
    }

    const text = await resp.text();
    const lines = text.split("\n").filter((l) => l.trim().length > 0);
    let finalResponse = null;

    for (const line of lines) {
      const ev = JSON.parse(line);
      if (ev.event === "privacy_assessed") {
        const pLabel =
          ev.privacy_class === "public"
            ? "Privacy Gate: Public · DHT lookup enabled"
            : `Privacy Gate: ${ev.privacy_class} · DHT bypassed & publishing disabled`;
        showStatus(pLabel);
      } else if (ev.event === "result") {
        appendResultCard(ev.result);
      } else if (ev.event === "complete") {
        finalResponse = ev.response;
      }
    }

    if (finalResponse) {
      const parts = [
        `${finalResponse.results.length} Solid-verified result(s)`,
        `Privacy: ${finalResponse.privacy_class}`,
        finalResponse.used_dht ? `DHT candidates: ${finalResponse.dht_candidate_count}` : "DHT bypassed",
      ];
      if (finalResponse.used_provider) {
        parts.push(`Local provider: ${finalResponse.used_provider}`);
      }
      if (finalResponse.published_count > 0) {
        parts.push(`Seeded ${finalResponse.published_count} public doc(s) to DHT`);
      }
      showStatus(parts.join(" · "));

      if (finalResponse.results.length === 0) {
        resultsList.innerHTML = `<div class="result-card"><p class="result-excerpt">No verified results matched. Configure a local search provider (e.g. <code>TAVILY_API_KEY</code>, <code>BRAVE_API_KEY</code>, or <code>SEARXNG_URL</code>) on your <code>vineyardd</code> or bootstrap more DHT peers.</p></div>`;
      }
    }
  } catch (err) {
    showStatus(`Search failed: ${err.message}`, true);
  }
}

function appendResultCard(r) {
  const card = document.createElement("article");
  card.className = "result-card";

  const sourceBadge =
    r.discovered_via === "local_provider"
      ? `<span class="badge badge-neutral">Local provider: ${escapeHtml(r.provider_name || "configured")}</span>`
      : `<span class="badge badge-dht">Vineyard DHT (${escapeHtml(r.discovered_via)})</span>`;

  const verifyBadge = r.verified_live
    ? `<span class="badge badge-ok">Solid Verified${r.hash_matched ? " · Hash Match" : " · Updated"}</span>`
    : `<span class="badge badge-warn">Unverified</span>`;

  const seededBadge = r.published_to_dht
    ? `<span class="badge badge-dht">Seeded to DHT</span>`
    : "";

  const pct = (v) => `${Math.round((v || 0) * 100)}%`;

  card.innerHTML = `
    <div class="result-meta">
      ${sourceBadge}
      ${verifyBadge}
      ${seededBadge}
      ${r.attestation_count > 0 ? `<span class="badge badge-neutral">${r.attestation_count} attestation(s)</span>` : ""}
    </div>
    <a class="result-title" href="${escapeAttr(r.final_url || r.url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(r.title || r.url)}</a>
    <div class="result-url">${escapeHtml(r.final_url || r.url)}</div>
    <p class="result-excerpt">${escapeHtml(r.excerpt || "")}</p>
    <div class="score-row">
      <span>Score <strong>${pct(r.scores.composite)}</strong></span>
      <span>Relevance <strong>${pct(r.scores.relevance)}</strong></span>
      <span>Authenticity <strong>${pct(r.scores.authenticity)}</strong></span>
      <span>Freshness <strong>${pct(r.scores.freshness)}</strong></span>
      <span>Authority <strong>${pct(r.scores.authority)}</strong></span>
      <span>Spam <strong>${pct(r.scores.spam)}</strong></span>
      <span>Injection Risk <strong>${pct(r.scores.injection)}</strong></span>
    </div>
  `;
  $("results-list").appendChild(card);
}

// --- Modal & Nodes Management ---
function openModal() {
  renderNodesList();
  $("node-modal").classList.remove("hidden");
}

function closeModal() {
  $("node-modal").classList.add("hidden");
}

function renderNodesList() {
  const container = $("nodes-list");
  container.innerHTML = "";
  for (const node of state.nodes) {
    const isActive = node.id === state.activeNodeId;
    const hasSession = Boolean(getSessionToken(node.id));
    const el = document.createElement("div");
    el.className = `node-item${isActive ? " active" : ""}`;
    el.innerHTML = `
      <div class="node-item-info">
        <strong>${escapeHtml(node.label)} ${isActive ? "(Active)" : ""}</strong>
        <small>${escapeHtml(node.url)} · auth: ${escapeHtml(node.authMethod)}${hasSession ? " · session active" : ""}</small>
      </div>
      <div class="node-item-actions">
        ${!isActive ? `<button type="button" class="btn btn-sm btn-secondary" data-act="use">Use</button>` : ""}
        ${node.authMethod === "passkey" ? `<button type="button" class="btn btn-sm btn-primary" data-act="signin">Passkey Sign-In</button>` : ""}
        ${state.nodes.length > 1 ? `<button type="button" class="btn btn-sm btn-secondary" data-act="remove">Remove</button>` : ""}
      </div>
    `;
    el.querySelector('[data-act="use"]')?.addEventListener("click", async () => {
      state.activeNodeId = node.id;
      saveNodes();
      renderNodesList();
      await refreshActiveNodeStatus();
    });
    el.querySelector('[data-act="signin"]')?.addEventListener("click", async () => {
      state.activeNodeId = node.id;
      saveNodes();
      await signInWithPasskey(node);
    });
    el.querySelector('[data-act="remove"]')?.addEventListener("click", async () => {
      setSessionToken(node.id, "");
      state.nodes = state.nodes.filter((n) => n.id !== node.id);
      if (state.activeNodeId === node.id) {
        state.activeNodeId = state.nodes[0]?.id || null;
      }
      saveNodes();
      renderNodesList();
      await refreshActiveNodeStatus();
    });
    container.appendChild(el);
  }
}

function showStatus(msg, isError = false) {
  const bar = $("status-bar");
  bar.textContent = msg;
  bar.classList.remove("hidden");
  bar.classList.toggle("error", Boolean(isError));
}

function escapeHtml(s) {
  return String(s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function escapeAttr(s) {
  const clean = String(s || "");
  if (!clean.startsWith("http://") && !clean.startsWith("https://")) return "#";
  return escapeHtml(clean);
}

// --- Boot ---
async function init() {
  loadNodes();

  // Check optional hosted low-cost public gateway advertised by Solid host
  try {
    const cfgResp = await fetch("/config.json");
    if (cfgResp.ok) {
      const cfg = await cfgResp.json();
      if (cfg.public_gateway_url) {
        state.publicGatewayUrl = cfg.public_gateway_url;
        if (!state.nodes.some((n) => n.url === cfg.public_gateway_url)) {
          state.nodes.push({
            id: "public-gateway",
            label: "Vineyard Public DHT (Low-Cost)",
            url: cfg.public_gateway_url.replace(/\/+$/, ""),
            authMethod: "none",
          });
          saveNodes();
        }
      }
    }
  } catch {}

  // Wire UI handlers
  $("search-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const q = $("search-input").value.trim();
    if (q) executeSearch(q);
  });

  document.querySelectorAll(".seg").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".seg").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.mode = btn.dataset.mode;
    });
  });

  $("btn-open-nodes").addEventListener("click", openModal);
  $("btn-qs-link").addEventListener("click", openModal);
  $("btn-qs-passkey").addEventListener("click", () => {
    openModal();
    createPasskeyForVineyardd();
  });
  $("btn-close-modal").addEventListener("click", closeModal);
  $("node-modal").addEventListener("click", (e) => {
    if (e.target === $("node-modal")) closeModal();
  });

  $("btn-passkey-signin").addEventListener("click", () => signInWithPasskey());
  $("btn-create-passkey").addEventListener("click", createPasskeyForVineyardd);
  $("btn-copy-cmd").addEventListener("click", async () => {
    if (!state.lastPasskeyCommand) return;
    await navigator.clipboard.writeText(state.lastPasskeyCommand);
    $("btn-copy-cmd").textContent = "Copied ✓";
    setTimeout(() => ($("btn-copy-cmd").textContent = "Copy command"), 1600);
  });

  $("new-node-auth").addEventListener("change", () => {
    $("bearer-input-wrap").classList.toggle("hidden", $("new-node-auth").value !== "bearer");
  });

  $("add-node-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const label = $("new-node-label").value.trim();
    const url = $("new-node-url").value.trim().replace(/\/+$/, "");
    const authMethod = $("new-node-auth").value;
    const token = $("new-node-token").value.trim();
    const id = `node-${Date.now()}`;

    state.nodes.push({ id, label, url, authMethod });
    state.activeNodeId = id;
    if (authMethod === "bearer" && token) {
      setSessionToken(id, token);
    }
    saveNodes();
    $("add-node-form").reset();
    $("bearer-input-wrap").classList.add("hidden");
    renderNodesList();
    await refreshActiveNodeStatus();

    if (authMethod === "passkey") {
      await signInWithPasskey(activeNode());
    }
  });

  $("btn-theme").addEventListener("click", () => {
    const cur = document.documentElement.getAttribute("data-theme");
    const next = cur === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
  });

  await refreshActiveNodeStatus();
}

init();
