/**
 * vineyard.grexie.com — Passkey-Authenticated Decentralised Search Frontend
 *
 * - Default node: built-in low-cost Vineyard Public DHT (`window.location.origin`), always online.
 * - Passkey Sign-In / Registration runs natively against `vineyard.grexie.com` (`/v1/auth/*` on solid:db).
 * - Signed-in users sync their linked self-hosted `vineyardd` endpoints (`/v1/nodes`) and can
 *   authenticate directly to their own `vineyardd` using the exact same WebAuthn Passkey.
 * - Zero search queries or search history are ever stored on Grexie servers or in localStorage.
 */

const $ = (id) => document.getElementById(id);

const LOCAL_NODES_KEY = "vineyard_linked_nodes_v2";
const ACTIVE_NODE_KEY = "vineyard_active_node_v2";
const ACCOUNT_TOKEN_KEY = "vineyard_account_token_v1";
const NODE_SESSION_PREFIX = "vineyard_node_session_v1_";

const HOSTED_NODE_ID = "vineyard-public-dht";

const state = {
  user: null,
  nodes: [],
  activeNodeId: HOSTED_NODE_ID,
  mode: "auto",
  lastPasskeyCommand: "",
  ws: null,
  wsReady: false,
  pendingSearches: new Map(),
};

// --- Real-Time WebSocket Client (ZERO polling!) ---
function ensureClientWebSocket() {
  if (!state.user) return Promise.reject(new Error("Passkey sign-in required"));
  if (state.ws && state.ws.readyState === WebSocket.OPEN && state.wsReady) {
    return Promise.resolve(state.ws);
  }
  return new Promise((resolve, reject) => {
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${proto}//${window.location.host}/ws/client`);
    state.ws = ws;
    state.wsReady = false;
    let settled = false;

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        reject(new Error("WebSocket connection timed out"));
      }
    }, 8000);

    ws.onopen = () => {
      const tok = getAccountToken();
      if (tok) {
        ws.send(JSON.stringify({ type: "client_auth", token: tok }));
      }
    };

    ws.onmessage = (ev) => {
      let msg;
      try {
        msg = JSON.parse(ev.data);
      } catch {
        return;
      }
      if (msg.type === "client_ready") {
        state.wsReady = true;
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          resolve(ws);
        }
        return;
      }
      if (msg.type === "auth_required") {
        const tok = getAccountToken();
        if (tok) {
          ws.send(JSON.stringify({ type: "client_auth", token: tok }));
        } else if (!settled) {
          settled = true;
          clearTimeout(timer);
          reject(new Error("Passkey sign-in required"));
        }
        return;
      }
      if (msg.type === "auth_error") {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          reject(new Error(msg.error || "WebSocket auth failed"));
        }
        return;
      }
      if (msg.type === "search_result" || msg.type === "search_complete" || msg.type === "search_response") {
        const pending = state.pendingSearches.get(msg.req_id);
        if (!pending) return;
        if (msg.type === "search_result") {
          pending.onResult(msg.result);
        } else {
          state.pendingSearches.delete(msg.req_id);
          clearTimeout(pending.timeout);
          if (msg.ok === false) {
            pending.reject(new Error(msg.error || "Private node search failed"));
          } else {
            pending.resolve(msg);
          }
        }
      }
    };

    ws.onerror = () => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(new Error("WebSocket error"));
      }
    };

    ws.onclose = () => {
      state.wsReady = false;
      if (state.ws === ws) state.ws = null;
      for (const [id, p] of state.pendingSearches.entries()) {
        clearTimeout(p.timeout);
        p.reject(new Error("WebSocket disconnected"));
        state.pendingSearches.delete(id);
      }
    };
  });
}

function closeClientWebSocket() {
  if (state.ws) {
    try {
      state.ws.close();
    } catch {}
    state.ws = null;
    state.wsReady = false;
  }
}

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
  const padded =
    b64url.replace(/-/g, "+").replace(/_/g, "/") +
    "=".repeat((4 - (b64url.length % 4)) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function hostedNode() {
  return {
    id: HOSTED_NODE_ID,
    label: "Vineyard Public DHT",
    url: window.location.origin,
    authMethod: "hosted",
    builtin: true,
  };
}

function loadLocalNodes() {
  let extras = [];
  try {
    const raw = localStorage.getItem(LOCAL_NODES_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) extras = parsed;
    }
  } catch {}
  state.nodes = [hostedNode(), ...extras.filter((n) => n && n.id !== HOSTED_NODE_ID)];
  const savedActive = localStorage.getItem(ACTIVE_NODE_KEY);
  state.activeNodeId =
    state.nodes.find((n) => n.id === savedActive)?.id || HOSTED_NODE_ID;
}

function saveLocalNodes() {
  const extras = state.nodes.filter((n) => !n.builtin);
  localStorage.setItem(LOCAL_NODES_KEY, JSON.stringify(extras));
  localStorage.setItem(ACTIVE_NODE_KEY, state.activeNodeId || HOSTED_NODE_ID);
}

function activeNode() {
  return state.nodes.find((n) => n.id === state.activeNodeId) || state.nodes[0];
}

function getNodeToken(nodeId) {
  return sessionStorage.getItem(NODE_SESSION_PREFIX + nodeId) || "";
}

function setNodeToken(nodeId, token) {
  if (token) sessionStorage.setItem(NODE_SESSION_PREFIX + nodeId, token);
  else sessionStorage.removeItem(NODE_SESSION_PREFIX + nodeId);
}

function nodeHeaders(node) {
  const headers = { "content-type": "application/json" };
  if (!node.builtin) {
    const tok = getNodeToken(node.id);
    if (tok) headers["authorization"] = `Bearer ${tok}`;
  }
  return headers;
}

function getAccountToken() {
  try {
    return localStorage.getItem(ACCOUNT_TOKEN_KEY) || "";
  } catch {
    return "";
  }
}

function setAccountToken(token) {
  try {
    if (token) localStorage.setItem(ACCOUNT_TOKEN_KEY, token);
    else localStorage.removeItem(ACCOUNT_TOKEN_KEY);
  } catch {}
}

function accountHeaders(includeJson = false) {
  const h = {};
  if (includeJson) h["content-type"] = "application/json";
  const tok = getAccountToken();
  if (tok) h["authorization"] = `Bearer ${tok}`;
  return h;
}

// --- vineyard.grexie.com Passkey Account Auth (solid:db) ---
async function refreshAccountSession() {
  try {
    const resp = await fetch("/v1/auth/me", {
      credentials: "same-origin",
      headers: accountHeaders(false),
    });
    if (!resp.ok) return;
    const data = await resp.json();
    if (data.authenticated && data.user) {
      state.user = data.user;
    } else {
      state.user = null;
      setAccountToken("");
    }
    updateAccountUI();
    if (state.user) {
      await syncLinkedNodesFromAccount();
      ensureClientWebSocket().catch(() => {});
    }
  } catch {}
}

function updateAccountUI() {
  const btn = $("btn-passkey-account");
  const chip = $("chip-auth");
  const signedOut = $("auth-signed-out");
  const signedIn = $("auth-signed-in");

  if (state.user) {
    btn.textContent = `@${state.user.username} ✓`;
    chip.textContent = `Passkey: @${state.user.username}`;
    signedOut.classList.add("hidden");
    signedIn.classList.remove("hidden");
    $("signed-in-handle").textContent = `Signed in as @${state.user.username}`;

    if (state.user.credential_id && state.user.public_key_hex) {
      const cmd = `vineyardd --connect "${window.location.origin}" \\\n  --passkey "${state.user.credential_id}:${state.user.public_key_hex}"`;
      state.lastPasskeyCommand = cmd;
      $("passkey-cmd").textContent = cmd;
      $("account-passkey-cmd-wrap").classList.remove("hidden");
    } else {
      $("account-passkey-cmd-wrap").classList.add("hidden");
    }
  } else {
    btn.textContent = "Passkey Sign-In";
    chip.textContent = "Account: Guest (Passkey optional)";
    signedOut.classList.remove("hidden");
    signedIn.classList.add("hidden");
  }
}

async function registerVineyardPasskey(username) {
  if (!window.PublicKeyCredential || !navigator.credentials) {
    showStatus("WebAuthn Passkeys are not supported in this browser.", true);
    return;
  }
  try {
    showStatus(`Creating Passkey for @${username}...`);
    const startResp = await fetch("/v1/auth/register/start", {
      method: "POST",
      credentials: "same-origin",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ username }),
    });
    const opts = await startResp.json();
    if (!startResp.ok) throw new Error(opts.error || `HTTP ${startResp.status}`);

    const cred = await navigator.credentials.create({
      publicKey: {
        rp: opts.rp,
        user: {
          id: b64UrlToBytes(opts.user.id),
          name: opts.user.name,
          displayName: opts.user.displayName,
        },
        challenge: b64UrlToBytes(opts.challenge),
        pubKeyCredParams: opts.pubKeyCredParams,
        timeout: opts.timeout || 120000,
        attestation: "none",
        authenticatorSelection: opts.authenticatorSelection,
      },
    });
    if (!cred || !cred.response) throw new Error("Passkey creation cancelled");

    let publicKeyHex = null;
    try {
      const spki = cred.response.getPublicKey?.();
      const algNum = cred.response.getPublicKeyAlgorithm?.() ?? -7;
      if (spki) {
        const prefix = algNum === -8 ? "ed25519" : "es256";
        publicKeyHex = `${prefix}:${bytesToHex(spki)}`;
      }
    } catch {}

    const finishResp = await fetch("/v1/auth/register/finish", {
      method: "POST",
      credentials: "same-origin",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        challenge: opts.challenge,
        credential_id: bytesToB64Url(cred.rawId),
        client_data_b64: bytesToB64Url(cred.response.clientDataJSON),
        public_key_hex: publicKeyHex,
      }),
    });
    const fin = await finishResp.json();
    if (!finishResp.ok) throw new Error(fin.error || `HTTP ${finishResp.status}`);

    if (fin.token) setAccountToken(fin.token);
    state.user = fin.user;
    updateAccountUI();
    await syncLinkedNodesFromAccount();
    renderNodesList();
    showStatus(`Passkey account @${state.user.username} created and signed in!`);
  } catch (err) {
    showStatus(`Passkey registration failed: ${err.message}`, true);
  }
}

async function loginVineyardPasskey() {
  if (!window.PublicKeyCredential || !navigator.credentials) {
    showStatus("WebAuthn Passkeys are not supported in this browser.", true);
    return;
  }
  try {
    showStatus("Starting Passkey sign-in on vineyard.grexie.com...");
    const startResp = await fetch("/v1/auth/login/start", {
      method: "POST",
      credentials: "same-origin",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({}),
    });
    const opts = await startResp.json();
    if (!startResp.ok) throw new Error(opts.error || `HTTP ${startResp.status}`);

    const assertion = await navigator.credentials.get({
      publicKey: {
        challenge: b64UrlToBytes(opts.challenge),
        rpId: opts.rpId,
        timeout: opts.timeout || 120000,
        userVerification: opts.userVerification || "preferred",
      },
    });
    if (!assertion || !assertion.response) throw new Error("Passkey sign-in cancelled");

    const finishResp = await fetch("/v1/auth/login/finish", {
      method: "POST",
      credentials: "same-origin",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        challenge: opts.challenge,
        credential_id: bytesToB64Url(assertion.rawId),
        client_data_b64: bytesToB64Url(assertion.response.clientDataJSON),
        authenticator_data_b64: bytesToB64Url(assertion.response.authenticatorData),
      }),
    });
    const fin = await finishResp.json();
    if (!finishResp.ok) throw new Error(fin.error || `HTTP ${finishResp.status}`);

    if (fin.token) setAccountToken(fin.token);
    state.user = fin.user;
    updateAccountUI();
    await syncLinkedNodesFromAccount();
    ensureClientWebSocket().catch(() => {});
    renderNodesList();
    showStatus(`Signed in as @${state.user.username}.`);
  } catch (err) {
    showStatus(`Passkey sign-in failed: ${err.message}`, true);
  }
}

async function logoutVineyard() {
  await fetch("/v1/auth/logout", {
    method: "POST",
    credentials: "same-origin",
    headers: accountHeaders(false),
  });
  setAccountToken("");
  closeClientWebSocket();
  state.user = null;
  updateAccountUI();
  renderNodesList();
  showStatus("Signed out.");
}

async function syncLinkedNodesFromAccount() {
  try {
    const resp = await fetch("/v1/nodes", {
      credentials: "same-origin",
      headers: accountHeaders(false),
    });
    if (!resp.ok) return;
    const data = await resp.json();
    const remote = (data.nodes || []).map((n) => ({
      id: n.id,
      label: n.label,
      url: n.url,
      authMethod: n.auth_method || "passkey",
      kind: n.kind || "direct",
      online: Boolean(n.online),
      dhtStats: n.dht_stats || null,
      providers: n.providers || [],
      synced: true,
    }));
    const localOnly = state.nodes.filter(
      (n) => !n.builtin && !remote.some((r) => r.id === n.id || r.url === n.url)
    );
    state.nodes = [hostedNode(), ...remote, ...localOnly];
    // Auto-select an online outbound private node if user hasn't picked another custom node
    if (state.activeNodeId === HOSTED_NODE_ID) {
      const onlinePrivate = remote.find((r) => r.kind === "outbound" && r.online);
      if (onlinePrivate) {
        state.activeNodeId = onlinePrivate.id;
      }
    }
    saveLocalNodes();
    renderNodesList();
    await refreshActiveNodeStatus();
  } catch {}
}

// --- Direct Passkey Sign-In to a Linked Self-Hosted vineyardd Instance ---
async function authenticateSelfHostedNode(node) {
  if (!node || node.builtin) return;
  if (!window.PublicKeyCredential || !navigator.credentials) {
    showStatus("WebAuthn Passkeys are not supported in this browser.", true);
    return;
  }
  if (window.location.protocol === "https:" && node.url.startsWith("http://")) {
    showStatus(
      `Browser security blocks mixed-content HTTP requests from https://vineyard.grexie.com to ${node.url}. Expose your vineyardd over HTTPS (e.g. Tailscale Serve, Cloudflare Tunnel, or Caddy).`,
      true
    );
    return;
  }
  try {
    showStatus(`Requesting Passkey challenge from ${node.label}...`);
    const chResp = await fetch(`${node.url}/v1/auth/challenge`, { method: "POST" });
    if (!chResp.ok) throw new Error(`HTTP ${chResp.status}`);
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
        userVerification: "preferred",
        timeout: 60000,
      },
    });
    if (!assertion || !assertion.response) throw new Error("Cancelled");

    const verResp = await fetch(`${node.url}/v1/auth/verify`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        challenge_id: ch.challenge_id,
        credential_id: bytesToB64Url(assertion.rawId),
        authenticator_data_b64url: bytesToB64Url(assertion.response.authenticatorData),
        client_data_json_b64url: bytesToB64Url(assertion.response.clientDataJSON),
        signature_b64url: bytesToB64Url(assertion.response.signature),
      }),
    });
    const verData = await verResp.json();
    if (!verResp.ok) throw new Error(verData.error || `HTTP ${verResp.status}`);

    setNodeToken(node.id, verData.token);
    showStatus(`Passkey session active on ${node.label}.`);
    await refreshActiveNodeStatus();
    renderNodesList();
  } catch (err) {
    showStatus(`Could not authenticate to ${node.label}: ${err.message}`, true);
  }
}

// --- Active Node Health & Telemetry ---
async function refreshActiveNodeStatus() {
  const node = activeNode();
  const dot = $("active-node-dot");
  const label = $("active-node-label");

  label.textContent = node.label;
  $("chip-endpoint").textContent = node.builtin
    ? "Node: Vineyard Public DHT"
    : node.kind === "outbound"
      ? `Node: ${node.label} (Private Outbound Link)`
      : `Node: ${node.url}`;

  // Outbound-linked private node: telemetry comes from synced heartbeat via vineyard.grexie.com!
  if (node.kind === "outbound") {
    dot.className = node.online ? "dot ok" : "dot err";
    if (node.dhtStats) {
      $("chip-dht").textContent = `DHT: ${node.dhtStats.known_peers || 0} peer(s) · ${node.dhtStats.stored_documents || 0} docs`;
    } else {
      $("chip-dht").textContent = node.online ? "DHT: online" : "DHT: node offline";
    }
    const providers = node.providers || [];
    $("chip-providers").textContent =
      providers.length > 0
        ? `Local providers: ${providers.map((p) => p.name).join(", ")}`
        : "Providers: DHT-only";
    const sel = $("provider-select");
    const prev = sel.value;
    sel.innerHTML = `<option value="">Auto fallback</option>`;
    for (const p of providers) {
      const opt = document.createElement("option");
      opt.value = p.name;
      opt.textContent = p.name;
      sel.appendChild(opt);
    }
    sel.value = prev;
    return;
  }

  try {
    const healthResp = await fetch(`${node.url}/health`);
    if (!healthResp.ok) throw new Error(`HTTP ${healthResp.status}`);
    const health = await healthResp.json();

    const meResp = await fetch(`${node.url}/v1/auth/me`, {
      headers: nodeHeaders(node),
      credentials: node.builtin ? "same-origin" : "omit",
    });
    const me = meResp.ok ? await meResp.json() : { authenticated: !health.auth_required };

    if (!node.builtin && health.auth_required && !me.authenticated) {
      dot.className = "dot warn";
      $("chip-dht").textContent = "Node locked — Passkey unlock required";
      $("chip-providers").textContent = "Providers: locked";
      return;
    }

    dot.className = "dot ok";

    const [statsResp, provResp] = await Promise.all([
      fetch(`${node.url}/v1/dht/stats`, { headers: nodeHeaders(node) }),
      fetch(`${node.url}/v1/providers`, { headers: nodeHeaders(node) }),
    ]);

    if (statsResp.ok) {
      const s = await statsResp.json();
      $("chip-dht").textContent = `DHT: ${s.known_peers} peer(s) · ${s.stored_documents} docs`;
    }
    if (provResp.ok) {
      const providers = await provResp.json();
      $("chip-providers").textContent =
        providers.length > 0
          ? `Local providers: ${providers.map((p) => p.name).join(", ")}`
          : "Providers: DHT-only";
      const sel = $("provider-select");
      const prev = sel.value;
      sel.innerHTML = `<option value="">Auto fallback</option>`;
      for (const p of providers) {
        const opt = document.createElement("option");
        opt.value = p.name;
        opt.textContent = p.name;
        sel.appendChild(opt);
      }
      sel.value = prev;
    }
  } catch (err) {
    dot.className = "dot err";
    $("chip-dht").textContent = "Node unreachable";
    $("chip-providers").textContent = "Providers: —";
  }
}

// --- Streaming Verified Search ---
async function executeSearch(query) {
  const node = activeNode();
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
    // Outbound-linked private node: real-time streaming WebSocket (ZERO polling!)
    if (node.kind === "outbound") {
      showStatus(`Streaming search over WebSocket to private node ${node.label}...`);
      const ws = await ensureClientWebSocket();
      const reqId = `req_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
      let streamedCount = 0;

      const completion = await new Promise((resolve, reject) => {
        const timeout = setTimeout(() => {
          state.pendingSearches.delete(reqId);
          reject(new Error(`Timed out waiting for ${node.label} over WebSocket`));
        }, 30000);
        state.pendingSearches.set(reqId, {
          timeout,
          onResult: (result) => {
            streamedCount += 1;
            appendResultCard(result);
            showStatus(`Streaming Solid-verified results from ${node.label} (${streamedCount} received)...`);
          },
          resolve,
          reject,
        });
        ws.send(
          JSON.stringify({
            type: "search_request",
            req_id: reqId,
            node_id: node.id,
            query: payload.query,
            options: payload.options,
          })
        );
      });

      const finalResponse = completion.response || {};
      if (streamedCount === 0 && Array.isArray(finalResponse.results)) {
        for (const r of finalResponse.results) {
          appendResultCard(r);
          streamedCount += 1;
        }
      }
      if (completion.dht_stats) {
        node.dhtStats = completion.dht_stats;
        refreshActiveNodeStatus();
      }
      const parts = [
        `${streamedCount} Solid-verified result(s) from ${node.label}`,
        `Privacy: ${finalResponse.privacy_class || "public"}`,
        finalResponse.used_dht
          ? `DHT candidates: ${finalResponse.dht_candidate_count ?? 0}`
          : "DHT bypassed",
      ];
      if (finalResponse.used_provider) parts.push(`Local provider: ${finalResponse.used_provider}`);
      if (finalResponse.published_count > 0) {
        parts.push(`Seeded ${finalResponse.published_count} public doc(s) to DHT`);
      }
      showStatus(parts.join(" · "));
      if (streamedCount === 0) {
        resultsList.innerHTML = `<div class="result-card"><p class="result-excerpt">No verified results on ${escapeHtml(node.label)} yet. Configure a local provider (<code>TAVILY_API_KEY</code>, <code>BRAVE_API_KEY</code>, <code>EXA_API_KEY</code>, or <code>SEARXNG_URL</code>) on ${escapeHtml(node.label)} or bootstrap DHT peers.</p></div>`;
      }
      return;
    }

    const resp = await fetch(`${node.url}/v1/search/stream`, {
      method: "POST",
      headers: nodeHeaders(node),
      body: JSON.stringify(payload),
    });

    if (resp.status === 401) {
      showStatus(
        `${node.label} requires Passkey authentication. Open Linked Nodes to unlock it with your Passkey.`,
        true
      );
      openModal();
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
        showStatus(
          ev.privacy_class === "public"
            ? "Privacy Gate: Public · DHT lookup enabled"
            : `Privacy Gate: ${ev.privacy_class} · DHT bypassed & publishing disabled`
        );
      } else if (ev.event === "result") {
        appendResultCard(ev.result);
      } else if (ev.event === "complete") {
        finalResponse = ev.response;
      }
    }

    if (finalResponse) {
      const parts = [
        `${finalResponse.results.length} verified result(s)`,
        `Privacy: ${finalResponse.privacy_class}`,
        finalResponse.used_dht
          ? `DHT candidates: ${finalResponse.dht_candidate_count}`
          : "DHT bypassed",
      ];
      if (finalResponse.used_provider) parts.push(`Local provider: ${finalResponse.used_provider}`);
      if (finalResponse.published_count > 0) {
        parts.push(`Seeded ${finalResponse.published_count} public doc(s) to DHT`);
      }
      showStatus(parts.join(" · "));

      if (finalResponse.results.length === 0) {
        resultsList.innerHTML = `<div class="result-card"><p class="result-excerpt">No matching records on ${escapeHtml(node.label)} yet. Try searching for <code>vineyard</code>, <code>solid</code>, <code>pinot</code>, or <code>yacy</code> — or link your own self-hosted <code>vineyardd</code> with Tavily, Brave, Exa, or SearXNG to discover &amp; seed the wider web.</p></div>`;
      }
    }
  } catch (err) {
    showStatus(`Search failed on ${node.label}: ${err.message}`, true);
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
    ${r.body_text ? `<details class="body-preview"><summary>View verified page text (${r.body_text.length.toLocaleString()} chars)</summary><div class="body-preview-text">${escapeHtml(r.body_text)}</div></details>` : ""}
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

// --- Modal & Nodes List ---
function openModal() {
  updateAccountUI();
  renderNodesList();
  $("node-modal").classList.remove("hidden");
  if (state.user) {
    syncLinkedNodesFromAccount();
  }
}

function closeModal() {
  $("node-modal").classList.add("hidden");
}

function renderNodesList() {
  const container = $("nodes-list");
  container.innerHTML = "";
  for (const node of state.nodes) {
    const isActive = node.id === state.activeNodeId;
    const hasTok = !node.builtin && Boolean(getNodeToken(node.id));
    const el = document.createElement("div");
    el.className = `node-item${isActive ? " active" : ""}`;
    el.innerHTML = `
      <div class="node-item-info">
        <strong>${escapeHtml(node.label)} ${isActive ? "(Active)" : ""}</strong>
        <small>${node.builtin ? "Built-in low-cost DHT gateway" : node.kind === "outbound" ? `Private outbound link · ${node.online ? "Online ✓" : "Offline"}` : `${escapeHtml(node.url)} · auth: ${escapeHtml(node.authMethod)}${hasTok ? " · unlocked" : ""}${node.synced ? " · synced" : ""}`}</small>
      </div>
      <div class="node-item-actions">
        ${!isActive ? `<button type="button" class="btn btn-sm btn-secondary" data-act="use">Use</button>` : ""}
        ${!node.builtin && node.kind !== "outbound" && node.authMethod === "passkey" ? `<button type="button" class="btn btn-sm btn-primary" data-act="unlock">Unlock with Passkey</button>` : ""}
        ${!node.builtin ? `<button type="button" class="btn btn-sm btn-secondary" data-act="remove">Unlink</button>` : ""}
      </div>
    `;
    el.querySelector('[data-act="use"]')?.addEventListener("click", async () => {
      state.activeNodeId = node.id;
      saveLocalNodes();
      renderNodesList();
      await refreshActiveNodeStatus();
    });
    el.querySelector('[data-act="unlock"]')?.addEventListener("click", async () => {
      state.activeNodeId = node.id;
      saveLocalNodes();
      await authenticateSelfHostedNode(node);
    });
    el.querySelector('[data-act="remove"]')?.addEventListener("click", async () => {
      setNodeToken(node.id, "");
      if (state.user && node.synced) {
        await fetch(`/v1/nodes/${encodeURIComponent(node.id)}`, {
          method: "DELETE",
          credentials: "same-origin",
          headers: accountHeaders(false),
        });
      }
      state.nodes = state.nodes.filter((n) => n.id !== node.id);
      if (state.activeNodeId === node.id) state.activeNodeId = HOSTED_NODE_ID;
      saveLocalNodes();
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
  loadLocalNodes();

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
  $("btn-passkey-account").addEventListener("click", openModal);
  $("btn-qs-passkey").addEventListener("click", openModal);
  $("btn-qs-link").addEventListener("click", openModal);
  $("btn-close-modal").addEventListener("click", closeModal);
  $("node-modal").addEventListener("click", (e) => {
    if (e.target === $("node-modal")) closeModal();
  });

  $("btn-modal-login").addEventListener("click", loginVineyardPasskey);
  $("btn-logout").addEventListener("click", logoutVineyard);

  $("register-passkey-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const handle = $("reg-username").value.trim();
    if (handle) await registerVineyardPasskey(handle);
  });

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

    let nodeObj = { id: `node_${Date.now()}`, label, url, authMethod, synced: false };

    // Sync linked self-hosted node to Passkey account if signed in
    if (state.user) {
      try {
        const resp = await fetch("/v1/nodes", {
          method: "POST",
          credentials: "same-origin",
          headers: accountHeaders(true),
          body: JSON.stringify({ label, url, auth_method: authMethod }),
        });
        if (resp.ok) {
          const d = await resp.json();
          if (d.node) {
            nodeObj = {
              id: d.node.id,
              label: d.node.label,
              url: d.node.url,
              authMethod: d.node.auth_method,
              synced: true,
            };
          }
        }
      } catch {}
    }

    state.nodes.push(nodeObj);
    state.activeNodeId = nodeObj.id;
    if (authMethod === "bearer" && token) setNodeToken(nodeObj.id, token);
    saveLocalNodes();
    $("add-node-form").reset();
    $("bearer-input-wrap").classList.add("hidden");
    renderNodesList();
    await refreshActiveNodeStatus();

    if (authMethod === "passkey") {
      await authenticateSelfHostedNode(nodeObj);
    }
  });

  $("btn-theme").addEventListener("click", () => {
    const cur = document.documentElement.getAttribute("data-theme");
    const next = cur === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
  });

  await refreshAccountSession();
  await refreshActiveNodeStatus();
}

init();
