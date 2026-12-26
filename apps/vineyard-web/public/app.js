/**
 * vineyard.grexie.com — Clean Consumer Search Engine Frontend
 *
 * - Real-time WebSocket relay (`wss://vineyard.grexie.com/ws/client`) to private `vineyardd` nodes.
 * - Passkey accounts synced via `solid:db` (zero search history stored).
 * - Dedicated revocable browser search tokens (`/auth/<token>/search?q=%s` -> 302 `/search?q=...`).
 * - Passkey-gated MCP token management (`/mcp`) + DHT-cached favicons + domain crawl.
 */

const $ = (id) => document.getElementById(id);

const LOCAL_NODES_KEY = "vineyard_linked_nodes_v2";
const ACTIVE_NODE_KEY = "vineyard_active_node_v2";
const ACCOUNT_TOKEN_KEY = "vineyard_account_token_v1";
const NODE_SESSION_PREFIX = "vineyard_node_session_v1_";
const HOSTED_NODE_ID = "vineyard-public-dht";

const state = {
  user: null,
  searchOnlySession: false,
  searchWsToken: "",
  nodes: [],
  activeNodeId: HOSTED_NODE_ID,
  mode: "auto",
  lastPasskeyCommand: "",
  lastPersonalSearchUrl: "",
  lastMcpConfigJson: "",
  ws: null,
  wsReady: false,
  wsConnecting: null,
  pendingSearches: new Map(),
};

// --- Helpers ---
function bytesToHex(buf) {
  return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");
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

function hostedNode() {
  return {
    id: HOSTED_NODE_ID,
    label: "Vineyard",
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
  const extras = state.nodes.filter((n) => !n.builtin && !n.ephemeralSearchNode);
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

function looksLikeDomainOrUrl(input) {
  const q = String(input || "").trim();
  if (!q || /\s/.test(q) || q.includes("@")) return false;
  if (/^https?:\/\//i.test(q)) return true;
  const host = q.split(/[/?#]/)[0];
  if (!host.includes(".") || host.includes(":")) return false;
  const labels = host.split(".");
  if (labels.length < 2) return false;
  const tld = labels[labels.length - 1].toLowerCase();
  if (!/^[a-z]{2,24}$/.test(tld)) return false;
  const nonDomains = new Set([
    "txt", "json", "toml", "yaml", "yml", "lock", "css", "js", "ts", "tsx", "jsx",
    "html", "htm", "png", "jpg", "jpeg", "svg", "gif", "webp", "ico", "pdf", "wasm",
    "solid", "xml", "csv", "sql", "env", "log", "zip", "tar", "gz",
  ]);
  return !nonDomains.has(tld);
}

// --- Real-Time WebSocket Client (ZERO polling!) ---
function activeWsAuthToken() {
  return getAccountToken() || state.searchWsToken || "";
}

function ensureClientWebSocket() {
  if (!state.user && !state.searchOnlySession) {
    return Promise.reject(new Error("Passkey sign-in required"));
  }
  if (state.ws && state.ws.readyState === WebSocket.OPEN && state.wsReady) {
    return Promise.resolve(state.ws);
  }
  if (state.wsConnecting) {
    return state.wsConnecting;
  }
  state.wsConnecting = new Promise((resolve, reject) => {
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${proto}//${window.location.host}/ws/client`);
    state.ws = ws;
    state.wsReady = false;
    let settled = false;

    const finishResolve = (val) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        state.wsConnecting = null;
        resolve(val);
      }
    };
    const finishReject = (err) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        state.wsConnecting = null;
        reject(err);
      }
    };

    const timer = setTimeout(() => {
      finishReject(new Error("WebSocket connection timed out"));
    }, 8000);

    ws.onopen = () => {
      const tok = activeWsAuthToken();
      if (tok) ws.send(JSON.stringify({ type: "client_auth", token: tok }));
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
        finishResolve(ws);
        return;
      }
      if (msg.type === "auth_required") {
        const tok = activeWsAuthToken();
        if (tok) ws.send(JSON.stringify({ type: "client_auth", token: tok }));
        else finishReject(new Error("Passkey sign-in required"));
        return;
      }
      if (msg.type === "auth_error") {
        finishReject(new Error(msg.error || "WebSocket auth failed"));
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
          if (msg.ok === false) pending.reject(new Error(msg.error || "Search failed"));
          else pending.resolve(msg);
        }
      }
    };

    ws.onerror = () => {
      finishReject(new Error("WebSocket error"));
    };

    ws.onclose = () => {
      state.wsReady = false;
      if (state.ws === ws) state.ws = null;
      state.wsConnecting = null;
      for (const [id, p] of state.pendingSearches.entries()) {
        clearTimeout(p.timeout);
        p.reject(new Error("WebSocket disconnected"));
        state.pendingSearches.delete(id);
      }
    };
  });
  return state.wsConnecting;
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

// --- Passkey Account & Search-Only Session ---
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
      state.searchOnlySession = false;
      state.searchWsToken = "";
    } else if (data.search_only && Array.isArray(data.search_nodes)) {
      state.user = null;
      state.searchOnlySession = true;
      state.searchWsToken = data.search_ws_token || "";
      const remote = data.search_nodes.map((n) => ({
        id: n.id,
        label: n.label,
        url: "",
        authMethod: "passkey",
        kind: "outbound",
        online: Boolean(n.online),
        providers: n.providers || [],
        ephemeralSearchNode: true,
      }));
      state.nodes = [hostedNode(), ...remote];
      const onlineNode = remote.find((r) => r.online);
      if (onlineNode) state.activeNodeId = onlineNode.id;
    } else {
      state.user = null;
      state.searchOnlySession = false;
      state.searchWsToken = "";
      setAccountToken("");
    }
    updateAccountUI();
    if (state.user) {
      await syncLinkedNodesFromAccount();
      ensureClientWebSocket().catch(() => {});
    } else if (state.searchOnlySession) {
      ensureClientWebSocket().catch(() => {});
    }
  } catch {}
}

function updateAccountUI() {
  const btn = $("btn-passkey-account");
  const signedOut = $("auth-signed-out");
  const signedIn = $("auth-signed-in");

  if (state.user) {
    btn.textContent = state.user.username;
    signedOut.classList.add("hidden");
    signedIn.classList.remove("hidden");
    $("signed-in-handle").textContent = `Signed in as ${state.user.username}`;

    if (state.user.credential_id && state.user.public_key_hex) {
      const cmd = `vineyardd --connect "${window.location.origin}" \\\n  --passkey "${state.user.credential_id}:${state.user.public_key_hex}"`;
      state.lastPasskeyCommand = cmd;
      $("passkey-cmd").textContent = cmd;
      $("account-passkey-cmd-wrap").classList.remove("hidden");
    } else {
      $("account-passkey-cmd-wrap").classList.add("hidden");
    }
  } else {
    btn.textContent = state.searchOnlySession ? "Search token" : "Sign in";
    signedOut.classList.remove("hidden");
    signedIn.classList.add("hidden");
  }

  $("personal-url-signed-out")?.classList.toggle("hidden", Boolean(state.user));
  $("personal-url-signed-in")?.classList.toggle("hidden", !state.user);
  $("mcp-signed-out")?.classList.toggle("hidden", Boolean(state.user));
  $("mcp-signed-in")?.classList.toggle("hidden", !state.user);
}

async function registerVineyardPasskey(username) {
  if (!window.PublicKeyCredential || !navigator.credentials) {
    showStatus("WebAuthn Passkeys are not supported in this browser.", true);
    return;
  }
  try {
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
    if (!cred || !cred.response) throw new Error("Cancelled");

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
    await loadMcpTokens();
    await loadSearchTokens();
    ensureClientWebSocket().catch(() => {});
    renderNodesList();
  } catch (err) {
    showStatus(`Passkey creation failed: ${err.message}`, true);
  }
}

async function loginVineyardPasskey() {
  if (!window.PublicKeyCredential || !navigator.credentials) {
    showStatus("WebAuthn Passkeys are not supported in this browser.", true);
    return;
  }
  try {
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
    if (!assertion || !assertion.response) throw new Error("Cancelled");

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
    state.searchOnlySession = false;
    updateAccountUI();
    await syncLinkedNodesFromAccount();
    await loadMcpTokens();
    await loadSearchTokens();
    ensureClientWebSocket().catch(() => {});
    renderNodesList();
  } catch (err) {
    showStatus(`Sign-in failed: ${err.message}`, true);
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
  state.searchOnlySession = false;
  state.searchWsToken = "";
  state.activeNodeId = HOSTED_NODE_ID;
  saveLocalNodes();
  updateAccountUI();
  renderNodesList();
  await refreshActiveNodeStatus();
}

// --- Dedicated Revocable Search Access Tokens ---
async function loadSearchTokens() {
  const listEl = $("search-tokens-list");
  if (!state.user || !listEl) return;
  try {
    const resp = await fetch("/v1/search-tokens", {
      credentials: "same-origin",
      headers: accountHeaders(false),
    });
    if (!resp.ok) return;
    const data = await resp.json();
    renderTokenList(listEl, data.tokens || [], async (tokenId) => {
      await fetch(`/v1/search-tokens/${encodeURIComponent(tokenId)}`, {
        method: "DELETE",
        credentials: "same-origin",
        headers: accountHeaders(false),
      });
      await loadSearchTokens();
    }, (t) => `Search-only · cap ${t.max_daily_queries || 500}/day`);
  } catch {}
}

// --- Passkey-Gated MCP Tokens ---
async function loadMcpTokens() {
  const listEl = $("mcp-tokens-list");
  if (!state.user || !listEl) return;
  try {
    const resp = await fetch("/v1/mcp/tokens", {
      credentials: "same-origin",
      headers: accountHeaders(false),
    });
    if (!resp.ok) return;
    const data = await resp.json();
    renderTokenList(listEl, data.tokens || [], async (tokenId) => {
      await fetch(`/v1/mcp/tokens/${encodeURIComponent(tokenId)}`, {
        method: "DELETE",
        credentials: "same-origin",
        headers: accountHeaders(false),
      });
      await loadMcpTokens();
    }, () => `MCP Bearer · /mcp`);
  } catch {}
}

function renderTokenList(container, tokens, onRevoke, subtitleFn) {
  container.innerHTML = "";
  for (const t of tokens) {
    const row = document.createElement("div");
    row.className = "token-item";
    const created = t.created_ms ? new Date(t.created_ms).toLocaleDateString() : "";
    row.innerHTML = `
      <div>
        <strong>${escapeHtml(t.label)}</strong>
        <small>${escapeHtml(subtitleFn(t))}${created ? ` · created ${escapeHtml(created)}` : ""}</small>
      </div>
      <button type="button" class="btn btn-sm btn-secondary" data-revoke="1">Revoke</button>
    `;
    row.querySelector('[data-revoke="1"]')?.addEventListener("click", () => onRevoke(t.token_id));
    container.appendChild(row);
  }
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
      (n) => !n.builtin && !n.ephemeralSearchNode && !remote.some((r) => r.id === n.id || r.url === n.url)
    );
    state.nodes = [hostedNode(), ...remote, ...localOnly];
    if (state.activeNodeId === HOSTED_NODE_ID) {
      const onlinePrivate = remote.find((r) => r.kind === "outbound" && r.online);
      if (onlinePrivate) state.activeNodeId = onlinePrivate.id;
    }
    saveLocalNodes();
    renderNodesList();
    await refreshActiveNodeStatus();
  } catch {}
}

async function authenticateSelfHostedNode(node) {
  if (!node || node.builtin || node.kind === "outbound") return;
  try {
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
    await refreshActiveNodeStatus();
    renderNodesList();
  } catch (err) {
    showStatus(`Could not unlock ${node.label}: ${err.message}`, true);
  }
}

function populateProviders(providers) {
  const sel = $("provider-select");
  const prev = sel.value;
  sel.innerHTML = `<option value="">Default (Vineyard + local)</option>`;
  for (const p of providers || []) {
    const opt = document.createElement("option");
    opt.value = p.name;
    opt.textContent = p.name;
    sel.appendChild(opt);
  }
  sel.value = prev;
}

async function refreshActiveNodeStatus() {
  const node = activeNode();
  const dot = $("active-node-dot");
  const label = $("active-node-label");
  label.textContent = node.label;

  if (node.kind === "outbound") {
    dot.className = node.online ? "dot ok" : "dot err";
    populateProviders(node.providers || []);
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
      return;
    }
    dot.className = "dot ok";
    const provResp = await fetch(`${node.url}/v1/providers`, { headers: nodeHeaders(node) });
    if (provResp.ok) populateProviders(await provResp.json());
  } catch {
    dot.className = "dot err";
  }
}

// --- Search & Domain Crawl Execution ---
function enterResultsMode(query) {
  document.body.classList.remove("mode-home");
  document.body.classList.add("mode-results");
  $("search-input").value = query;
  $("header-search-input").value = query;
  document.title = `${query} — Vineyard`;
  try {
    const cleanUrl = `/search?q=${encodeURIComponent(query)}`;
    if (window.location.pathname + window.location.search !== cleanUrl) {
      window.history.replaceState(null, "", cleanUrl);
    }
  } catch {}
}

function enterHomeMode() {
  document.body.classList.remove("mode-results");
  document.body.classList.add("mode-home");
  $("search-input").value = "";
  $("header-search-input").value = "";
  $("results-list").innerHTML = "";
  $("status-bar").classList.add("hidden");
  document.title = "Vineyard";
  try {
    if (window.location.pathname !== "/" || window.location.search) {
      window.history.replaceState(null, "", "/");
    }
  } catch {}
  $("search-input").focus();
}

async function executeSearch(query) {
  enterResultsMode(query);
  const node = activeNode();
  const resultsList = $("results-list");
  resultsList.innerHTML = "";
  const startedMs = performance.now();
  const isDomainCrawl = state.mode !== "dht_only" && looksLikeDomainOrUrl(query);

  showStatus(
    isDomainCrawl && !node.builtin
      ? `Crawling ${query} via ${node.label} and indexing pages into the DHT…`
      : `Searching via ${node.label}…`
  );

  const payload = {
    query,
    options: {
      mode: state.mode,
      limit: isDomainCrawl ? 12 : 10,
      provider: $("provider-select").value || null,
      publish_discoveries: $("chk-publish").checked,
    },
  };

  try {
    if (node.kind === "outbound") {
      const ws = await ensureClientWebSocket();
      const reqId = `req_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
      let streamedCount = 0;
      const streamedByUrl = new Map();

      const completion = await new Promise((resolve, reject) => {
        const timeout = setTimeout(() => {
          state.pendingSearches.delete(reqId);
          reject(new Error(`${node.label} did not respond in time`));
        }, 45000);
        state.pendingSearches.set(reqId, {
          timeout,
          onResult: (result) => {
            streamedCount += 1;
            const key = result.final_url || result.url;
            if (key) streamedByUrl.set(key, result);
            appendResultItem(result);
            showStatus(
              isDomainCrawl
                ? `Crawled & indexed ${streamedCount} page${streamedCount === 1 ? "" : "s"} from ${query}…`
                : `Found ${streamedCount} verified result${streamedCount === 1 ? "" : "s"}…`
            );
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
      // Reconcile against either full results (if returned) or authoritative `ordered_urls`
      // from `search_complete` so zero results are missing and ordering is strictly by score.
      if (Array.isArray(finalResponse.results) && finalResponse.results.length > 0) {
        resultsList.innerHTML = "";
        streamedCount = 0;
        for (const r of finalResponse.results) {
          appendResultItem(r);
          streamedCount += 1;
        }
      } else if (Array.isArray(completion.ordered_urls) && completion.ordered_urls.length > 0 && streamedByUrl.size > 0) {
        const ordered = [];
        for (const u of completion.ordered_urls) {
          const item = streamedByUrl.get(u);
          if (item) {
            ordered.push(item);
            streamedByUrl.delete(u);
          }
        }
        for (const leftover of streamedByUrl.values()) ordered.push(leftover);
        resultsList.innerHTML = "";
        streamedCount = 0;
        for (const r of ordered) {
          appendResultItem(r);
          streamedCount += 1;
        }
      }
      if (completion.vineyard_stats || completion.dht_stats) {
        node.dhtStats = completion.vineyard_stats || completion.dht_stats;
      }
      const secs = ((performance.now() - startedMs) / 1000).toFixed(2);
      if (finalResponse.used_provider === "direct-crawl") {
        const pub = finalResponse.published_count ?? streamedCount;
        showStatus(
          `Crawled ${streamedCount} verified page${streamedCount === 1 ? "" : "s"} (${secs}s) · ${pub} indexed in Vineyard via ${node.label}`
        );
      } else {
        const via = finalResponse.used_provider
          ? `${node.label} + ${finalResponse.used_provider}`
          : node.label;
        showStatus(
          `${streamedCount} verified result${streamedCount === 1 ? "" : "s"} (${secs}s) · via ${via}`
        );
      }
      if (streamedCount === 0) {
        resultsList.innerHTML = `<div class="empty-state">No results found for <strong>${escapeHtml(query)}</strong>.</div>`;
      }
      return;
    }

    const resp = await fetch(`${node.url}/v1/search/stream`, {
      method: "POST",
      headers: nodeHeaders(node),
      body: JSON.stringify(payload),
    });
    if (resp.status === 401) {
      showStatus(`${node.label} requires Passkey authentication.`, true);
      openModal();
      return;
    }
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);

    const text = await resp.text();
    const lines = text.split("\n").filter((l) => l.trim().length > 0);
    let count = 0;
    for (const line of lines) {
      const ev = JSON.parse(line);
      if (ev.event === "result") {
        count += 1;
        appendResultItem(ev.result);
      }
    }
    const secs = ((performance.now() - startedMs) / 1000).toFixed(2);
    showStatus(`${count} verified result${count === 1 ? "" : "s"} (${secs}s) · via ${node.label}`);
    if (count === 0) {
      const crawlHint = isDomainCrawl
        ? ` Connect your private <code>vineyardd</code> node in settings to crawl <strong>${escapeHtml(query)}</strong> live and add its pages to Vineyard.`
        : ` Connect your private <code>vineyardd</code> node in settings to search the wider web.`;
      resultsList.innerHTML = `<div class="empty-state">No results found for <strong>${escapeHtml(query)}</strong> on ${escapeHtml(node.label)}.${crawlHint}</div>`;
    }
  } catch (err) {
    showStatus(`Search failed: ${err.message}`, true);
  }
}

function parseDisplayUrl(rawUrl) {
  try {
    const u = new URL(rawUrl);
    const host = u.hostname.replace(/^www\./, "");
    const path = u.pathname === "/" ? "" : u.pathname.replace(/\/$/, "").replace(/\//g, " › ");
    return { host, path, letter: host[0] || "W" };
  } catch {
    return { host: rawUrl, path: "", letter: "W" };
  }
}

function formatSourceLabel(r) {
  const raw = (r.provider_name || r.discovered_via || "vineyard").toLowerCase();
  if (raw === "dht_keyword" || raw === "dht_semantic" || raw === "dht" || raw === "vineyard" || raw === "direct-crawl") {
    return "Vineyard";
  }
  const pretty = {
    wikipedia: "Wikipedia",
    brave: "Brave",
    tavily: "Tavily",
    exa: "Exa",
    searxng: "SearXNG",
    yacy: "YaCy",
    commoncrawl: "Common Crawl",
  };
  return pretty[raw] || r.provider_name || "Vineyard";
}

function appendResultItem(r) {
  const el = document.createElement("article");
  el.className = "result-item";
  const href = r.final_url || r.url;
  const site = parseDisplayUrl(href);
  const pct = (v) => `${Math.round((v || 0) * 100)}%`;
  const sourceLabel = formatSourceLabel(r);

  const hasFavicon = typeof r.favicon_data_uri === "string" && r.favicon_data_uri.startsWith("data:image/");
  const iconHtml = hasFavicon
    ? `<img class="site-favicon" src="${escapeHtml(r.favicon_data_uri)}" width="20" height="20" alt="" /><span class="site-monogram hidden">${escapeHtml(site.letter)}</span>`
    : `<span class="site-monogram">${escapeHtml(site.letter)}</span>`;

  el.innerHTML = `
    <div class="result-site">
      ${iconHtml}
      <span class="site-domain">${escapeHtml(site.host)}</span>
      ${site.path ? `<span class="site-path">${escapeHtml(site.path)}</span>` : ""}
    </div>
    <a class="result-title" href="${escapeAttr(href)}" target="_blank" rel="noopener noreferrer">${escapeHtml(r.title || href)}</a>
    <p class="result-excerpt">${escapeHtml(r.excerpt || "")}</p>
    <div class="result-footer">
      ${r.verified_live ? `<span class="verified-mark">✓ Verified</span>` : ""}
      ${(r.published_to_vineyard ?? r.published_to_dht) ? `<span class="verified-mark">· Indexed in Vineyard</span>` : ""}
      ${r.body_text ? `<details class="inline-details"><summary>Page text</summary><div class="body-preview-text">${escapeHtml(r.body_text)}</div></details>` : ""}
      <details class="inline-details">
        <summary>Trust details</summary>
        <div class="trust-breakdown">
          <span>Source <strong>${escapeHtml(sourceLabel)}</strong></span>
          <span>Relevance <strong>${pct(r.scores?.relevance)}</strong></span>
          <span>Authenticity <strong>${pct(r.scores?.authenticity)}</strong></span>
          <span>Freshness <strong>${pct(r.scores?.freshness)}</strong></span>
          <span>Spam <strong>${pct(r.scores?.spam)}</strong></span>
          <span>Injection <strong>${pct(r.scores?.injection)}</strong></span>
          ${(r.published_to_vineyard ?? r.published_to_dht) ? `<span><strong>Indexed in Vineyard</strong></span>` : ""}
        </div>
      </details>
    </div>
  `;

  // Graceful fallback to monogram if a cached favicon fails to decode (zero inline handlers for strict CSP)
  const img = el.querySelector("img.site-favicon");
  if (img) {
    img.addEventListener("error", () => {
      img.classList.add("hidden");
      img.nextElementSibling?.classList.remove("hidden");
    });
  }

  $("results-list").appendChild(el);
}

// --- Install Browser Modal (Chrome / Safari) ---
function selectBrowserTab(browser) {
  document.querySelectorAll(".browser-tab").forEach((b) => {
    b.classList.toggle("active", b.dataset.browser === browser);
  });
  $("steps-chrome").classList.toggle("hidden", browser !== "chrome");
  $("steps-safari").classList.toggle("hidden", browser !== "safari");
  $("install-modal-title").textContent =
    browser === "safari" ? "Add Vineyard to Safari" : "Add Vineyard to Chrome";
}

function openInstallModal(browser = "chrome") {
  $("public-search-url").textContent = `${window.location.origin}/search?q=%s`;
  updateAccountUI();
  selectBrowserTab(browser);
  $("install-modal").classList.remove("hidden");
  if (state.user) loadSearchTokens();
}

function closeInstallModal() {
  $("install-modal").classList.add("hidden");
}

// --- Settings & Nodes Modal ---
function selectSettingsTab(tabName = "general") {
  document.querySelectorAll(".settings-tab").forEach((b) => {
    b.classList.toggle("active", b.dataset.tab === tabName);
  });
  ["general", "node", "mcp"].forEach((t) => {
    $(`tab-${t}`)?.classList.toggle("hidden", t !== tabName);
  });
}

function openModal(tabName = "general") {
  updateAccountUI();
  renderNodesList();
  selectSettingsTab(tabName);
  if ($("mcp-endpoint-url")) {
    $("mcp-endpoint-url").textContent = `${window.location.origin}/mcp`;
  }
  $("node-modal").classList.remove("hidden");
  if (state.user) {
    syncLinkedNodesFromAccount();
    loadMcpTokens();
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
    const provNames = (node.providers || []).map((p) => p.name).join(", ");
    const docCount = node.dhtStats?.stored_documents;
    let sub = "Built-in public DHT";
    if (!node.builtin && node.kind === "outbound") {
      const parts = [node.online ? "Online" : "Offline"];
      if (typeof docCount === "number") parts.push(`${docCount} DHT docs`);
      if (provNames) parts.push(`providers: ${provNames}`);
      sub = parts.join(" · ");
    } else if (!node.builtin) {
      sub = node.url;
    }

    const el = document.createElement("div");
    el.className = `node-item${isActive ? " active" : ""}`;
    el.innerHTML = `
      <div class="node-item-info">
        <strong>${escapeHtml(node.label)}</strong>
        <small>${escapeHtml(sub)}</small>
      </div>
      <div class="node-item-actions">
        ${isActive ? `<span class="active-check">Active</span>` : `<button type="button" class="btn btn-sm btn-secondary" data-act="use">Use</button>`}
        ${!node.builtin && node.kind !== "outbound" && node.authMethod === "passkey" ? `<button type="button" class="btn btn-sm btn-primary" data-act="unlock">Unlock</button>` : ""}
        ${!node.builtin && !node.ephemeralSearchNode ? `<button type="button" class="btn btn-sm btn-secondary" data-act="remove">Remove</button>` : ""}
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

async function copyTextWithFeedback(text, btn, idleLabel = "Copy") {
  try {
    await navigator.clipboard.writeText(text);
    btn.textContent = "Copied ✓";
    setTimeout(() => (btn.textContent = idleLabel), 1600);
  } catch {}
}

// --- Boot ---
async function init() {
  loadLocalNodes();

  $("search-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const q = $("search-input").value.trim();
    if (q) executeSearch(q);
  });

  $("header-search-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const q = $("header-search-input").value.trim();
    if (q) executeSearch(q);
  });

  $("btn-home").addEventListener("click", (e) => {
    e.preventDefault();
    enterHomeMode();
  });

  // Header single Install dropdown menu
  const closeInstallMenu = () => {
    $("install-menu")?.classList.add("hidden");
    $("btn-install-menu")?.setAttribute("aria-expanded", "false");
  };
  $("btn-install-menu")?.addEventListener("click", (e) => {
    e.stopPropagation();
    const menu = $("install-menu");
    const opening = menu.classList.contains("hidden");
    menu.classList.toggle("hidden", !opening);
    $("btn-install-menu").setAttribute("aria-expanded", String(opening));
  });
  document.addEventListener("click", (e) => {
    if (!e.target.closest("#install-dropdown")) closeInstallMenu();
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") closeInstallMenu();
  });

  $("btn-install-chrome").addEventListener("click", () => {
    closeInstallMenu();
    openInstallModal("chrome");
  });
  $("btn-install-safari").addEventListener("click", () => {
    closeInstallMenu();
    openInstallModal("safari");
  });
  $("btn-install-node")?.addEventListener("click", () => {
    closeInstallMenu();
    openModal("node");
  });

  // Settings modal tabs & compact node installer switcher
  document.querySelectorAll(".settings-tab").forEach((tab) => {
    tab.addEventListener("click", () => selectSettingsTab(tab.dataset.tab));
  });

  const nodeInstallCmds = () => ({
    brew: "brew install grexie/tap/vineyardd",
    sh: `curl -fsSL ${window.location.origin}/install.sh | sh`,
    ps1: `irm ${window.location.origin}/install.ps1 | iex`,
  });
  let selectedInstallKind = "brew";
  document.querySelectorAll(".mini-tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      selectedInstallKind = btn.dataset.install || "brew";
      document.querySelectorAll(".mini-tab").forEach((b) => {
        b.classList.toggle("active", b === btn);
      });
      const pre = $("node-install-pre");
      if (pre) pre.textContent = nodeInstallCmds()[selectedInstallKind];
    });
  });
  $("btn-copy-node-install")?.addEventListener("click", () => {
    copyTextWithFeedback(nodeInstallCmds()[selectedInstallKind], $("btn-copy-node-install"));
  });
  $("btn-copy-mcp-url")?.addEventListener("click", () => {
    copyTextWithFeedback(`${window.location.origin}/mcp`, $("btn-copy-mcp-url"));
  });
  $("btn-mcp-signin")?.addEventListener("click", async () => {
    await loginVineyardPasskey();
  });
  $("btn-close-install").addEventListener("click", closeInstallModal);
  $("install-modal").addEventListener("click", (e) => {
    if (e.target === $("install-modal")) closeInstallModal();
  });
  document.querySelectorAll(".browser-tab").forEach((tab) => {
    tab.addEventListener("click", () => selectBrowserTab(tab.dataset.browser));
  });
  $("btn-copy-public-url").addEventListener("click", () => {
    copyTextWithFeedback(`${window.location.origin}/search?q=%s`, $("btn-copy-public-url"));
  });
  $("btn-copy-chrome-settings").addEventListener("click", () => {
    copyTextWithFeedback("chrome://settings/searchEngines", $("btn-copy-chrome-settings"));
  });
  $("btn-copy-personal-url").addEventListener("click", () => {
    if (state.lastPersonalSearchUrl) {
      copyTextWithFeedback(state.lastPersonalSearchUrl, $("btn-copy-personal-url"), "Copy URL");
    }
  });
  $("btn-install-signin").addEventListener("click", async () => {
    await loginVineyardPasskey();
    if (state.user) await loadSearchTokens();
  });

  $("mint-search-token-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const label = $("search-token-label").value.trim();
    if (!label) return;
    const resp = await fetch("/v1/search-tokens", {
      method: "POST",
      credentials: "same-origin",
      headers: accountHeaders(true),
      body: JSON.stringify({ label }),
    });
    const d = await resp.json();
    if (!resp.ok) {
      showStatus(d.error || "Failed to generate search URL", true);
      return;
    }
    state.lastPersonalSearchUrl = d.search_url;
    $("new-search-url-pre").textContent = d.search_url;
    $("new-search-url-wrap").classList.remove("hidden");
    $("search-token-label").value = "";
    await loadSearchTokens();
  });

  // Passkey-gated MCP Token minting
  $("mint-mcp-token-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const label = $("mcp-token-label").value.trim();
    if (!label) return;
    const resp = await fetch("/v1/mcp/tokens", {
      method: "POST",
      credentials: "same-origin",
      headers: accountHeaders(true),
      body: JSON.stringify({ label }),
    });
    const d = await resp.json();
    if (!resp.ok) {
      showStatus(d.error || "Failed to mint MCP token", true);
      return;
    }
    const cfg = JSON.stringify(
      {
        mcpServers: {
          vineyard: {
            url: d.mcp_url || `${window.location.origin}/mcp`,
            headers: { Authorization: `Bearer ${d.token}` },
          },
        },
      },
      null,
      2
    );
    state.lastMcpConfigJson = cfg;
    $("new-mcp-cfg-pre").textContent = cfg;
    $("new-mcp-token-wrap").classList.remove("hidden");
    $("mcp-token-label").value = "";
    await loadMcpTokens();
  });

  $("btn-copy-mcp-cfg").addEventListener("click", () => {
    if (state.lastMcpConfigJson) {
      copyTextWithFeedback(state.lastMcpConfigJson, $("btn-copy-mcp-cfg"), "Copy JSON");
    }
  });

  document.querySelectorAll('#node-modal .seg').forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll('#node-modal .seg').forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.mode = btn.dataset.mode;
    });
  });

  $("btn-open-nodes").addEventListener("click", () => openModal("general"));
  $("btn-passkey-account").addEventListener("click", () => openModal("node"));
  $("btn-home-settings").addEventListener("click", () => openModal("general"));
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

  $("btn-copy-cmd").addEventListener("click", () => {
    if (state.lastPasskeyCommand) {
      copyTextWithFeedback(state.lastPasskeyCommand, $("btn-copy-cmd"));
    }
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
    if (authMethod === "passkey") await authenticateSelfHostedNode(nodeObj);
  });

  $("btn-theme").addEventListener("click", () => {
    const cur = document.documentElement.getAttribute("data-theme");
    const next = cur === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
  });

  await refreshAccountSession();
  await refreshActiveNodeStatus();

  // Auto-run search when navigated via `/search?q=...` (or redirected from `/auth/<token>/search?q=...`)
  const params = new URLSearchParams(window.location.search);
  const initialQuery = (params.get("q") || "").trim();
  if (initialQuery) {
    await executeSearch(initialQuery);
  }
}

init();
