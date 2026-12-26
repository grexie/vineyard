/**
 * Vineyard OAuth 2.1 + PKCE Passkey Consent Page (`/oauth/authorize`)
 * Strict CSP-compliant external script (zero inline JS).
 */

const $ = (id) => document.getElementById(id);
const ACCOUNT_TOKEN_KEY = "vineyard_account_token_v1";

function getAccountToken() {
  try {
    return localStorage.getItem(ACCOUNT_TOKEN_KEY) || "";
  } catch {
    return "";
  }
}

function setAccountToken(tok) {
  try {
    if (tok) localStorage.setItem(ACCOUNT_TOKEN_KEY, tok);
    else localStorage.removeItem(ACCOUNT_TOKEN_KEY);
  } catch {}
}

function accountHeaders(json = false) {
  const h = {};
  if (json) h["content-type"] = "application/json";
  const tok = getAccountToken();
  if (tok) h["authorization"] = `Bearer ${tok}`;
  return h;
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

function showMsg(text, isErr = false) {
  const el = $("oauth-msg");
  el.textContent = text;
  el.classList.remove("hidden");
  el.classList.toggle("error", Boolean(isErr));
}

async function checkSession() {
  try {
    const resp = await fetch("/v1/auth/me", {
      credentials: "same-origin",
      headers: accountHeaders(false),
    });
    if (!resp.ok) return null;
    const d = await resp.json();
    return d.authenticated && d.user ? d.user : null;
  } catch {
    return null;
  }
}

async function passkeySignIn() {
  if (!window.PublicKeyCredential || !navigator.credentials) {
    throw new Error("WebAuthn Passkeys are not supported in this browser.");
  }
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
  if (!assertion || !assertion.response) throw new Error("Passkey prompt cancelled");

  const finResp = await fetch("/v1/auth/login/finish", {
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
  const fin = await finResp.json();
  if (!finResp.ok) throw new Error(fin.error || `HTTP ${finResp.status}`);
  if (fin.token) setAccountToken(fin.token);
  return fin.user;
}

async function approveOAuth(params) {
  showMsg("Authorizing and redirecting back…");
  const resp = await fetch("/oauth/authorize/approve", {
    method: "POST",
    credentials: "same-origin",
    headers: accountHeaders(true),
    body: JSON.stringify(params),
  });
  const data = await resp.json();
  if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
  if (!data.redirect_to) throw new Error("Missing redirect_to URL");
  window.location.assign(data.redirect_to);
}

async function init() {
  const root = $("oauth-app");
  if (!root) return;

  const params = {
    client_id: root.dataset.clientId || "",
    client_name: root.dataset.clientName || "MCP Client",
    redirect_uri: root.dataset.redirectUri || "",
    state: root.dataset.state || "",
    code_challenge: root.dataset.codeChallenge || "",
    code_challenge_method: root.dataset.codeChallengeMethod || "S256",
    scope: root.dataset.scope || "mcp:search mcp:crawl mcp:verify",
    resource: root.dataset.resource || "",
  };

  let user = await checkSession();

  function renderAuthState() {
    if (user) {
      $("oauth-signed-as").textContent = `Signed in with Passkey as ${user.username}`;
      $("oauth-signed-as").classList.remove("hidden");
      $("btn-approve").textContent = `Authorize ${params.client_name}`;
      $("btn-switch-passkey").classList.remove("hidden");
    } else {
      $("oauth-signed-as").classList.add("hidden");
      $("btn-approve").textContent = `Sign in with Passkey & Authorize`;
      $("btn-switch-passkey").classList.add("hidden");
    }
  }

  renderAuthState();

  $("btn-approve").addEventListener("click", async () => {
    const btn = $("btn-approve");
    btn.disabled = true;
    try {
      if (!user) {
        showMsg("Waiting for Passkey verification…");
        user = await passkeySignIn();
        renderAuthState();
      }
      await approveOAuth(params);
    } catch (err) {
      showMsg(err.message || "Authorization failed", true);
      btn.disabled = false;
    }
  });

  $("btn-switch-passkey").addEventListener("click", async () => {
    try {
      showMsg("Waiting for Passkey verification…");
      user = await passkeySignIn();
      renderAuthState();
      $("oauth-msg").classList.add("hidden");
    } catch (err) {
      showMsg(err.message || "Passkey sign-in failed", true);
    }
  });

  $("btn-deny").addEventListener("click", () => {
    try {
      const u = new URL(params.redirect_uri);
      u.searchParams.set("error", "access_denied");
      u.searchParams.set("error_description", "User declined authorization");
      if (params.state) u.searchParams.set("state", params.state);
      window.location.assign(u.toString());
    } catch {
      window.location.assign("/");
    }
  });
}

init();
