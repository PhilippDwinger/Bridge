// Moving a device to the network's new login node (docs/11 §21) - Bridge's own script of the page /login/move. No
// inline code, nothing foreign, no HTML built from strings: every text goes in with textContent.
// At the old address the device confirms the move with its old passkey; the node names the new address from the log.
// The confirmation travels only in this browser (after #, never sent to a server) to the move page of the new login
// node, where the device creates its new passkey.
(function () {
  "use strict";
  // The texts (ADR 0034): the node puts its `move.*` texts in front of this script as `BRIDGE_TEXTS`.
  var TEXTS = window.BRIDGE_TEXTS || {};
  function t(key, values) {
    var text = Object.prototype.hasOwnProperty.call(TEXTS, key) ? TEXTS[key] : key;
    if (!values) return text;
    return text.replace(/\{([a-z_]{1,32})\}/g, function (whole, name) {
      return Object.prototype.hasOwnProperty.call(values, name) ? String(values[name]) : whole;
    });
  }
  var API = "../v4/login/";
  var SITE = /^[a-z0-9-]{1,40}$/;
  var ADDRESS = /^https?:\/\/[^\s"'<>\\`]{1,256}$/;
  var B64 = /^[A-Za-z0-9_-]{1,4096}$/;
  var text = document.getElementById("move-text");
  var actions = document.getElementById("move-actions");
  var error = document.getElementById("move-error");
  if (!text || !actions || !error) return;

  function el(tag, cls, content) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (content !== undefined) node.textContent = content;
    return node;
  }

  function b64(buffer) {
    var bytes = new Uint8Array(buffer);
    var out = "";
    for (var i = 0; i < bytes.length; i++) out += String.fromCharCode(bytes[i]);
    return btoa(out).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function unb64(value) {
    var plain = atob(value.replace(/-/g, "+").replace(/_/g, "/"));
    var bytes = new Uint8Array(plain.length);
    for (var i = 0; i < plain.length; i++) bytes[i] = plain.charCodeAt(i);
    return bytes;
  }

  async function call(path, body) {
    var response = await fetch(API + path, {
      method: body === undefined ? "GET" : "POST",
      headers: body === undefined ? {} : { "content-type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: "omit",
      cache: "no-store",
    });
    var answer = {};
    try {
      answer = await response.json();
    } catch (ignored) {
      answer = {};
    }
    if (!response.ok) throw new Error(answer.message || t("move.failed"));
    return answer;
  }

  function supported() {
    return !!(window.PublicKeyCredential && navigator.credentials && window.crypto && window.TextEncoder);
  }

  function hostOf(address) {
    try {
      return new URL(address).host;
    } catch (ignored) {
      return "";
    }
  }

  function show(message) {
    text.textContent = message;
  }

  // A button that runs `work` once at a time and shows what went wrong.
  function button(label, work) {
    var node = el("button", "bl-btn", label);
    node.type = "button";
    node.addEventListener("click", async function () {
      node.disabled = true;
      error.textContent = "";
      try {
        await work();
      } catch (problem) {
        error.textContent = (problem && problem.message) || t("move.failed");
        node.disabled = false;
      }
    });
    return node;
  }

  // The website to go back to afterwards (`?site=<name>`, from the login window of the new address).
  function siteHere() {
    var value = new URLSearchParams(location.search).get("site") || "";
    return SITE.test(value) ? value : "";
  }

  // The confirmation from the old address (after #): read once and taken out of the address at once.
  function grantFromAddress() {
    var hash = location.hash.slice(1);
    if (!hash) return null;
    history.replaceState(null, "", location.pathname + location.search);
    if (!B64.test(hash)) return null;
    try {
      var grant = JSON.parse(new TextDecoder().decode(unb64(hash)));
      return grant && typeof grant === "object" && !Array.isArray(grant) ? grant : null;
    } catch (ignored) {
      return null;
    }
  }

  // At the old address: confirm with the old passkey, then on to the move page of the login node.
  function start(info) {
    if (info.login_node === "here") return show(t("move.here"));
    if (info.login_node !== "elsewhere" || !ADDRESS.test(info.login_url || "")) return show(t("move.no_login_node"));
    show(t("move.start", { host: hostOf(info.login_url) }));
    actions.appendChild(
      button(t("move.confirm"), async function () {
        var begun = await call("move/start", {});
        if (!ADDRESS.test(begun.url || "") || !B64.test(begun.challenge || "")) throw new Error(t("move.failed"));
        var credential = await navigator.credentials.get({
          publicKey: { challenge: unb64(begun.challenge), rpId: begun.rp_id, userVerification: "preferred", timeout: 120000 },
        });
        var response = credential.response;
        var grant = {
          to: begun.to,
          nonce: begun.nonce,
          exp: begun.exp,
          credential_id: b64(credential.rawId),
          client_data: b64(response.clientDataJSON),
          auth_data: b64(response.authenticatorData),
          signature: b64(response.signature),
          site: siteHere(),
        };
        show(t("move.going", { host: hostOf(begun.url) }));
        location.assign(begun.url.replace(/\/+$/, "") + "/login/move#" + b64(new TextEncoder().encode(JSON.stringify(grant))));
      }),
    );
  }

  // At the new login node: the new passkey, then the entry `move`.
  function finish(info, grant) {
    if (info.login_node !== "here" || !info.enabled) return show(t("move.not_here"));
    show(t("move.finish", { host: location.host }));
    actions.appendChild(
      button(t("move.new_passkey"), async function () {
        var challenge = (await call("challenge", {})).challenge;
        var name = t("move.passkey_name", { host: location.host });
        var credential = await navigator.credentials.create({
          publicKey: {
            rp: { id: info.rp_id, name: t("move.title") },
            user: { id: crypto.getRandomValues(new Uint8Array(16)), name: name, displayName: name },
            challenge: unb64(challenge),
            pubKeyCredParams: [
              { type: "public-key", alg: -7 },
              { type: "public-key", alg: -8 },
            ],
            authenticatorSelection: { residentKey: "required", requireResidentKey: true, userVerification: "preferred" },
            attestation: "none",
            timeout: 120000,
          },
        });
        var response = credential.response;
        if (!response.getPublicKey || !response.getAuthenticatorData || !response.getPublicKeyAlgorithm) {
          throw new Error(t("move.browser_too_old"));
        }
        var key = response.getPublicKey();
        if (!key) throw new Error(t("move.browser_too_old"));
        var answer = await call("move", {
          grant: {
            to: grant.to,
            nonce: grant.nonce,
            exp: grant.exp,
            credential_id: grant.credential_id,
            client_data: grant.client_data,
            auth_data: grant.auth_data,
            signature: grant.signature,
          },
          credential: { id: b64(credential.rawId), alg: response.getPublicKeyAlgorithm(), key: b64(key) },
          client_data: b64(response.clientDataJSON),
          auth_data: b64(response.getAuthenticatorData()),
        });
        actions.textContent = "";
        show(t("move.done", { name: String(answer.name || ""), host: location.host }));
        var back = typeof grant.site === "string" && SITE.test(grant.site) ? grant.site : "";
        if (back) {
          var link = el("a", "bl-btn", t("move.back"));
          link.href = "../web/" + back + "/";
          actions.appendChild(link);
        }
      }),
    );
  }

  (async function () {
    if (!supported()) return show(t("move.no_passkeys"));
    var grant = grantFromAddress();
    var info;
    try {
      info = await call("info");
    } catch (problem) {
      return show(t("move.failed"));
    }
    if (grant) finish(info, grant);
    else start(info);
  })();
})();
