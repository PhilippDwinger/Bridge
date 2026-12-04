// Bridge Login in the frame (docs/11 §9.4) - the only script of Bridge's public pages. No inline code, nothing
// foreign, no HTML built from strings: every text goes in with textContent. The session lives only in this page's
// memory (gone on reload): other pages of the same origin (other networks, Bridge 3 servers) can not read it.
(function () {
  "use strict";
  var root = document.getElementById("bridge-login");
  var frame = document.querySelector("iframe");
  if (!root || !frame) return;
  var app = root.getAttribute("data-app") || "";
  // The website and network of this frame (docs/11 §20) - written by the node, shown when the website asks for the login.
  var siteName = root.getAttribute("data-name") || "";
  var netName = root.getAttribute("data-net") || "";
  // The pass of this page (docs/07 §5a): the node put a fresh one in the frame's address (`#bridge=…`). Only the
  // document loaded from there knows it - not a page the frame is navigated to later (another app, another page of
  // this origin). Without a valid pass nothing is ever answered.
  var PASS = /^[A-Za-z0-9_-]{22,64}$/;
  var pass = (function () {
    var src = frame.getAttribute("src") || "";
    var at = src.indexOf("#bridge=");
    var value = at < 0 ? "" : src.slice(at + 8);
    return PASS.test(value) ? value : "";
  })();
  var API = "../../v4/login/";
  var CODE_BYTES = 15;
  var B32 = "abcdefghijklmnopqrstuvwxyz234567";
  var info = null;
  var session = null;
  var who = null;
  var cached = null;
  var asked = false;
  var wanted = false; // the website asked for the login (ask) - after logging in, the consent question follows
  var dialog = null;
  var mine = null; // the passkey this page logged in with (Base64url)
  var remember = true; // "Angemeldet bleiben" (docs/11 §16)
  var polling = 0; // the poll running now (a new dialog stops the old one)
  var pairFromLink = null; // a pairing code from #koppeln=… (QR code)

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function b64(buffer) {
    var bytes = new Uint8Array(buffer);
    var text = "";
    for (var i = 0; i < bytes.length; i++) text += String.fromCharCode(bytes[i]);
    return btoa(text).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function unb64(text) {
    text = String(text).replace(/-/g, "+").replace(/_/g, "/");
    while (text.length % 4) text += "=";
    var raw = atob(text);
    var out = new Uint8Array(raw.length);
    for (var i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
    return out;
  }

  function b32(bytes) {
    var out = "", buffer = 0, bits = 0;
    for (var i = 0; i < bytes.length; i++) {
      buffer = (buffer << 8) | bytes[i];
      bits += 8;
      while (bits >= 5) {
        out += B32[(buffer >> (bits - 5)) & 31];
        bits -= 5;
      }
    }
    if (bits > 0) out += B32[(buffer << (5 - bits)) & 31];
    return out;
  }

  function unb32(text) {
    var clean = String(text).toLowerCase().replace(/[^a-z2-7]/g, "");
    var out = [], buffer = 0, bits = 0;
    for (var i = 0; i < clean.length; i++) {
      buffer = ((buffer << 5) | B32.indexOf(clean[i])) & 0xffff;
      bits += 5;
      if (bits >= 8) {
        out.push((buffer >> (bits - 8)) & 255);
        bits -= 8;
      }
    }
    return new Uint8Array(out);
  }

  function grouped(text) {
    return text.match(/.{1,4}/g).join("-");
  }

  async function recoveryHash(code) {
    var prefix = new TextEncoder().encode("bridge4/login/recovery\n");
    var all = new Uint8Array(prefix.length + code.length);
    all.set(prefix, 0);
    all.set(code, prefix.length);
    return new Uint8Array(await crypto.subtle.digest("SHA-256", all));
  }

  // `cookies`: only the calls of "angemeldet bleiben" (docs/11 §16) send and take the HttpOnly cookie of this entrance.
  async function call(path, body, cookies) {
    var response = await fetch(API + path, {
      method: body === undefined ? "GET" : "POST",
      headers: body === undefined ? {} : { "content-type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: cookies ? "same-origin" : "omit",
      cache: "no-store",
    });
    var answer = {};
    try {
      answer = await response.json();
    } catch (ignored) {
      answer = {};
    }
    if (!response.ok) {
      var problem = new Error(answer.message || "Error " + response.status);
      problem.code = answer.error;
      throw problem;
    }
    return answer;
  }

  async function challenge() {
    return unb64((await call("challenge", {})).challenge);
  }

  function supported() {
    return !!(window.PublicKeyCredential && navigator.credentials && window.crypto && crypto.subtle);
  }

  // A new passkey for `name` at this network's login (create ceremony; `given`: a challenge from the node).
  async function newPasskey(name, given) {
    var credential = await navigator.credentials.create({
      publicKey: {
        rp: { id: info.rp_id, name: "Bridge Login" },
        user: { id: crypto.getRandomValues(new Uint8Array(16)), name: name, displayName: name },
        challenge: given || (await challenge()),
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
      throw new Error("This browser is too old for Bridge Login.");
    }
    var key = response.getPublicKey();
    if (!key) throw new Error("This passkey type does not work here (only ES256 and Ed25519).");
    return {
      credential: { id: b64(credential.rawId), alg: response.getPublicKeyAlgorithm(), key: b64(key) },
      client_data: b64(response.clientDataJSON),
      auth_data: b64(response.getAuthenticatorData()),
    };
  }

  async function register(name) {
    var code = crypto.getRandomValues(new Uint8Array(CODE_BYTES));
    var made = await newPasskey(name);
    made.name = name;
    made.recovery = b64(await recoveryHash(code));
    made.remember = remember;
    var answer = await call("register", made, true);
    mine = made.credential.id;
    await loggedIn(answer);
    showCode(answer.account, code);
  }

  async function signIn() {
    var credential = await navigator.credentials.get({
      publicKey: { challenge: await challenge(), rpId: info.rp_id, userVerification: "preferred", timeout: 120000 },
    });
    var response = credential.response;
    var answer = await call(
      "assert",
      {
        credential_id: b64(credential.rawId),
        client_data: b64(response.clientDataJSON),
        auth_data: b64(response.authenticatorData),
        signature: b64(response.signature),
        remember: remember,
      },
      true,
    );
    mine = b64(credential.rawId);
    await loggedIn(answer);
    closeDialog();
  }

  // A passkey of the account signs `challengeText` (an entry of the account: a device more or less).
  async function approval(challengeText) {
    var credential = await navigator.credentials.get({
      publicKey: { challenge: unb64(challengeText), rpId: info.rp_id, userVerification: "preferred", timeout: 120000 },
    });
    var response = credential.response;
    return {
      credential_id: b64(credential.rawId),
      client_data: b64(response.clientDataJSON),
      auth_data: b64(response.authenticatorData),
      signature: b64(response.signature),
    };
  }

  function joined(base, extra) {
    for (var key in extra) if (Object.prototype.hasOwnProperty.call(extra, key)) base[key] = extra[key];
    return base;
  }

  function wait(ms) {
    return new Promise(function (done) {
      setTimeout(done, ms);
    });
  }

  async function recover(account, oldCode) {
    account = String(account).trim().toLowerCase();
    var old = unb32(oldCode);
    if (!/^[a-z2-7]{32}$/.test(account)) throw new Error("The account ID has 32 characters (a–z, 2–7).");
    if (old.length !== CODE_BYTES) throw new Error("The code has 24 characters (a–z, 2–7).");
    var code = crypto.getRandomValues(new Uint8Array(CODE_BYTES));
    var made = await newPasskey("Account " + account.slice(0, 6));
    made.account = account;
    made.code = b64(old);
    made.recovery = b64(await recoveryHash(code));
    made.remember = remember;
    var answer = await call("recover", made, true);
    mine = made.credential.id;
    await loggedIn(answer);
    showCode(answer.account, code);
  }

  async function loggedIn(answer) {
    session = answer.session;
    who = { account: answer.account, name: answer.name };
    cached = null;
    bar();
    ping();
  }

  // `forget`: the user logged out - the remembered login of this device goes too (not when a session merely ended).
  function logout(forget) {
    if (forget === true) call("logout", {}, true).catch(function () {});
    session = null;
    who = null;
    cached = null;
    mine = null;
    bar();
    ping();
  }

  // Unasked, the frame only hears that something changed - never a token or a value: whoever is in it now must ask,
  // with the pass and a port of its own (docs/07 §5a).
  function ping() {
    if (frame.contentWindow) frame.contentWindow.postMessage({ bridge: "login", changed: true }, "*");
  }

  // Whether `given` is this page's pass (compared in full, the same time for every text of the right length).
  function samePass(given) {
    if (!pass || typeof given !== "string" || given.length !== pass.length) return false;
    var diff = 0;
    for (var i = 0; i < pass.length; i++) diff |= pass.charCodeAt(i) ^ given.charCodeAt(i);
    return diff === 0;
  }

  // Tells the app who is logged in, with an app token (fetched again 5 minutes before it ends) - only through the
  // port of the asking document. A website the account has not allowed yet (docs/11 §20) hears "nobody"; if it asked
  // for the login (`ask` now, or before logging in), the user is asked whether it may.
  async function tell(port, ask) {
    if (!session) {
      port.postMessage({ bridge: "login", user: null });
      return;
    }
    try {
      if (!cached || cached.exp - 5 * 60 * 1000 < Date.now()) {
        cached = null;
        cached = await call("app", { session: session, app: app });
      }
      port.postMessage({ bridge: "login", user: cached.user, name: cached.name, token: cached.token, exp: cached.exp });
    } catch (error) {
      port.postMessage({ bridge: "login", user: null });
      if (error && error.code === "CONSENT_NEEDED") {
        if ((ask || wanted) && !dialog) consentDialog();
        return;
      }
      logout();
    }
  }

  // "<Website> wants to use your Bridge Login" (docs/11 §20): Allow (a passkey of the account signs it - it holds on
  // every device of the account) or Not now (nothing is kept; the website may ask again).
  function consentDialog() {
    var inner = box((siteName || "This website") + " wants to use your Bridge Login");
    inner.setAttribute("data-consent", "");
    var where = el("div", "bl-site");
    where.appendChild(el("span", "bl-muted", "Website"));
    where.appendChild(el("strong", "", siteName || app));
    where.appendChild(el("span", "bl-muted", "Network"));
    where.appendChild(el("strong", "", netName || "–"));
    inner.appendChild(where);
    var gets = "It gets an ID that only this website sees, and your display name “" + (who ? who.name : "") + "”.";
    inner.appendChild(el("p", "", gets));
    inner.appendChild(
      el("p", "bl-muted", "Your choice holds on all your devices. You can revoke it any time under Devices."),
    );
    var error = el("p", "bl-err");
    inner.appendChild(
      action(
        "Allow",
        async function () {
          var prepared = await call("allow/prepare", { session: session, app: app, name: siteName });
          if (!prepared.allowed) {
            var signed = await approval(prepared.challenge);
            await call("allow", joined({ session: session }, signed));
          }
          wanted = false;
          cached = null;
          closeDialog();
          ping();
        },
        error,
      ),
    );
    inner.appendChild(error);
    var later = el("button", "bl-link bl-close", "Not now");
    later.type = "button";
    later.addEventListener("click", function () {
      wanted = false;
      closeDialog();
    });
    inner.appendChild(later);
  }

  function bar() {
    root.textContent = "";
    if (who) {
      root.appendChild(el("span", "", who.name));
      var devices = el("button", "bl-link", "Devices");
      devices.type = "button";
      devices.addEventListener("click", devicesDialog);
      root.appendChild(devices);
      var out = el("button", "bl-link", "Log out");
      out.type = "button";
      out.addEventListener("click", function () {
        logout(true);
      });
      root.appendChild(out);
    } else {
      var button = el("button", "bl-link", "Log in");
      button.type = "button";
      button.addEventListener("click", function () {
        openDialog();
      });
      root.appendChild(button);
    }
  }

  function closeDialog() {
    polling++;
    if (dialog) dialog.remove();
    dialog = null;
    if (asked && !session) ping();
    asked = false;
  }

  function field(label, input) {
    var wrap = el("label", "bl-field", label);
    wrap.appendChild(input);
    return wrap;
  }

  function action(text, run, error) {
    var button = el("button", "bl-btn", text);
    button.type = "button";
    button.addEventListener("click", async function () {
      error.textContent = "";
      button.disabled = true;
      try {
        await run();
      } catch (problem) {
        error.textContent =
          problem && problem.name === "NotAllowedError" ? "Cancelled." : (problem && problem.message) || "Error";
      } finally {
        button.disabled = false;
      }
    });
    return button;
  }

  function openDialog() {
    if (dialog) return;
    dialog = el("div", "bl-shade");
    var box = el("div", "bl-box");
    box.setAttribute("role", "dialog");
    box.setAttribute("aria-label", "Bridge Login");
    dialog.appendChild(box);
    box.appendChild(el("h2", "", "Bridge Login"));
    var error = el("p", "bl-err");
    if (!supported()) {
      box.appendChild(el("p", "", "This browser can not use passkeys."));
    } else {
      var intro = "With a passkey – no password, no e-mail. One account for this network; each website asks before it may use it.";
      box.appendChild(el("p", "bl-muted", intro));
      var keep = el("input");
      keep.type = "checkbox";
      keep.checked = remember;
      keep.addEventListener("change", function () {
        remember = keep.checked;
      });
      var keepLabel = el("label", "bl-check");
      keepLabel.appendChild(keep);
      keepLabel.appendChild(document.createTextNode("Stay logged in (30 days on this device)"));
      box.appendChild(keepLabel);
      box.appendChild(action("Log in with passkey", signIn, error));
      box.appendChild(el("h3", "", "New account"));
      var name = el("input");
      name.maxLength = 40;
      name.autocomplete = "nickname";
      box.appendChild(field("Display name", name));
      box.appendChild(
        action(
          "Create account",
          function () {
            var text = name.value.trim();
            if (!text) throw new Error("Please enter a display name.");
            return register(text);
          },
          error,
        ),
      );
      var pair = el("details", "bl-more");
      pair.appendChild(el("summary", "", "Account on another device already? Connect"));
      pair.appendChild(
        el(
          "p",
          "bl-muted",
          "On the other device: Devices → “Add device”. Enter the code here (or scan the QR code).",
        ),
      );
      var pairCode = el("input");
      pairCode.maxLength = 12;
      pairCode.spellcheck = false;
      pairCode.autocomplete = "off";
      var label = el("input");
      label.maxLength = 40;
      label.value = "New device";
      pair.appendChild(field("Code", pairCode));
      pair.appendChild(field("Name of this device", label));
      pair.appendChild(
        action(
          "Connect",
          function () {
            return joinAccount(pairCode.value, label.value.trim() || "New device");
          },
          error,
        ),
      );
      if (pairFromLink) {
        pair.open = true;
        pairCode.value = pairFromLink;
        pairFromLink = null;
      }
      box.appendChild(pair);
      var more = el("details", "bl-more");
      more.appendChild(el("summary", "", "Lost your passkey? Recover the account"));
      var account = el("input");
      account.maxLength = 40;
      account.spellcheck = false;
      var code = el("input");
      code.maxLength = 40;
      code.spellcheck = false;
      more.appendChild(field("Account ID", account));
      more.appendChild(field("Recovery code", code));
      more.appendChild(
        action(
          "Set a new passkey",
          function () {
            return recover(account.value, code.value);
          },
          error,
        ),
      );
      box.appendChild(more);
    }
    box.appendChild(error);
    var close = el("button", "bl-link bl-close", "Close");
    close.type = "button";
    close.addEventListener("click", closeDialog);
    box.appendChild(close);
    document.body.appendChild(dialog);
  }

  // Not here (docs/11 §18): the same website at the network's login node - only a plain https address of the node's
  // card, never anything else - or null.
  function loginTarget() {
    var base = info && typeof info.login_url === "string" ? info.login_url : "";
    var name = location.pathname.match(/\/web\/([a-z0-9-]{1,40})\/?$/);
    if (!name || !/^https:\/\/[^\s"'<>\\`]+$/.test(base)) return null;
    return base.replace(/\/+$/, "") + "/web/" + name[1] + "/";
  }

  // Login is not here: the way to the login node, or the warning that the network has none yet (docs/11 §18.2).
  function elsewhereDialog() {
    var target = loginTarget();
    var inner = box("Bridge Login");
    if (target) {
      inner.appendChild(el("p", "", "Logging in works at the login node of this network. The same page opens there."));
      var go = el("a", "bl-btn", "Go there to log in");
      go.href = target;
      go.rel = "noopener";
      inner.appendChild(go);
    } else if (info && info.login_node === "elsewhere") {
      inner.appendChild(el("p", "bl-err", "The login node of this network has no public address."));
      inner.appendChild(
        el("p", "bl-muted", "The operator has to choose a login node with a public address in BridgeControll."),
      );
    } else {
      inner.appendChild(el("p", "bl-err", "Logging in is not set up in this network yet."));
      inner.appendChild(
        el(
          "p",
          "bl-muted",
          "The operator of the network has to choose a login node first (in BridgeControll: “Was kann mein Netz?”). Until then the page works without login.",
        ),
      );
    }
    closer(inner);
  }

  // A dialog box (replacing the open one); returns the box.
  function box(title) {
    if (dialog) dialog.remove();
    polling++;
    dialog = el("div", "bl-shade");
    var inner = el("div", "bl-box");
    inner.setAttribute("role", "dialog");
    inner.setAttribute("aria-label", title);
    dialog.appendChild(inner);
    inner.appendChild(el("h2", "", title));
    document.body.appendChild(dialog);
    return inner;
  }

  function closer(inner, text) {
    var close = el("button", "bl-link bl-close", text || "Close");
    close.type = "button";
    close.addEventListener("click", closeDialog);
    inner.appendChild(close);
    return close;
  }

  // B: joins with a code, makes its own passkey, shows the check digits and waits for the other device.
  async function joinAccount(codeText, label) {
    var joinedAnswer = await call("pair/join", { code: codeText, label: label });
    var made = await newPasskey(joinedAnswer.name || label, unb64(joinedAnswer.challenge));
    made.ticket = joinedAnswer.ticket;
    var offered = await call("pair/offer", made);
    var inner = box("Confirm");
    inner.appendChild(el("p", "", "Confirm on your other device if it shows the same check number:"));
    inner.appendChild(el("p", "bl-big", offered.check.split("").join(" ")));
    var state = el("p", "bl-muted", "Waiting for the other device …");
    inner.appendChild(state);
    closer(inner, "Cancel");
    var mineNow = ++polling;
    try {
      while (mineNow === polling) {
        await wait(2000);
        if (mineNow !== polling) return;
        var answer = await call("pair/wait", { ticket: joinedAnswer.ticket, remember: remember }, true);
        if (answer.state === "done") {
          mine = made.credential.id;
          await loggedIn(answer);
          closeDialog();
          return;
        }
        if (answer.state === "cancelled" || answer.state === "expired") {
          throw new Error(answer.state === "cancelled" ? "The other device refused." : "The code has expired.");
        }
      }
    } catch (problem) {
      state.textContent = (problem && problem.message) || "Error";
      state.className = "bl-err";
    }
  }

  function day(ms) {
    return new Date(ms).toLocaleDateString("en-GB");
  }

  async function devicesDialog() {
    var inner = box("Devices and websites");
    var error = el("p", "bl-err");
    var list = el("div", "bl-devs");
    inner.appendChild(list);
    var siteList = el("div", "bl-devs");
    async function load(answer) {
      var data = answer || (await call("devices", { session: session }));
      list.textContent = "";
      data.devices.forEach(function (device) {
        var row = el("div", "bl-dev");
        var text = el("span", "", device.label + (device.id === mine ? " (this device)" : ""));
        row.appendChild(text);
        row.appendChild(el("span", "bl-muted", day(device.added)));
        if (data.devices.length > 1) {
          row.appendChild(
            action(
              "Remove",
              async function () {
                var prepared = await call("remove/prepare", { session: session, target: device.id });
                var signed = await approval(prepared.challenge);
                var after = await call("remove", joined({ session: session }, signed));
                if (device.id === mine) {
                  logout();
                  closeDialog();
                  return;
                }
                await load(after);
              },
              error,
            ),
          );
          row.lastChild.className = "bl-link bl-danger";
        }
        list.appendChild(row);
      });
      // Allowed websites (docs/11 §20): revoking needs a passkey too and holds at once for new tokens.
      siteList.textContent = "";
      var sites = Array.isArray(data.sites) ? data.sites : [];
      if (!sites.length) siteList.appendChild(el("p", "bl-muted", "No website yet. A website asks before it may use it."));
      sites.forEach(function (site) {
        var row = el("div", "bl-dev");
        row.setAttribute("data-site", site.app);
        row.appendChild(el("span", "", site.label + (site.app === app ? " (this website)" : "")));
        row.appendChild(el("span", "bl-muted", day(site.at)));
        row.appendChild(
          action(
            "Revoke",
            async function () {
              var prepared = await call("revoke/prepare", { session: session, app: site.app });
              var signed = await approval(prepared.challenge);
              var after = await call("revoke", joined({ session: session }, signed));
              if (site.app === app) {
                cached = null;
                ping();
              }
              await load(after);
            },
            error,
          ),
        );
        row.lastChild.className = "bl-link bl-danger";
        siteList.appendChild(row);
      });
    }
    try {
      await load();
    } catch (problem) {
      error.textContent = (problem && problem.message) || "Error";
    }
    inner.appendChild(action("Add device", pairingDialog, error));
    inner.appendChild(el("h3", "", "Websites using your login"));
    inner.appendChild(siteList);
    inner.appendChild(error);
    closer(inner);
  }

  function qrPicture(qr) {
    var ns = "http://www.w3.org/2000/svg";
    var full = qr.size + 8;
    var svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", "0 0 " + full + " " + full);
    svg.setAttribute("class", "bl-qr");
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", "QR code");
    var back = document.createElementNS(ns, "rect");
    back.setAttribute("width", String(full));
    back.setAttribute("height", String(full));
    back.setAttribute("fill", "#fff");
    svg.appendChild(back);
    var d = "";
    for (var y = 0; y < qr.size; y++) {
      for (var x = 0; x < qr.size; x++) {
        if (qr.modules.charAt(y * qr.size + x) === "1") d += "M" + (x + 4) + "," + (y + 4) + "h1v1h-1z";
      }
    }
    var path = document.createElementNS(ns, "path");
    path.setAttribute("d", d);
    path.setAttribute("fill", "#000");
    svg.appendChild(path);
    return svg;
  }

  // A: shows a code and its QR code, waits for the new device, compares the check digits, approves.
  async function pairingDialog() {
    var started = await call("pair/start", { session: session, link: location.href.split("#")[0] });
    var inner = box("Add device");
    var shown = el("div", "");
    shown.appendChild(
      el(
        "p",
        "",
        "On the new device open this page → Log in → “Connect” and enter the code – or scan the QR code.",
      ),
    );
    shown.appendChild(el("p", "bl-big", started.code));
    shown.appendChild(qrPicture(started.qr));
    inner.appendChild(shown);
    var state = el("p", "bl-muted", "");
    inner.appendChild(state);
    var error = el("p", "bl-err");
    var choice = el("div", "bl-choice");
    inner.appendChild(choice);
    inner.appendChild(error);
    var cancel = closer(inner, "Cancel");
    var mineNow = ++polling;
    try {
      await watchPairing(mineNow, started, { state: state, shown: shown, choice: choice, error: error, cancel: cancel });
    } catch (problem) {
      error.textContent = (problem && problem.message) || "Error";
    }
  }

  async function watchPairing(mineNow, started, parts) {
    var state = parts.state;
    var choice = parts.choice;
    while (mineNow === polling) {
      var left = Math.max(0, Math.round((started.exp - Date.now()) / 1000));
      state.textContent = "Valid for " + Math.floor(left / 60) + ":" + String(left % 60).padStart(2, "0") + " more minutes.";
      var status = await call("pair/status", { session: session, code: started.code });
      if (mineNow !== polling) return;
      if (status.state === "expired" || status.state === "cancelled") {
        state.textContent = "The code has expired.";
        return;
      }
      if (status.state === "offered") {
        state.textContent = "";
        parts.shown.remove();
        choice.textContent = "";
        choice.appendChild(el("p", "", "New device “" + status.label + "”. Does it show the same check number?"));
        choice.appendChild(el("p", "bl-big", status.check.split("").join(" ")));
        choice.appendChild(
          action(
            "Yes, add it",
            async function () {
              var signed = await approval(status.challenge);
              await call("pair/approve", joined({ session: session, code: started.code }, signed));
              choice.textContent = "";
              choice.appendChild(el("p", "", "Added – the new device is logged in now."));
              parts.cancel.remove();
              var done = el("button", "bl-btn", "Done");
              done.type = "button";
              done.addEventListener("click", devicesDialog);
              choice.appendChild(done);
            },
            parts.error,
          ),
        );
        var no = el("button", "bl-link bl-close", "No, refuse");
        no.type = "button";
        no.addEventListener("click", function () {
          call("pair/cancel", { session: session, code: started.code }).then(closeDialog, closeDialog);
        });
        choice.appendChild(no);
        return;
      }
      await wait(2000);
    }
  }

  function showCode(account, code) {
    if (dialog) dialog.remove();
    dialog = el("div", "bl-shade");
    var box = el("div", "bl-box");
    box.setAttribute("role", "dialog");
    dialog.appendChild(box);
    box.appendChild(el("h2", "", "Recovery code"));
    var hint = "Shown only now – write it down or keep it somewhere safe. With it you get your account back if your " +
      "passkey is lost.";
    box.appendChild(el("p", "", hint));
    box.appendChild(el("p", "bl-muted", "Account ID"));
    box.appendChild(el("p", "bl-code", account));
    box.appendChild(el("p", "bl-muted", "Code"));
    box.appendChild(el("p", "bl-code", grouped(b32(code))));
    if (navigator.clipboard) {
      var copy = el("button", "bl-link bl-close", "Copy");
      copy.type = "button";
      copy.addEventListener("click", function () {
        var text = "Bridge Login – account ID: " + account + " – code: " + grouped(b32(code));
        navigator.clipboard.writeText(text).then(
          function () {
            copy.textContent = "Copied";
          },
          function () {
            copy.textContent = "Copying failed – please write it down";
          },
        );
      });
      box.appendChild(copy);
    }
    var done = el("button", "bl-btn", "I have noted it");
    done.type = "button";
    done.addEventListener("click", function () {
      asked = false;
      closeDialog();
      // The website asked for the login: now it asks again (and the consent question follows).
      if (wanted && session) ping();
    });
    box.appendChild(done);
    document.body.appendChild(dialog);
  }

  // Page storage (docs/07 §5a): the app in its sandbox has no browser storage and no cookies, so it asks this page. The
  // values are kept under THIS frame's app (the `data-app` the node wrote) - never under anything the app sends - as
  // one small JSON object per app. Everything is checked and capped (same numbers as sdk/javascript/src/store.js).
  var SITE_PREFIX = "bridge4.site.";
  var SITE_KEY = /^[A-Za-z0-9._-]{1,64}$/;
  var SITE_APP = /^[A-Za-z0-9_-]{1,128}$/;
  var SITE_MAX_KEYS = 64;
  var SITE_MAX_VALUE = 16384;
  var SITE_MAX_TOTAL = 65536;
  var SITE_MAX_SITES = 100;

  // The one place that touches the browser's storage - for the app's values, never for the login (docs/11 §9.4).
  function siteStorage() {
    return window.localStorage;
  }

  function siteLoad() {
    var kept = Object.create(null);
    var raw = siteStorage().getItem(SITE_PREFIX + app);
    if (raw === null) return kept;
    var parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return kept;
    Object.keys(parsed).forEach(function (key) {
      if (SITE_KEY.test(key) && typeof parsed[key] === "string" && parsed[key].length <= SITE_MAX_VALUE) {
        kept[key] = parsed[key];
      }
    });
    return kept;
  }

  function siteCount() {
    var count = 0;
    for (var i = 0; i < siteStorage().length; i++) {
      var name = siteStorage().key(i);
      if (name && name.indexOf(SITE_PREFIX) === 0) count++;
    }
    return count;
  }

  // The answer to one request; an error is a short English text. `null`: not a request at all (no answer).
  function siteAnswer(data) {
    var id = data.id;
    if (typeof id !== "number" || !isFinite(id) || Math.floor(id) !== id || id < 0) return null;
    var reply = { bridge: "store", id: id, ok: false };
    var op = data.op;
    if (op !== "get" && op !== "set" && op !== "remove" && op !== "keys") {
      reply.error = "bad request";
      return reply;
    }
    if (!SITE_APP.test(app)) {
      reply.error = "unavailable";
      return reply;
    }
    if (op !== "keys" && (typeof data.key !== "string" || !SITE_KEY.test(data.key))) {
      reply.error = "bad key";
      return reply;
    }
    try {
      var kept = siteLoad();
      if (op === "get") {
        reply.value = Object.prototype.hasOwnProperty.call(kept, data.key) ? kept[data.key] : null;
      } else if (op === "keys") {
        reply.keys = Object.keys(kept).sort();
      } else if (op === "remove") {
        delete kept[data.key];
      } else {
        if (typeof data.value !== "string") {
          reply.error = "value is not a text";
          return reply;
        }
        if (data.value.length > SITE_MAX_VALUE) {
          reply.error = "value too large";
          return reply;
        }
        var used = 0;
        var count = 0;
        Object.keys(kept).forEach(function (key) {
          if (key === data.key) return;
          used += key.length + kept[key].length;
          count++;
        });
        if (count >= SITE_MAX_KEYS) {
          reply.error = "too many keys";
          return reply;
        }
        if (used + data.key.length + data.value.length > SITE_MAX_TOTAL) {
          reply.error = "storage full";
          return reply;
        }
        if (siteStorage().getItem(SITE_PREFIX + app) === null && siteCount() >= SITE_MAX_SITES) {
          reply.error = "storage full";
          return reply;
        }
        kept[data.key] = data.value;
      }
      if (op === "set" || op === "remove") {
        var names = Object.keys(kept);
        if (names.length === 0) siteStorage().removeItem(SITE_PREFIX + app);
        else siteStorage().setItem(SITE_PREFIX + app, JSON.stringify(kept));
      }
      reply.ok = true;
    } catch (ignored) {
      // No storage in this browser (or it is full or damaged): the app falls back to memory.
      reply.ok = false;
      reply.error = "unavailable";
      delete reply.value;
      delete reply.keys;
    }
    return reply;
  }

  // Only the own frame, only with this page's pass, only with exactly one port - and the answer goes only through
  // that port: it belongs to the asking document and dies with it (a page loaded into the frame later never gets it).
  window.addEventListener("message", function (event) {
    if (event.source !== frame.contentWindow) return;
    var data = event.data;
    if (!data || typeof data !== "object" || (data.bridge !== "store" && data.bridge !== "login")) return;
    var port = event.ports && event.ports.length === 1 ? event.ports[0] : null;
    if (!port || !samePass(data.pass)) return;
    if (data.bridge === "store") {
      var answer = siteAnswer(data);
      if (answer) port.postMessage(answer);
      return;
    }
    if (!info || !info.enabled) {
      port.postMessage({ bridge: "login", user: null });
      if (info && data.ask === true && !dialog) elsewhereDialog();
      return;
    }
    if (data.ask === true) wanted = true;
    if (data.ask === true && !session) {
      port.postMessage({ bridge: "login", user: null });
      asked = true;
      openDialog();
      return;
    }
    tell(port, data.ask === true);
  });

  // The app may have asked before this script listened: when its frame (re)loads, and now, it hears "ask again".
  frame.addEventListener("load", ping);
  ping();

  // A QR code of a pairing (…#koppeln=CODE): take the code, forget the hash, open "Verbinden".
  if (location.hash.indexOf("#koppeln=") === 0) {
    pairFromLink = decodeURIComponent(location.hash.slice(9)).slice(0, 12);
    history.replaceState(null, "", location.pathname + location.search);
  }

  call("info")
    .then(function (answer) {
      info = answer;
      if (!info.enabled && (info.login_node === "none" || info.login_node === "elsewhere")) {
        // Not here: one button to the login node, or the warning (docs/11 §18).
        root.textContent = "";
        var other = el("button", "bl-link", info.login_node === "none" ? "Log in: not set up yet" : "Log in");
        other.type = "button";
        other.addEventListener("click", elsewhereDialog);
        root.appendChild(other);
        ping();
      }
      if (info.enabled) {
        bar();
        // Still remembered from last time? (An HttpOnly cookie - only the entrance can read it.)
        return call("resume", {}, true)
          .then(function (answer) {
            mine = answer.credential_id;
            return loggedIn(answer);
          })
          .catch(function () {
            ping();
          })
          .catch(function () {})
          .then(function () {
            if (pairFromLink && !session) openDialog();
          });
      }
    })
    .catch(function () {
      info = null;
    });
})();
