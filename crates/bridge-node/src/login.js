// Bridge Login in the frame (docs/11 §9.4) - the only script of Bridge's public pages. No inline code, nothing
// foreign, no HTML built from strings: every text goes in with textContent. The session lives only in this page's
// memory (gone on reload): other pages of the same origin (other networks, Bridge 3 servers) can not read it.
// Three roles (docs/11 §23, ADR 0039):
// - the frame at the login node: logs in here (as always);
// - the frame at another node: opens the login node's window and keeps the website key it hands back (one app, this
//   origin) - the visitor stays on the website;
// - the login window at the login node (`data-window`): logs in here for the frame that opened it and hands the key
//   only to that frame's origin, which the browser names.
// Reporting (docs/11 §25, ADR 0042): "Report" in the bar - the frame at the login node reports in its own dialog, the
// frame at another node opens the window in report mode; the report goes to the login node only, never to the frame's
// node, and the website hears nothing of it.
(function () {
  "use strict";
  // The texts (ADR 0034): the node puts its `login.*` texts in front of this script as `BRIDGE_TEXTS`.
  var TEXTS = window.BRIDGE_TEXTS || {};
  function t(key, values) {
    var text = Object.prototype.hasOwnProperty.call(TEXTS, key) ? TEXTS[key] : key;
    if (!values) return text;
    return text.replace(/\{([a-z_]{1,32})\}/g, function (whole, name) {
      return Object.prototype.hasOwnProperty.call(values, name) ? String(values[name]) : whole;
    });
  }
  var root = document.getElementById("bridge-login");
  if (!root) return;
  // The login window (docs/11 §23): no frame of its own - the website and its origin come from the opener.
  var windowMode = root.hasAttribute("data-window");
  var frame = windowMode ? null : document.querySelector("iframe");
  if (!windowMode && !frame) return;
  var app = root.getAttribute("data-app") || "";
  // The website and network of this frame (docs/11 §20) - written by the node, shown when the website asks for the login.
  var siteName = root.getAttribute("data-name") || "";
  var netName = root.getAttribute("data-net") || "";
  // The pass of this page (docs/07 §5a): the node put a fresh one in the frame's address (`#bridge=…`). Only the
  // document loaded from there knows it - not a page the frame is navigated to later (another app, another page of
  // this origin). Without a valid pass nothing is ever answered.
  var PASS = /^[A-Za-z0-9_-]{22,64}$/;
  var pass = (function () {
    if (!frame) return "";
    var src = frame.getAttribute("src") || "";
    var at = src.indexOf("#bridge=");
    var value = at < 0 ? "" : src.slice(at + 8);
    return PASS.test(value) ? value : "";
  })();
  var API = windowMode ? "../v4/login/" : "../../v4/login/";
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
  var remember = true; // "Stay logged in" (docs/11 §16)
  var polling = 0; // the poll running now (a new dialog stops the old one)
  var pairFromLink = null; // a pairing code from #koppeln=… (QR code)
  var holding = false; // a new recovery code is shown: the window hands nothing back before "I have noted it"

  // The frame at another node (docs/11 §23): the login node's window logs in, this page keeps the website key.
  var viaWindow = false;
  var site = null; // the website key: {key, exp}
  var loginWindow = null; // the window this page opened
  var windowNonce = "";
  var windowReport = false; // the window this page opens is for a report (docs/11 §25)
  var reporting = false; // "Report" was clicked without a session: the report dialog follows the login
  var KEY = /^[A-Za-z0-9_-]{43}$/;
  var USER = /^[a-z2-7]{1,64}$/;
  var TOKEN = /^[A-Za-z0-9_-]{1,4096}$/;
  var KEY_PREFIX = "bridge4.login.";

  // The login window (docs/11 §23): the frame that asked - its window, origin (set by the browser) and nonce.
  var opener = null;
  var direct = false; // opened without a frame that says hello: log in, then send the visitor back
  var started = false; // info and "stay logged in" are done
  var granting = false;
  var granted = false;
  var reportShown = false; // the window shows the report dialog (report mode)
  var APP_ID = /^[a-z2-7]{16,64}$/;
  var SITE_NAME = /^[a-z0-9.-]{1,64}$/;
  var NONCE = /^[A-Za-z0-9_-]{22}$/;
  var ORIGIN = /^(https:\/\/[a-z0-9.-]{1,253}(:[0-9]{1,5})?|http:\/\/localhost(:[0-9]{1,5})?|http:\/\/127\.0\.0\.1:[0-9]{1,5})$/;
  // A page on the visitor's own PC (the Bridge-Browser, docs/11 §23.7): only with a node's vouch (`via`).
  var LOCAL = /^http:\/\/(127\.0\.0\.1|localhost):[0-9]{1,5}$/;
  var MAX_VIA = 4096;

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

  // `cookies`: only the calls of "stay logged in" (docs/11 §16) send and take the HttpOnly cookie of this entrance.
  async function call(path, body, cookies) {
    return send(API + path, body, cookies);
  }

  // The website key's calls at the login node elsewhere (docs/11 §23) - never with cookies.
  async function siteCall(path, body) {
    return send(loginBase() + "/v4/login/" + path, body, false);
  }

  async function send(url, body, cookies) {
    var response = await fetch(url, {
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
      var problem = new Error(answer.message || t("login.error_status", { status: response.status }));
      problem.code = answer.error;
      problem.status = response.status;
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
        rp: { id: info.rp_id, name: t("login.title") },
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
      throw new Error(t("login.browser_too_old"));
    }
    var key = response.getPublicKey();
    if (!key) throw new Error(t("login.passkey_type"));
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
    holding = true;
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
    if (!/^[a-z2-7]{32}$/.test(account)) throw new Error(t("login.account_id_format"));
    if (old.length !== CODE_BYTES) throw new Error(t("login.code_format"));
    var code = crypto.getRandomValues(new Uint8Array(CODE_BYTES));
    var made = await newPasskey(t("login.account_name", { id: account.slice(0, 6) }));
    made.account = account;
    made.code = b64(old);
    made.recovery = b64(await recoveryHash(code));
    made.remember = remember;
    var answer = await call("recover", made, true);
    mine = made.credential.id;
    holding = true;
    await loggedIn(answer);
    showCode(answer.account, code);
  }

  async function loggedIn(answer) {
    session = answer.session;
    who = { account: answer.account, name: answer.name };
    cached = null;
    bar();
    ping();
    if (windowMode) windowNext();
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
    if (frame && frame.contentWindow) frame.contentWindow.postMessage({ bridge: "login", changed: true }, "*");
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
    var inner = box(t("login.consent_title", { site: siteName || t("login.this_website") }));
    inner.setAttribute("data-consent", "");
    var where = el("div", "bl-site");
    where.appendChild(el("span", "bl-muted", t("login.website")));
    where.appendChild(el("strong", "", siteName || app));
    where.appendChild(el("span", "bl-muted", t("login.network")));
    where.appendChild(el("strong", "", netName || "–"));
    inner.appendChild(where);
    var gets = t("login.consent_gets", { name: who ? who.name : "" });
    inner.appendChild(el("p", "", gets));
    inner.appendChild(el("p", "bl-muted", t("login.consent_holds")));
    var error = el("p", "bl-err");
    inner.appendChild(
      action(
        t("login.allow"),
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
          if (windowMode) windowNext();
        },
        error,
      ),
    );
    inner.appendChild(error);
    var later = el("button", "bl-link bl-close", t("login.not_now"));
    later.type = "button";
    later.addEventListener("click", function () {
      wanted = false;
      dismiss();
    });
    inner.appendChild(later);
  }

  function bar() {
    if (windowMode) return; // the window shows its own lines (windowShow)
    root.textContent = "";
    if (who) {
      root.appendChild(el("span", "", who.name));
      // Devices and websites are managed at the login node (docs/11 §23.4).
      if (!viaWindow) {
        var devices = el("button", "bl-link", t("login.devices"));
        devices.type = "button";
        devices.addEventListener("click", devicesDialog);
        root.appendChild(devices);
      }
      var out = el("button", "bl-link", t("login.log_out"));
      out.type = "button";
      out.addEventListener("click", function () {
        if (viaWindow) siteLogout();
        else logout(true);
      });
      root.appendChild(out);
    } else {
      var button = el("button", "bl-link", t("login.log_in"));
      button.type = "button";
      button.addEventListener("click", function () {
        if (viaWindow) {
          windowReport = false;
          openWindow();
        } else openDialog();
      });
      root.appendChild(button);
    }
    // Reporting needs the network's login node (docs/11 §25.5); without one only the contact remains.
    if (viaWindow ? loginBase() : info && info.enabled) {
      var report = el("button", "bl-link", t("login.report"));
      report.type = "button";
      report.setAttribute("data-report-open", "");
      report.addEventListener("click", startReport);
      root.appendChild(report);
    }
  }

  // "Report": at another node the login node's window (report mode); here the dialog, after logging in if needed.
  function startReport() {
    if (viaWindow) {
      windowReport = true;
      openWindow();
      return;
    }
    if (!session) {
      reporting = true;
      openDialog();
      return;
    }
    reportDialog();
  }

  // "Report <website>" (docs/11 §25.5): a reason, an optional text, sent to the login node with the session. Only the
  // admins of the network read it; the website learns nothing.
  function reportDialog() {
    var inner = box(t("login.report_title", { site: siteName || t("login.this_website") }));
    inner.setAttribute("data-report", "");
    var where = el("div", "bl-site");
    where.appendChild(el("span", "bl-muted", t("login.website")));
    where.appendChild(el("strong", "", siteName || app));
    where.appendChild(el("span", "bl-muted", t("login.network")));
    where.appendChild(el("strong", "", netName || "–"));
    inner.appendChild(where);
    inner.appendChild(el("p", "bl-muted", t("login.report_who", { net: netName || "–" })));
    var reasons = [
      ["illegal", t("login.reason_illegal")],
      ["phishing", t("login.reason_phishing")],
      ["adult_unlabeled", t("login.reason_adult_unlabeled")],
      ["spam", t("login.reason_spam")],
      ["other", t("login.reason_other")],
    ];
    var choice = el("div", "bl-reasons");
    choice.setAttribute("role", "radiogroup");
    choice.setAttribute("aria-label", t("login.report_reason"));
    reasons.forEach(function (reason) {
      var label = el("label", "bl-check");
      var input = el("input");
      input.type = "radio";
      input.name = "bl-reason";
      input.value = reason[0];
      label.appendChild(input);
      label.appendChild(el("span", "", reason[1]));
      choice.appendChild(label);
    });
    inner.appendChild(el("p", "", t("login.report_reason")));
    inner.appendChild(choice);
    var text = el("textarea");
    text.maxLength = 500;
    text.rows = 4;
    text.placeholder = t("login.report_text_hint");
    inner.appendChild(field(t("login.report_text"), text));
    var error = el("p", "bl-err");
    inner.appendChild(
      action(
        t("login.report_send"),
        async function () {
          var picked = inner.querySelector("input[name='bl-reason']:checked");
          if (!picked) throw new Error(t("login.report_pick"));
          var sent = { session: session, app: app, name: siteName, reason: picked.value, text: text.value.replace(/\r\n/g, "\n") };
          if (windowMode && opener) sent.origin = opener.origin;
          try {
            var answer = await call("report", sent);
            reportDone(answer.duplicate === true);
          } catch (problem) {
            if (problem && problem.code === "NO_SESSION") {
              logout();
              closeDialog();
              if (windowMode) {
                reportShown = false;
                windowNext();
              } else {
                reporting = true;
                openDialog();
              }
              return;
            }
            if (problem && problem.code === "ORIGIN_NOT_ALLOWED") throw new Error(t("login.window_refused", { net: netName || "–" }));
            throw problem;
          }
        },
        error,
      ),
    );
    inner.appendChild(error);
    closer(inner, t("login.cancel"));
  }

  function reportDone(duplicate) {
    var inner = box(t("login.report_sent_title"));
    inner.setAttribute("data-report-done", "");
    inner.appendChild(el("p", "", duplicate ? t("login.report_duplicate") : t("login.report_thanks", { net: netName || "–" })));
    closer(inner);
  }

  function closeDialog() {
    polling++;
    if (dialog) dialog.remove();
    dialog = null;
    if (asked && !session) ping();
    asked = false;
    // "Report" without a session: once the login is done (and a new recovery code noted), the report dialog.
    if (reporting && !holding) {
      reporting = false;
      if (session) setTimeout(reportDialog, 0);
    }
  }

  // The user closes a dialog: in the login window that closes the window too (nothing was handed back).
  function dismiss() {
    closeDialog();
    if (windowMode && !granted) window.close();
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
          problem && problem.name === "NotAllowedError" ? t("login.cancelled") : (problem && problem.message) || t("login.error");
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
    box.setAttribute("aria-label", t("login.title"));
    dialog.appendChild(box);
    box.appendChild(el("h2", "", t("login.title")));
    var error = el("p", "bl-err");
    if (!supported()) {
      box.appendChild(el("p", "", t("login.no_passkeys")));
    } else {
      box.appendChild(el("p", "bl-muted", t("login.intro")));
      var keep = el("input");
      keep.type = "checkbox";
      keep.checked = remember;
      keep.addEventListener("change", function () {
        remember = keep.checked;
      });
      var keepLabel = el("label", "bl-check");
      keepLabel.appendChild(keep);
      keepLabel.appendChild(document.createTextNode(t("login.stay")));
      box.appendChild(keepLabel);
      box.appendChild(action(t("login.with_passkey"), signIn, error));
      box.appendChild(el("h3", "", t("login.new_account")));
      var name = el("input");
      name.maxLength = 40;
      name.autocomplete = "nickname";
      box.appendChild(field(t("login.display_name"), name));
      box.appendChild(
        action(
          t("login.create_account"),
          function () {
            var text = name.value.trim();
            if (!text) throw new Error(t("login.enter_name"));
            return register(text);
          },
          error,
        ),
      );
      var pair = el("details", "bl-more");
      pair.appendChild(el("summary", "", t("login.pair_summary")));
      pair.appendChild(el("p", "bl-muted", t("login.pair_hint")));
      var pairCode = el("input");
      pairCode.maxLength = 12;
      pairCode.spellcheck = false;
      pairCode.autocomplete = "off";
      var label = el("input");
      label.maxLength = 40;
      label.value = t("login.new_device");
      pair.appendChild(field(t("login.code"), pairCode));
      pair.appendChild(field(t("login.device_name"), label));
      pair.appendChild(
        action(
          t("login.connect"),
          function () {
            return joinAccount(pairCode.value, label.value.trim() || t("login.new_device"));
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
      var origins = movedFrom();
      if (origins.length) {
        var move = el("details", "bl-more");
        move.appendChild(el("summary", "", t("login.move_summary")));
        move.appendChild(el("p", "bl-muted", t("login.move_hint")));
        origins.forEach(function (from) {
          var link = el("a", "bl-btn", t("login.move_from", { host: from.host }));
          link.href = from.href;
          link.rel = "noreferrer";
          move.appendChild(link);
        });
        box.appendChild(move);
      }
      var more = el("details", "bl-more");
      more.appendChild(el("summary", "", t("login.recover_summary")));
      var account = el("input");
      account.maxLength = 40;
      account.spellcheck = false;
      var code = el("input");
      code.maxLength = 40;
      code.spellcheck = false;
      more.appendChild(field(t("login.account_id"), account));
      more.appendChild(field(t("login.recovery_code"), code));
      more.appendChild(
        action(
          t("login.new_passkey"),
          function () {
            return recover(account.value, code.value);
          },
          error,
        ),
      );
      box.appendChild(more);
    }
    box.appendChild(error);
    var close = el("button", "bl-link bl-close", t("login.close"));
    close.type = "button";
    close.addEventListener("click", dismiss);
    box.appendChild(close);
    document.body.appendChild(dialog);
  }

  // Where a device may move here from (docs/11 §21): the move page of the other holders of the accounts (`move_from`,
  // plain https addresses of their cards, at most 4), with this website to come back to.
  function movedFrom() {
    var list = info && Array.isArray(info.move_from) ? info.move_from.slice(0, 4) : [];
    var name = location.pathname.match(/\/web\/([a-z0-9-]{1,40})\/?$/);
    var site = name ? "?site=" + name[1] : "";
    var out = [];
    list.forEach(function (base) {
      if (typeof base !== "string" || !/^https:\/\/[^\s"'<>\\`]+$/.test(base)) return;
      var host = "";
      try {
        host = new URL(base).host;
      } catch (ignored) {
        return;
      }
      out.push({ host: host, href: base.replace(/\/+$/, "") + "/login/move" + site });
    });
    return out;
  }

  // The network's login node elsewhere (docs/11 §18, §23): only a plain https address of its card (http only for
  // localhost, in tests), without a trailing `/` - or "".
  function loginBase() {
    var base = info && typeof info.login_url === "string" ? info.login_url : "";
    var plain = /^(https:\/\/[^\s"'<>\\`]+|http:\/\/localhost(:[0-9]{1,5})?(\/[^\s"'<>\\`]*)?)$/;
    return plain.test(base) ? base.replace(/\/+$/, "") : "";
  }

  function loginOrigin() {
    try {
      return new URL(loginBase()).origin;
    } catch (ignored) {
      return "";
    }
  }

  // Login is not possible: the login node has no address, or the network has none yet (docs/11 §18.2).
  function elsewhereDialog() {
    var inner = box(t("login.title"));
    if (info && info.login_node === "elsewhere") {
      inner.appendChild(el("p", "bl-err", t("login.no_address")));
      inner.appendChild(el("p", "bl-muted", t("login.no_address_hint")));
    } else {
      inner.appendChild(el("p", "bl-err", t("login.not_set_up")));
      inner.appendChild(el("p", "bl-muted", t("login.not_set_up_hint")));
    }
    closer(inner);
  }

  // --- The frame at another node (docs/11 §23) ---

  // The kept website key ("stay logged in"): only this page touches it, under this frame's app - never the website's
  // page storage (bridge4.site.…), which can not reach it.
  function loginStorage() {
    return window.localStorage;
  }

  function keptKey() {
    if (!SITE_APP.test(app)) return null;
    try {
      var kept = JSON.parse(loginStorage().getItem(KEY_PREFIX + app) || "null");
      if (kept && KEY.test(kept.key) && typeof kept.exp === "number" && kept.exp > Date.now()) {
        return { key: kept.key, exp: kept.exp };
      }
    } catch (ignored) {
      // no storage here, or damaged: not remembered
    }
    return null;
  }

  function keepKey() {
    if (!site || !SITE_APP.test(app)) return;
    try {
      loginStorage().setItem(KEY_PREFIX + app, JSON.stringify({ key: site.key, exp: site.exp }));
    } catch (ignored) {
      // no storage here: logged in until the page goes
    }
  }

  function dropKey() {
    if (!SITE_APP.test(app)) return;
    try {
      loginStorage().removeItem(KEY_PREFIX + app);
    } catch (ignored) {
      // nothing kept
    }
  }

  // An answer with a user, a name and a token, each in its form (as the SDK checks them).
  function validToken(data) {
    return (
      !!data &&
      typeof data.user === "string" &&
      USER.test(data.user) &&
      typeof data.name === "string" &&
      data.name.length >= 1 &&
      data.name.length <= 40 &&
      typeof data.token === "string" &&
      TOKEN.test(data.token) &&
      typeof data.exp === "number" &&
      isFinite(data.exp)
    );
  }

  function forgetSite() {
    site = null;
    cached = null;
    who = null;
    dropKey();
    bar();
  }

  // An app token from the website key (a new one 5 minutes before the old ends) - null without a key. A key the login
  // node refuses is forgotten; an unreachable login node keeps it for next time.
  async function siteToken() {
    if (!site) return null;
    if (cached && cached.exp - 5 * 60 * 1000 >= Date.now()) return cached;
    try {
      var answer = await siteCall("site", { key: site.key, app: app });
      if (!validToken(answer)) throw new Error(t("login.error"));
      cached = { user: answer.user, name: answer.name, token: answer.token, exp: answer.exp };
      who = { name: answer.name };
      return cached;
    } catch (error) {
      if (error && (error.status === 400 || error.status === 401 || error.status === 403)) forgetSite();
      else cached = null;
      return null;
    }
  }

  async function tellSite(port, ask) {
    var known = await siteToken();
    if (known) {
      port.postMessage({ bridge: "login", user: known.user, name: known.name, token: known.token, exp: known.exp });
      return;
    }
    port.postMessage({ bridge: "login", user: null });
    if (ask) {
      windowReport = false;
      openWindow();
    }
  }

  // Opens the login node's window (a click, or the website asking right after one). Blocked: a dialog whose button
  // opens it.
  function openWindow() {
    var base = loginBase();
    if (!base) {
      elsewhereDialog();
      return;
    }
    if (loginWindow && !loginWindow.closed) {
      try {
        loginWindow.focus();
      } catch (ignored) {
        // gone meanwhile
      }
      return;
    }
    windowNonce = b64(crypto.getRandomValues(new Uint8Array(16)));
    var opened = null;
    try {
      opened = window.open(base + "/login/window", "_blank", "popup,width=460,height=720");
    } catch (ignored) {
      opened = null;
    }
    if (!opened) {
      windowDialog();
      return;
    }
    loginWindow = opened;
    closeDialog();
  }

  function windowDialog() {
    var inner = box(windowReport ? t("login.report") : t("login.title"));
    inner.appendChild(
      el("p", "", windowReport ? t("login.report_window_intro", { net: netName || "–" }) : t("login.window_intro", { net: netName || "–" })),
    );
    var go = el("button", "bl-btn", t("login.log_in"));
    go.type = "button";
    go.addEventListener("click", openWindow);
    inner.appendChild(go);
    closer(inner);
  }

  function siteLogout() {
    if (site) siteCall("site/end", { key: site.key }).catch(function () {});
    forgetSite();
    ping();
  }

  // Only the window this page opened, only from the login node's origin: "ready" gets the website, the nonce and
  // (implicitly, as the message's origin) this page's origin; the answer must carry the nonce and a key in its form.
  function fromWindow(event) {
    if (!viaWindow || !loginWindow || event.source !== loginWindow || event.origin !== loginOrigin()) return;
    var data = event.data;
    if (!data || typeof data !== "object" || data.bridge !== "login-window") return;
    if (data.ready === true) {
      var hello = { bridge: "login-window", app: app, name: siteName, nonce: windowNonce };
      if (windowReport) hello.report = true;
      loginWindow.postMessage(hello, loginOrigin());
      return;
    }
    if (!windowNonce || data.nonce !== windowNonce) return;
    if (typeof data.key !== "string" || !KEY.test(data.key) || typeof data.key_exp !== "number") return;
    if (!validToken(data)) return;
    site = { key: data.key, exp: data.key_exp };
    cached = { user: data.user, name: data.name, token: data.token, exp: data.exp };
    who = { name: data.name };
    if (data.remember === true) keepKey();
    else dropKey();
    loginWindow = null;
    windowNonce = "";
    bar();
    ping();
  }

  // A key kept from last time: logged in again if the login node still takes it.
  function resumeSite() {
    site = keptKey();
    if (!site) return Promise.resolve();
    return siteToken().then(function () {
      bar();
      ping();
    });
  }

  // --- The login window at the login node (docs/11 §23) ---

  function hostOf(origin) {
    try {
      return new URL(origin).host;
    } catch (ignored) {
      return origin;
    }
  }

  // The window's lines: for which website on which address, and one status line.
  function windowShow(text, problem) {
    root.textContent = "";
    if (opener) {
      var whom = { site: siteName, host: hostOf(opener.origin) };
      var line = opener.report
        ? t("login.window_report_for", whom)
        : opener.via
          ? t("login.window_for_browser", whom)
          : t("login.window_for", whom);
      root.appendChild(el("p", "", line));
    }
    if (text) root.appendChild(el("p", problem ? "bl-err" : "bl-muted", text));
  }

  // The next step once everything is known: log in, or hand the key back, or (opened directly) send the visitor back.
  function windowNext() {
    if (!started || granted || holding) return;
    if (window.opener && !opener && !direct) return; // the frame's hello is on its way
    if (!session) {
      if (!dialog) openDialog();
      return;
    }
    if (opener && opener.report) {
      // Report mode (docs/11 §25.5): the report dialog instead of a key - nothing goes back to the opener.
      if (!reportShown) {
        reportShown = true;
        windowShow("");
        // Just logged in: the login dialog closes first, then the report dialog follows (closeDialog).
        if (dialog) reporting = true;
        else reportDialog();
      }
    } else if (opener) grant();
    else windowShow(t("login.window_back"));
  }

  async function grant() {
    if (granting || granted || !opener) return;
    granting = true;
    windowShow(t("login.window_working"));
    try {
      var asked = {
        session: session,
        app: app,
        name: siteName,
        origin: opener.origin,
        credential_id: mine || "",
        remember: remember,
      };
      if (opener.via) asked.via = opener.via;
      var answer = await call("window", asked);
      granted = true;
      // Only to the origin the browser named - if the opener is somewhere else by now, it gets nothing.
      opener.source.postMessage(
        {
          bridge: "login-window",
          nonce: opener.nonce,
          key: answer.key,
          key_exp: answer.key_exp,
          token: answer.token,
          user: answer.user,
          name: answer.name,
          exp: answer.exp,
          remember: remember,
        },
        opener.origin,
      );
      windowShow(t("login.window_done"));
      setTimeout(function () {
        window.close();
      }, 400);
    } catch (problem) {
      if (problem && problem.code === "CONSENT_NEEDED") {
        windowShow("");
        consentDialog();
      } else if (problem && problem.code === "ORIGIN_NOT_ALLOWED") {
        windowShow(t("login.window_refused", { net: netName || "–" }), true);
      } else if (problem && problem.code === "NO_SESSION") {
        logout();
        windowShow("");
        windowNext();
      } else {
        windowShow((problem && problem.message) || t("login.error"), true);
      }
    } finally {
      granting = false;
    }
  }

  // The frame that opened this window says which website it shows; its origin is the one the browser names. Only the
  // first hello of the opener counts.
  function fromOpener(event) {
    if (opener || !window.opener || event.source !== window.opener) return;
    var data = event.data;
    if (!data || typeof data !== "object" || data.bridge !== "login-window") return;
    if (typeof data.app !== "string" || !APP_ID.test(data.app)) return;
    if (typeof data.name !== "string" || !SITE_NAME.test(data.name)) return;
    if (typeof data.nonce !== "string" || !NONCE.test(data.nonce)) return;
    if (typeof event.origin !== "string" || !ORIGIN.test(event.origin)) return;
    if (data.report !== undefined && data.report !== true) return;
    // Report mode is for public pages; the Bridge-Browser reports through BridgeControll (docs/11 §25.5).
    if (data.report === true && data.via !== undefined) return;
    // The Bridge-Browser vouches for its page with a request the login node checks; nobody else sends one.
    var via = null;
    if (data.via !== undefined) {
      if (!LOCAL.test(event.origin) || !data.via || typeof data.via !== "object" || Array.isArray(data.via)) return;
      try {
        if (JSON.stringify(data.via).length > MAX_VIA) return;
      } catch (ignored) {
        return;
      }
      via = data.via;
    }
    opener = { source: event.source, origin: event.origin, nonce: data.nonce, via: via, report: data.report === true };
    app = data.app;
    siteName = data.name;
    windowShow("");
    windowNext();
  }

  function startWindow() {
    window.addEventListener("message", fromOpener);
    var tries = 0;
    (function hello() {
      if (opener || !window.opener) return;
      try {
        window.opener.postMessage({ bridge: "login-window", ready: true }, "*"); // nothing secret in it
      } catch (ignored) {
        return;
      }
      if (++tries < 6) setTimeout(hello, 500);
    })();
    setTimeout(function () {
      if (!opener) {
        direct = true;
        windowNext();
      }
    }, 3000);
    call("info")
      .then(function (answer) {
        info = answer;
        if (!info.enabled) {
          windowShow(info.login_node === "none" ? t("login.not_set_up") : t("login.window_not_here"), true);
          return null;
        }
        // Still remembered at this login node? Then this device chose "stay logged in" before.
        return call("resume", {}, true)
          .then(function (resumed) {
            mine = resumed.credential_id;
            remember = true;
            return loggedIn(resumed);
          })
          .catch(function () {})
          .then(function () {
            started = true;
            if (opener || !window.opener) windowShow("");
            windowNext();
          });
      })
      .catch(function () {
        windowShow(t("login.error"), true);
      });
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
    var close = el("button", "bl-link bl-close", text || t("login.close"));
    close.type = "button";
    close.addEventListener("click", dismiss);
    inner.appendChild(close);
    return close;
  }

  // B: joins with a code, makes its own passkey, shows the check digits and waits for the other device.
  async function joinAccount(codeText, label) {
    var joinedAnswer = await call("pair/join", { code: codeText, label: label });
    var made = await newPasskey(joinedAnswer.name || label, unb64(joinedAnswer.challenge));
    made.ticket = joinedAnswer.ticket;
    var offered = await call("pair/offer", made);
    var inner = box(t("login.confirm"));
    inner.appendChild(el("p", "", t("login.confirm_text")));
    inner.appendChild(el("p", "bl-big", offered.check.split("").join(" ")));
    var state = el("p", "bl-muted", t("login.waiting"));
    inner.appendChild(state);
    closer(inner, t("login.cancel"));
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
          throw new Error(answer.state === "cancelled" ? t("login.refused") : t("login.expired"));
        }
      }
    } catch (problem) {
      state.textContent = (problem && problem.message) || t("login.error");
      state.className = "bl-err";
    }
  }

  function day(ms) {
    return new Date(ms).toLocaleDateString(t("login.locale"));
  }

  async function devicesDialog() {
    var inner = box(t("login.devices_title"));
    var error = el("p", "bl-err");
    var list = el("div", "bl-devs");
    inner.appendChild(list);
    var siteList = el("div", "bl-devs");
    async function load(answer) {
      var data = answer || (await call("devices", { session: session }));
      list.textContent = "";
      data.devices.forEach(function (device) {
        var row = el("div", "bl-dev");
        var text = el("span", "", device.id === mine ? t("login.this_device", { name: device.label }) : device.label);
        row.appendChild(text);
        row.appendChild(el("span", "bl-muted", day(device.added)));
        if (data.devices.length > 1) {
          row.appendChild(
            action(
              t("login.remove"),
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
      if (!sites.length) siteList.appendChild(el("p", "bl-muted", t("login.no_sites")));
      sites.forEach(function (site) {
        var row = el("div", "bl-dev");
        row.setAttribute("data-site", site.app);
        row.appendChild(el("span", "", site.app === app ? t("login.this_site", { name: site.label }) : site.label));
        row.appendChild(el("span", "bl-muted", day(site.at)));
        row.appendChild(
          action(
            t("login.revoke"),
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
      error.textContent = (problem && problem.message) || t("login.error");
    }
    inner.appendChild(action(t("login.add_device"), pairingDialog, error));
    inner.appendChild(el("h3", "", t("login.sites_title")));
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
    svg.setAttribute("aria-label", t("login.qr"));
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
    var inner = box(t("login.add_device"));
    var shown = el("div", "");
    shown.appendChild(el("p", "", t("login.pair_start")));
    shown.appendChild(el("p", "bl-big", started.code));
    shown.appendChild(qrPicture(started.qr));
    inner.appendChild(shown);
    var state = el("p", "bl-muted", "");
    inner.appendChild(state);
    var error = el("p", "bl-err");
    var choice = el("div", "bl-choice");
    inner.appendChild(choice);
    inner.appendChild(error);
    var cancel = closer(inner, t("login.cancel"));
    var mineNow = ++polling;
    try {
      await watchPairing(mineNow, started, { state: state, shown: shown, choice: choice, error: error, cancel: cancel });
    } catch (problem) {
      error.textContent = (problem && problem.message) || t("login.error");
    }
  }

  async function watchPairing(mineNow, started, parts) {
    var state = parts.state;
    var choice = parts.choice;
    while (mineNow === polling) {
      var left = Math.max(0, Math.round((started.exp - Date.now()) / 1000));
      state.textContent = t("login.valid_for", { time: Math.floor(left / 60) + ":" + String(left % 60).padStart(2, "0") });
      var status = await call("pair/status", { session: session, code: started.code });
      if (mineNow !== polling) return;
      if (status.state === "expired" || status.state === "cancelled") {
        state.textContent = t("login.expired");
        return;
      }
      if (status.state === "offered") {
        state.textContent = "";
        parts.shown.remove();
        choice.textContent = "";
        choice.appendChild(el("p", "", t("login.offered", { name: status.label })));
        choice.appendChild(el("p", "bl-big", status.check.split("").join(" ")));
        choice.appendChild(
          action(
            t("login.yes_add"),
            async function () {
              var signed = await approval(status.challenge);
              await call("pair/approve", joined({ session: session, code: started.code }, signed));
              choice.textContent = "";
              choice.appendChild(el("p", "", t("login.added")));
              parts.cancel.remove();
              var done = el("button", "bl-btn", t("login.done"));
              done.type = "button";
              done.addEventListener("click", devicesDialog);
              choice.appendChild(done);
            },
            parts.error,
          ),
        );
        var no = el("button", "bl-link bl-close", t("login.no_refuse"));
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
    box.appendChild(el("h2", "", t("login.recovery_code")));
    box.appendChild(el("p", "", t("login.code_hint")));
    box.appendChild(el("p", "bl-muted", t("login.account_id")));
    box.appendChild(el("p", "bl-code", account));
    box.appendChild(el("p", "bl-muted", t("login.code")));
    box.appendChild(el("p", "bl-code", grouped(b32(code))));
    if (navigator.clipboard) {
      var copy = el("button", "bl-link bl-close", t("login.copy"));
      copy.type = "button";
      copy.addEventListener("click", function () {
        var text = t("login.copy_text", { account: account, code: grouped(b32(code)) });
        navigator.clipboard.writeText(text).then(
          function () {
            copy.textContent = t("login.copied");
          },
          function () {
            copy.textContent = t("login.copy_failed");
          },
        );
      });
      box.appendChild(copy);
    }
    var done = el("button", "bl-btn", t("login.noted"));
    done.type = "button";
    done.addEventListener("click", function () {
      asked = false;
      holding = false;
      closeDialog();
      // The website asked for the login: now it asks again (and the consent question follows).
      if (wanted && session) ping();
      if (windowMode) windowNext();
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

  // The browser storage for the app's values (never the login's: loginStorage keeps only the website key, docs/11 §23).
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

  // The login window has no frame: it only logs in for its opener.
  if (windowMode) {
    startWindow();
    return;
  }

  // The login node's window (docs/11 §23) - checked in fromWindow.
  window.addEventListener("message", fromWindow);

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
    if (viaWindow) {
      tellSite(port, data.ask === true);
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

  // A QR code of a pairing (…#koppeln=CODE): take the code, forget the hash, open "Connect".
  if (location.hash.indexOf("#koppeln=") === 0) {
    pairFromLink = decodeURIComponent(location.hash.slice(9)).slice(0, 12);
    history.replaceState(null, "", location.pathname + location.search);
  }

  call("info")
    .then(function (answer) {
      info = answer;
      if (!info.enabled && info.login_node === "elsewhere" && loginBase()) {
        // The login node is elsewhere: its window logs in, the visitor stays here (docs/11 §23).
        viaWindow = true;
        bar();
        ping();
        return resumeSite();
      }
      if (!info.enabled && (info.login_node === "none" || info.login_node === "elsewhere")) {
        // Not here and no way there: the warning (docs/11 §18).
        root.textContent = "";
        var other = el("button", "bl-link", info.login_node === "none" ? t("login.not_set_up_button") : t("login.log_in"));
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
