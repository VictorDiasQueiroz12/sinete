// Sinete console: passkeys (WebAuthn) for forms marked data-passkey.
//
// Served from /assets under a content-hashed name, so the CSP stays
// `script-src 'self'`; no inline code, no eval. The server renders every
// option (challenge, RP ID, credential ids) as data attributes; this script
// only calls navigator.credentials and copies the result, base64url-encoded,
// into the form's hidden fields before submitting it. The server verifies
// everything.
//
//   data-passkey="get"     sign-in, second factor, approvals
//     data-challenge, data-rp-id, data-allow (space-separated ids)
//     fills credential_id, authenticator_data, client_data_json,
//     signature, user_handle
//   data-passkey="create"  registration
//     data-challenge, data-rp-id, data-rp-name, data-user-id,
//     data-user-name, data-user-display, data-exclude
//     fills client_data_json, attestation_object
(function () {
  "use strict";

  function toB64(buffer) {
    var bytes = new Uint8Array(buffer);
    var s = "";
    for (var i = 0; i < bytes.length; i++) {
      s += String.fromCharCode(bytes[i]);
    }
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function fromB64(text) {
    var s = text.replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) {
      s += "=";
    }
    var raw = atob(s);
    var out = new Uint8Array(raw.length);
    for (var i = 0; i < raw.length; i++) {
      out[i] = raw.charCodeAt(i);
    }
    return out;
  }

  function ids(list) {
    return (list || "")
      .split(" ")
      .filter(function (x) { return x.length > 0; })
      .map(function (id) { return { type: "public-key", id: fromB64(id) }; });
  }

  function set(form, name, value) {
    var field = form.querySelector('input[name="' + name + '"]');
    if (field) {
      field.value = value;
    }
  }

  function fail(form) {
    var note = form.querySelector("[data-passkey-error]");
    if (note) {
      note.hidden = false;
    }
    var button = form.querySelector("button[type=submit]");
    if (button) {
      button.disabled = false;
    }
  }

  function get(form) {
    var d = form.dataset;
    return navigator.credentials.get({
      publicKey: {
        challenge: fromB64(d.challenge),
        rpId: d.rpId,
        allowCredentials: ids(d.allow),
        userVerification: "required",
        timeout: 120000
      }
    }).then(function (cred) {
      var r = cred.response;
      set(form, "credential_id", toB64(cred.rawId));
      set(form, "authenticator_data", toB64(r.authenticatorData));
      set(form, "client_data_json", toB64(r.clientDataJSON));
      set(form, "signature", toB64(r.signature));
      set(form, "user_handle", r.userHandle ? toB64(r.userHandle) : "");
    });
  }

  function create(form) {
    var d = form.dataset;
    return navigator.credentials.create({
      publicKey: {
        challenge: fromB64(d.challenge),
        rp: { id: d.rpId, name: d.rpName },
        user: { id: fromB64(d.userId), name: d.userName, displayName: d.userDisplay },
        pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        excludeCredentials: ids(d.exclude),
        authenticatorSelection: { residentKey: "required", userVerification: "required" },
        attestation: "none",
        timeout: 120000
      }
    }).then(function (cred) {
      set(form, "client_data_json", toB64(cred.response.clientDataJSON));
      set(form, "attestation_object", toB64(cred.response.attestationObject));
    });
  }

  document.addEventListener("submit", function (event) {
    var form = event.target;
    if (!(form instanceof HTMLFormElement) || !form.dataset.passkey) {
      return;
    }
    event.preventDefault();
    if (!window.PublicKeyCredential || !navigator.credentials) {
      fail(form);
      return;
    }
    var button = form.querySelector("button[type=submit]");
    if (button) {
      button.disabled = true;
    }
    var run = form.dataset.passkey === "create" ? create : get;
    run(form).then(function () {
      // HTMLFormElement.submit() does not fire "submit" again.
      form.submit();
    }, function () {
      fail(form);
    });
  });
})();
