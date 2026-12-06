"use strict";

(() => {
  const decode = value => Uint8Array.from(
    atob(value.replace(/-/g, "+").replace(/_/g, "/")),
    byte => byte.charCodeAt(0),
  );
  const encode = value => btoa(String.fromCharCode(...new Uint8Array(value)))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");

  async function post(path, body) {
    const response = await fetch(path, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", "Accept": "application/json" },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    if (!response.ok) throw new Error(String(response.status));
    if (response.status !== 204) return response.json();
  }

  async function register() {
    const options = await post("/account/passkeys/start", {});
    const credential = await navigator.credentials.create({
      publicKey: {
        challenge: decode(options.challenge),
        rp: { id: options.rp_id, name: "Sinete" },
        user: {
          id: decode(options.user_handle),
          name: options.display_name,
          displayName: options.display_name,
        },
        pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        excludeCredentials: options.exclude.map(id => ({ type: "public-key", id: decode(id) })),
        authenticatorSelection: { residentKey: "preferred", userVerification: "required" },
        timeout: 60000,
        attestation: "none",
      },
    });
    if (!credential) throw new Error("cancelled");
    return post("/account/passkeys", {
      client_data_json: encode(credential.response.clientDataJSON),
      attestation_object: encode(credential.response.attestationObject),
    });
  }

  async function approve(button) {
    const { approvalId, approvalChallenge, approvalRpId, approvalCredentials } = button.dataset;
    const assertion = await navigator.credentials.get({
      publicKey: {
        challenge: decode(approvalChallenge),
        rpId: approvalRpId,
        allowCredentials: JSON.parse(approvalCredentials)
          .map(id => ({ type: "public-key", id: decode(id) })),
        timeout: 60000,
        userVerification: "required",
      },
    });
    if (!assertion) throw new Error("cancelled");
    return post("/approvals/" + encodeURIComponent(approvalId) + "/approve", {
      credential_id: encode(assertion.rawId),
      authenticator_data: encode(assertion.response.authenticatorData),
      client_data_json: encode(assertion.response.clientDataJSON),
      signature: encode(assertion.response.signature),
      user_handle: assertion.response.userHandle ? encode(assertion.response.userHandle) : null,
    });
  }

  const status = document.querySelector("[data-approval-status]");
  if (!status) return;
  for (const button of document.querySelectorAll(
    "[data-approval-register], [data-approval-id], [data-approval-apply], [data-passkey-propose]",
  )) {
    button.addEventListener("click", async () => {
      button.disabled = true;
      const apply = button.dataset.approvalApply;
      const propose = button.dataset.passkeyPropose;
      status.textContent = apply ? "Aplicando a proposta."
        : propose ? "Enviando o pedido ao quórum." : "Confirme na janela da passkey.";
      try {
        if (propose) {
          await post(
            "/account/passkeys/" + encodeURIComponent(button.dataset.passkeyCredential) + "/proposals",
            { action: propose },
          );
        } else if (apply) await post("/approvals/" + encodeURIComponent(apply) + "/apply", {});
        else if (!window.PublicKeyCredential) throw new Error("unsupported");
        else if (button.hasAttribute("data-approval-register")) await register();
        else await approve(button);
        window.location.reload();
      } catch (error) {
        status.textContent = error.message === "409"
          ? "A proposta mudou ou está aguardando aplicação. Atualize a página para conferir."
          : "A confirmação não foi concluída. Confira a passkey e a sessão e tente novamente.";
        button.disabled = false;
      }
    });
  }
})();
