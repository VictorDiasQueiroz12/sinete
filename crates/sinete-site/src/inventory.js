"use strict";

(() => {
    const inventory = document.querySelector("#certificate-inventory");
    if (!inventory) return;

    const receiptKey = "sinete-certificate-result";
    const receipts = new Map([
        ["a1-create", "A1 importado. O certificado aguarda liberação."],
        ["a1-update", "A1 substituído. O certificado aguarda liberação."],
        ["a1-delete", "A1 excluído."],
        ["a3-create", "Referência A3 cadastrada."],
        ["a3-update", "Referência A3 atualizada."],
        ["a3-delete", "Referência A3 excluída."],
    ]);
    let activeUpload = null;
    let saving = false;

    function showFeedback(container, message, state, signIn = false) {
        const feedback = container.querySelector(".inventory-feedback");
        feedback.textContent = message;
        feedback.dataset.state = state;
        if (signIn) {
            const link = document.createElement("a");
            link.href = "/";
            link.textContent = "Entrar novamente";
            feedback.append(" ", link);
        }
        return feedback;
    }

    function reportFormError(form, error) {
        const feedback = showFeedback(form, error.message, "error", error.cause === 401);
        if (form.closest("dialog")?.open === false) {
            return showFeedback(inventory, error.message, "error", error.cause === 401);
        }
        return feedback;
    }

    let receipt;
    try {
        receipt = receipts.get(sessionStorage.getItem(receiptKey));
        sessionStorage.removeItem(receiptKey);
    } catch {
        // The inventory also works when browser storage is disabled.
    }
    if (receipt) {
        const feedback = showFeedback(inventory, receipt, "success");
        window.addEventListener("load", () => feedback.focus(), { once: true });
    }

    function reloadWithReceipt(form) {
        try {
            sessionStorage.setItem(receiptKey, form.dataset.certificateOperation);
        } catch {
            // Refresh authoritative inventory even without a receipt.
        }
        if (location.hash) history.replaceState(null, "", location.pathname + location.search);
        location.reload();
    }

    async function postJson(path, data, upstreamErrors = {}) {
        const headers = new Headers({ "Content-Type": "application/json" });
        const context = document.querySelector("[data-session-context]")?.dataset.sessionContext;
        if (context) headers.set("X-Sinete-Workspace", context);
        let response;
        try {
            response = await fetch(path, {
                method: "POST",
                mode: "cors",
                credentials: "same-origin",
                cache: "no-store",
                redirect: "error",
                headers,
                body: JSON.stringify(data),
            });
        } catch {
            throw new Error("O console está indisponível. Tente novamente.");
        }
        if (!response.ok) {
            if (response.status === 401 || response.status === 403) {
                document.dispatchEvent(new Event("sinete-session-check"));
            }
            if (response.headers.get("X-Sinete-Auth-Result") === "assurance-required") {
                throw new Error("Confirme sua identidade para continuar. Sua sessão continua ativa.", {
                    cause: response.status,
                });
            }
            const messages = {
                400: "Confira os campos e tente novamente.",
                401: "Sua sessão expirou.",
                403: "Você precisa de acesso administrativo para continuar.",
                409: "O registro mudou. Atualize a página e tente novamente.",
                422: "Confira os campos e tente novamente.",
            };
            const message = upstreamErrors[response.status] || messages[response.status]
                || "O console não conseguiu concluir a operação.";
            throw new Error(message, { cause: response.status });
        }
        return response;
    }

    function a1GrantRequest(form, operation) {
        const request = { operation };
        if (operation !== "create") {
            request.id = form.dataset.id;
            request.version_id = form.dataset.version;
        }
        if (operation !== "delete") {
            request.label = form.elements.namedItem("label").value;
        }
        return request;
    }

    async function issueGrant(request) {
        const ticket = await postJson("/certificates/a1/grant", request);
        const { grant } = await ticket.json();
        if (typeof grant !== "string" || !/^[a-f0-9]{64}$/.test(grant)) {
            throw new Error("O console não retornou uma autorização válida.");
        }
        return grant;
    }

    function vaultUrl(path) {
        const { vaultOrigin } = inventory.dataset;
        if (!vaultOrigin) {
            throw new Error("Configure o endereço do cofre para gerenciar certificados A1.");
        }
        return new URL(path, vaultOrigin);
    }

    function finishUpload(upload) {
        window.clearInterval(upload.watch);
        upload.button.disabled = false;
        activeUpload = null;
        delete inventory.dataset.a1UploadActive;
    }

    function openUpload(form, button, operation) {
        const address = vaultUrl("/a1/upload");
        const request = a1GrantRequest(form, operation);
        const popup = window.open(address, "_blank", "popup,width=620,height=700");
        if (!popup) {
            throw new Error("Permita que o Sinete abra a janela do cofre e tente novamente.");
        }

        button.disabled = true;
        showFeedback(form, "Conclua o envio na janela do cofre.", "info");
        const upload = { popup, origin: address.origin, request, form, button, phase: "ready" };
        activeUpload = upload;
        inventory.dataset.a1UploadActive = "true";
        upload.watch = window.setInterval(() => {
            if (activeUpload !== upload || !popup.closed) return;
            if (upload.phase !== "failed") {
                const message = upload.phase === "granted"
                    ? "A janela foi fechada. Atualize a lista para conferir o envio."
                    : "A janela foi fechada. Abra o cofre para continuar.";
                showFeedback(form, message, "info");
            }
            finishUpload(upload);
        }, 750);
    }

    window.addEventListener("message", async (event) => {
        const upload = activeUpload;
        if (!upload || event.source !== upload.popup || event.origin !== upload.origin) return;
        const type = event.data?.type;
        if (type === "sinete-a1-complete" && upload.phase === "granted") {
            finishUpload(upload);
            upload.popup.close();
            reloadWithReceipt(upload.form);
            return;
        }
        if (type === "sinete-a1-retry" && upload.phase === "granted") {
            upload.phase = "ready";
            return;
        }
        if (type !== "sinete-a1-grant-request" || upload.phase !== "ready" || upload.popup.closed) return;

        upload.phase = "requested";
        try {
            const grant = await issueGrant(upload.request);
            if (activeUpload !== upload || upload.popup.closed) return;
            upload.phase = "granted";
            upload.popup.postMessage({ type: "sinete-a1-grant", grant }, upload.origin);
        } catch (error) {
            if (activeUpload !== upload || upload.popup.closed) return;
            upload.phase = "failed";
            reportFormError(upload.form, error);
            upload.popup.postMessage({ type: "sinete-a1-grant-error" }, upload.origin);
        }
    });

    async function deleteA1(form) {
        const request = a1GrantRequest(form, "delete");
        if (inventory.dataset.a1DeleteViaConsole === "true") {
            const unconfirmed = "O cofre não confirmou a exclusão. Atualize a lista antes de tentar novamente.";
            const response = await postJson("/certificates/a1/grant", request, {
                502: unconfirmed,
                503: "O cofre está ocupado. Tente novamente em instantes.",
            });
            if (response.status !== 204) throw new Error(unconfirmed);
            return;
        }

        const address = vaultUrl("/a1");
        const grant = await issueGrant(request);
        let response;
        try {
            response = await fetch(address, {
                method: "POST",
                mode: "cors",
                credentials: "omit",
                cache: "no-store",
                redirect: "error",
                referrerPolicy: "no-referrer",
                headers: { Authorization: "Bearer " + grant },
            });
        } catch {
            throw new Error("O navegador não conseguiu se conectar ao cofre.");
        }
        if (!response.ok) {
            const messages = {
                401: "A autorização expirou. Tente novamente.",
                403: "A autorização expirou ou já foi usada. Tente novamente.",
                409: "O registro mudou. Atualize a página e tente novamente.",
                429: "O cofre está ocupado. Tente novamente em instantes.",
                503: "O cofre está ocupado. Tente novamente em instantes.",
            };
            throw new Error(messages[response.status] || "O cofre não conseguiu excluir o certificado.");
        }
    }

    async function a3(form, operation) {
        const data = {};
        let path = "/certificates/a3";
        if (operation !== "create") {
            path += "/" + encodeURIComponent(form.dataset.id) + "/" + operation;
            data.revision = form.dataset.revision;
        }
        if (operation !== "delete") {
            data.label = form.elements.namedItem("label").value;
            data.reference = form.elements.namedItem("reference").value;
        }
        await postJson(path, data);
    }

    inventory.addEventListener("click", async (event) => {
        const opener = event.target.closest("button[data-open-certificate-dialog]");
        if (opener) {
            const dialog = document.getElementById(opener.getAttribute("aria-controls"));
            opener.focus({ preventScroll: true });
            dialog.showModal();
            return;
        }
        const closer = event.target.closest("button[data-close-certificate-dialog]");
        if (closer) {
            closer.closest("dialog").close();
            return;
        }

        const button = event.target.closest("button[data-copy-fingerprint]");
        const fingerprint = button?.closest(".inventory-fingerprint")?.querySelector("code");
        if (!fingerprint) return;
        const metadata = button.closest(".inventory-metadata");

        try {
            await navigator.clipboard.writeText(fingerprint.textContent);
            showFeedback(metadata, "Impressão digital copiada.", "success");
        } catch {
            showFeedback(metadata, "Selecione a impressão digital para copiar.", "info");
        }
    });

    inventory.addEventListener("submit", async (event) => {
        const form = event.target;
        event.preventDefault();
        if (!(form instanceof HTMLFormElement) || !form.dataset.certificateOperation) return;
        const button = form.querySelector("button[type=submit]");
        if (!button || button.disabled) return;
        if (activeUpload) {
            if (!activeUpload.popup.closed) {
                showFeedback(form, "Conclua ou feche o envio que já está aberto no cofre.", "info").focus();
                return;
            }
            finishUpload(activeUpload);
        }
        if (saving) {
            showFeedback(form, "Aguarde a operação em andamento.", "info").focus();
            return;
        }
        const [kind, operation] = form.dataset.certificateOperation.split("-");
        if (operation === "delete") {
            const label = form.closest(".inventory-record").querySelector(".inventory-record-title").textContent;
            const item = kind === "a1" ? "o A1" : "a referência A3";
            if (!window.confirm(`Excluir ${item} “${label}” do Sinete?`)) return;
        }

        if (kind === "a1" && operation !== "delete") {
            try {
                openUpload(form, button, operation);
            } catch (error) {
                reportFormError(form, error).focus();
            }
            return;
        }

        saving = true;
        button.disabled = true;
        showFeedback(form, operation === "delete" ? "Excluindo…" : "Salvando…", "info");
        try {
            await (kind === "a1" ? deleteA1(form) : a3(form, operation));
            reloadWithReceipt(form);
        } catch (error) {
            reportFormError(form, error).focus();
            saving = false;
            button.disabled = false;
        }
    });
})();
