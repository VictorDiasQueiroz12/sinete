"use strict";

const MAX_FILE = 1024 * 1024;
const MAX_PASSWORD = 1024;
const consoleOrigin = document.querySelector('meta[name="sinete-console-origin"]').content;
const consoleWindow = window.opener;
const form = document.querySelector("#upload-form");
const fileInput = document.querySelector("#bundle");
const passwordInput = document.querySelector("#password");
const submit = document.querySelector("#submit");
const cancel = document.querySelector("#cancel");
const statusNode = document.querySelector("#status");
const returnActions = document.querySelector("#return-actions");
const closeButton = document.querySelector("#close");

function consoleAvailable() {
    return Boolean(consoleWindow && !consoleWindow.closed);
}

function notifyConsole(type) {
    if (!consoleAvailable()) return false;
    try {
        consoleWindow.postMessage({type}, consoleOrigin);
        return true;
    } catch {
        return false;
    }
}

function requestGrant() {
    return new Promise((resolve) => {
        function finish(result) {
            clearTimeout(timer);
            window.removeEventListener("message", onMessage);
            resolve(result);
        }

        function onMessage(event) {
            if (event.source !== consoleWindow || event.origin !== consoleOrigin) return;

            if (event.data?.type === "sinete-a1-grant-error") {
                finish({message: "O console não autorizou o envio. Confira sua sessão antes de abrir outro envio."});
            } else if (event.data?.type === "sinete-a1-grant" &&
                typeof event.data.grant === "string" && /^[a-f0-9]{64}$/.test(event.data.grant)) {
                finish({grant: event.data.grant});
            }
        }

        const timer = setTimeout(
            () => finish({message: "O console não respondeu. Volte à tela de certificados para abrir outro envio."}),
            12000,
        );
        window.addEventListener("message", onMessage);
        if (!notifyConsole("sinete-a1-grant-request")) {
            finish({message: "A janela do console foi fechada. Abra um novo envio pela tela de certificados."});
        }
    });
}

function status(message, tone = "info") {
    statusNode.dataset.tone = tone;
    statusNode.textContent = message;
}

function terminal(message, tone = "error") {
    form.reset();
    form.hidden = true;
    returnActions.hidden = false;
    closeButton.hidden = !consoleWindow;
    status(message, tone);
    statusNode.focus();
}

function fieldError(field, message) {
    field.setAttribute("aria-invalid", "true");
    status(message, "error");
}

function setBusy(busy) {
    form.setAttribute("aria-busy", String(busy));
    for (const control of [fileInput, passwordInput, submit, cancel]) control.disabled = busy;
    submit.textContent = busy ? "Enviando…" : "Enviar ao cofre";
}

function retryDetails(reason) {
    switch (reason) {
        case "bundle-format":
            return [fileInput, "O cofre não conseguiu ler o arquivo. Selecione um .pfx ou .p12 íntegro."];
        case "missing-integrity-check":
            return [fileInput, "O arquivo foi exportado sem verificação de integridade. Exporte um novo .pfx protegido por senha."];
        case "bundle-integrity":
            return [passwordInput, "Confira a senha do arquivo. Se estiver correta, selecione outra cópia do .pfx."];
        case "bundle-encryption":
            return [fileInput, "A criptografia não é compatível. Selecione um .pfx exportado com AES-256 e SHA-256."];
        case "private-key-profile":
            return [fileInput, "O arquivo precisa conter uma única chave privada RSA compatível."];
        case "certificate-key-mismatch":
            return [fileInput, "O arquivo precisa conter um certificado que corresponda à chave privada."];
        case "certificate-profile":
            return [fileInput, "O certificado não atende ao perfil de assinatura aceito pelo cofre."];
        case "certificate-validity":
            return [fileInput, "O certificado está vencido ou ainda não começou a valer. Selecione outro arquivo."];
        default:
            return [fileInput, "Confira o arquivo e digite a senha de novo para tentar."];
    }
}

function reopenMessage(code) {
    switch (code) {
        case 401:
        case 403:
            return "O cofre não aceitou a autorização. Verifique sua sessão e abra um novo envio pelo console.";
        case 408:
            return "O envio demorou demais. Abra um novo envio pelo console.";
        case 409:
            return "O registro mudou durante o envio. Atualize a lista de certificados e abra um novo envio.";
        case 413:
            return "O arquivo excede 1 MiB. Abra um novo envio com um arquivo menor.";
        case 429:
        case 503:
            return "O cofre está ocupado. Aguarde alguns instantes e abra um novo envio pelo console.";
        default:
            return "O cofre não confirmou o envio. Atualize a lista de certificados antes de tentar de novo.";
    }
}

function closeWindow() {
    form.reset();
    window.close();
}

cancel.addEventListener("click", closeWindow);
closeButton.addEventListener("click", closeWindow);
window.addEventListener("pagehide", () => form.reset());

form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (submit.disabled || form.hidden) return;
    if (!consoleAvailable()) {
        terminal("A janela do console foi fechada. Abra um novo envio pela tela de certificados.");
        return;
    }

    const file = fileInput.files[0];
    fileInput.removeAttribute("aria-invalid");
    passwordInput.removeAttribute("aria-invalid");
    if (!file || file.size === 0 || file.size > MAX_FILE) {
        passwordInput.value = "";
        fieldError(fileInput, !file ? "Escolha um arquivo .pfx ou .p12." :
            file.size === 0 ? "O arquivo está vazio. Selecione outro arquivo." :
            "O arquivo excede 1 MiB. Selecione um arquivo menor.");
        fileInput.focus();
        return;
    }

    const password = passwordInput.value.length <= MAX_PASSWORD
        ? new TextEncoder().encode(passwordInput.value)
        : null;
    passwordInput.value = "";
    if (!password || password.length === 0 || password.length > MAX_PASSWORD) {
        password?.fill(0);
        fieldError(passwordInput, "Digite a senha do arquivo. O limite é de 1024 bytes em UTF-8.");
        passwordInput.focus();
        return;
    }

    setBusy(true);
    status("Preparando o arquivo…");
    let bundle;
    let payload;
    let retryField;
    let phase = "read";
    try {
        bundle = new Uint8Array(await file.arrayBuffer());
        payload = new Uint8Array(2 + password.length + bundle.length);
        new DataView(payload.buffer).setUint16(0, password.length);
        payload.set(password, 2);
        payload.set(bundle, 2 + password.length);
        password.fill(0);
        bundle.fill(0);

        phase = "grant";
        status("Solicitando autorização ao console…");
        const authorization = await requestGrant();
        if (!authorization.grant) {
            terminal(authorization.message);
            return;
        }

        phase = "send";
        status("Enviando o arquivo ao cofre…");
        const response = await fetch("/a1", {
            method: "POST",
            mode: "cors",
            credentials: "omit",
            cache: "no-store",
            redirect: "error",
            referrerPolicy: "no-referrer",
            headers: {
                Authorization: "Bearer " + authorization.grant,
                "Content-Type": "application/octet-stream",
            },
            body: payload,
        });

        if (response.status === 204) {
            terminal("Certificado recebido pelo cofre. Volte ao console para ver o registro.", "info");
            notifyConsole("sinete-a1-complete");
        } else if (response.status === 400) {
            const [field, message] = retryDetails(response.headers.get("x-sinete-a1-error"));
            if (notifyConsole("sinete-a1-retry")) {
                fieldError(field, message);
                retryField = field;
            } else {
                terminal(message + " Abra um novo envio pelo console.");
            }
        } else {
            terminal(reopenMessage(response.status));
        }
    } catch {
        if (phase === "read") {
            fieldError(fileInput, "Não foi possível ler o arquivo. Selecione o arquivo de novo.");
            retryField = fileInput;
        } else if (phase === "grant") {
            terminal("Não foi possível pedir autorização. Confira o console e abra um novo envio.");
        } else {
            terminal("A conexão com o cofre foi interrompida. Atualize a lista de certificados antes de tentar de novo.");
        }
    } finally {
        password.fill(0);
        bundle?.fill(0);
        payload?.fill(0);
        setBusy(false);
        retryField?.focus();
    }
});

if (consoleAvailable()) {
    form.hidden = false;
    submit.disabled = false;
} else {
    terminal("Abra o formulário pela tela de certificados do Sinete.", "info");
}
