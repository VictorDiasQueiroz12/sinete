"use strict";

const statusNode = document.querySelector("#status");
const enrollment = document.querySelector('[data-action="enroll"]');
let grant = enrollment ? location.hash.slice(1) : "";
if (grant) {
    history.replaceState(null, "", "/claim");
}

const sessionEvents = typeof BroadcastChannel === "function"
    ? new BroadcastChannel("sinete-console-session")
    : null;
function announceSessionChange() {
    sessionEvents?.postMessage("changed");
}
if (document.querySelector("[data-session-changed]")) announceSessionChange();

const refreshConsoleSession = (() => {
    const rail = document.querySelector("[data-session-context]");
    if (!rail) return () => {};
    const content = document.querySelector("[data-session-content]");
    const privateParts = document.querySelectorAll("[data-session-private]");
    const privilegedParts = document.querySelectorAll("[data-session-needs]");
    const roleLabel = document.querySelector("[data-session-role-label]");
    const notice = rail.querySelector(".session-notice");
    const message = rail.querySelector(".session-message");
    const announcement = rail.querySelector(".session-announcement");
    const renew = rail.querySelector(".session-renew");
    const home = rail.querySelector(".session-home");
    const { sessionContext, sessionRequired } = rail.dataset;
    const roleLabels = { admin: "Administrador", auditor: "Auditor", member: "Membro" };
    let activeRole = rail.dataset.sessionRole;
    let expires = Number(rail.dataset.sessionExpires);
    let privilegedUntil = Number(rail.dataset.privilegedUntil) || null;
    let canReauth = false;
    let mayElevate = false;
    let canReview = sessionRequired === "review" ||
        Boolean(document.querySelector('[data-session-needs="review"]'));
    let clockOffset = 0;
    let requestActive = false;
    let refreshAgain = false;
    let sessionRevision = 0;
    let timer;
    let suspendedDialog;
    let blocked = false;

    const now = () => (Date.now() + clockOffset) / 1000;
    const permits = (required, role) => {
        if (required === "review") return role === "admin" && canReview;
        return required === "member" || role === "admin" || (required === "audit" && role === "auditor");
    };

    function render(state, text = "", { confirm = false, leave = false } = {}) {
        notice.hidden = !text;
        renew.hidden = !confirm;
        home.hidden = !leave;
        if (notice.dataset.state !== state) {
            announcement.textContent = state === "active" && !notice.dataset.state ? "" : text;
        }
        notice.dataset.state = state;
        message.textContent = text;
    }

    function setContentHidden(hidden) {
        if (hidden && !content.hidden) {
            suspendedDialog = content.querySelector("dialog[open]");
            suspendedDialog?.close();
        }
        content.hidden = hidden;
        content.inert = hidden;
        if (!hidden && suspendedDialog) {
            suspendedDialog.showModal();
            suspendedDialog = null;
            announcement.textContent = "Acesso confirmado. Você pode retornar à edição.";
        }
    }

    function setSessionHidden(hidden) {
        for (const part of privateParts) part.hidden = hidden;
        if (hidden) setContentHidden(true);
    }

    function endSession(text) {
        clearTimeout(timer);
        const containedFocus = content.contains(document.activeElement);
        blocked = true;
        setSessionHidden(true);
        suspendedDialog = null;
        content.replaceChildren();
        for (const part of privateParts) part.replaceChildren();
        render("blocked", text, { leave: true });
        if (containedFocus) home.focus();
    }

    function timeLabel(timestamp) {
        return new Date(timestamp * 1000).toLocaleTimeString("pt-BR", {
            hour: "2-digit", minute: "2-digit",
        });
    }

    function showDeadline() {
        clearTimeout(timer);
        const sessionRemaining = expires - now();
        if (sessionRemaining <= 0) {
            endSession("Sua sessão terminou. Abra o console para entrar novamente.");
            return;
        }

        setSessionHidden(false);
        const elevated = privilegedUntil !== null && privilegedUntil > now();
        const role = elevated ? activeRole : "member";
        for (const part of privilegedParts) {
            part.hidden = !permits(part.dataset.sessionNeeds, role);
        }
        if (roleLabel) roleLabel.textContent = roleLabels[role];
        const canOpenPage = permits(sessionRequired, role);
        const containedFocus = content.contains(document.activeElement);
        setContentHidden(!canOpenPage);

        let next = sessionRemaining;
        const mayConfirm = canReauth && mayElevate;
        if (!canOpenPage) {
            const message = mayConfirm
                ? "Confirme sua identidade em outra aba para continuar nesta área."
                : "Seu acesso atual não permite abrir esta área.";
            render("expired", message, { confirm: mayConfirm, leave: true });
            if (containedFocus) (mayConfirm ? renew : home).focus();
        } else if (sessionRequired !== "member" && elevated) {
            const remaining = Math.min(sessionRemaining, privilegedUntil - now());
            const warning = remaining <= 60;
            const upload = warning && location.pathname === "/certificates"
                ? " Termine ou feche qualquer envio ao cofre antes de confirmar."
                : "";
            render(warning ? "warning" : "active",
                `Acesso válido até ${timeLabel(privilegedUntil)}.${upload}`, { confirm: mayConfirm });
            next = Math.min(next, warning ? remaining : remaining - 60);
        } else if (mayConfirm && !elevated) {
            render("active", "Confirme sua identidade para abrir as áreas protegidas pelo seu papel.", { confirm: true });
        } else {
            render("active");
        }
        if (elevated) next = Math.min(next, privilegedUntil - now());
        timer = setTimeout(() => {
            showDeadline();
            if (!document.hidden) void refresh();
        }, Math.max(100, next * 1000));
    }

    function sessionStatus() {
        return fetch("/auth/session-status", {
            credentials: "same-origin",
            cache: "no-store",
            redirect: "error",
            headers: { Accept: "application/json" },
        });
    }

    async function refresh() {
        if (blocked) return;
        if (requestActive) {
            refreshAgain = true;
            return;
        }
        requestActive = true;
        const revision = sessionRevision;
        try {
            let response = await sessionStatus();
            if (revision !== sessionRevision || document.hidden) return;
            if (response.status === 401 && now() < expires) {
                // Complete the session-cookie rotation before deciding that the
                // previous identity is gone. Keep session data hidden in the meantime.
                clearTimeout(timer);
                setSessionHidden(true);
                render("checking", "Verificando a sessão.");
                await new Promise(resolve => setTimeout(resolve, 250));
                if (revision !== sessionRevision || document.hidden) return;
                response = await sessionStatus();
            }
            if (revision !== sessionRevision || document.hidden) return;
            if (response.status === 401) {
                endSession("A sessão foi encerrada. Abra o console para entrar novamente.");
                return;
            }
            if (!response.ok || blocked) return;
            const status = await response.json();
            if (revision !== sessionRevision || document.hidden) return;
            if (status.context !== sessionContext) {
                endSession("A conta ativa mudou. Abra o console para continuar.");
                return;
            }
            canReauth = status.can_reauth;
            mayElevate = status.may_elevate;
            canReview = status.can_review_approvals;
            clockOffset = status.server_now * 1000 - Date.now();
            expires = status.expires_at;
            privilegedUntil = status.privileged_until;
            activeRole = status.role;
            showDeadline();
        } catch {
            // A temporary network error does not establish that the session changed.
        } finally {
            requestActive = false;
            if (refreshAgain) {
                refreshAgain = false;
                void refresh();
            } else if (!blocked && !document.hidden && notice.dataset.state === "checking") {
                if (now() >= expires) {
                    endSession("Sua sessão terminou. Abra o console para entrar novamente.");
                } else {
                    clearTimeout(timer);
                    timer = setTimeout(() => void refresh(), 1000);
                }
            }
        }
    }

    renew.addEventListener("click", (event) => {
        if (document.querySelector("#certificate-inventory")?.dataset.a1UploadActive !== "true") return;
        event.preventDefault();
        message.textContent = "Conclua ou feche o envio na janela do cofre antes de confirmar o acesso.";
        announcement.textContent = message.textContent;
    });
    // A hidden or restored page must not display the previous account's data
    // while the browser checks which cookie is now active.
    function invalidate(check) {
        if (blocked) return;
        sessionRevision += 1;
        clearTimeout(timer);
        setSessionHidden(true);
        if (check && !document.hidden) {
            render("checking", "Verificando a sessão.");
            void refresh();
        }
    }

    window.addEventListener("blur", () => invalidate(false));
    window.addEventListener("focus", () => invalidate(true));
    window.addEventListener("pagehide", () => invalidate(false));
    window.addEventListener("pageshow", (event) => {
        if (event.persisted) invalidate(true);
    });
    document.addEventListener("visibilitychange", () => invalidate(!document.hidden));
    sessionEvents?.addEventListener("message", (event) => {
        if (event.data === "changed") invalidate(true);
    });
    document.addEventListener("sinete-session-check", () => void refresh());
    if (document.hidden) {
        invalidate(false);
    } else {
        showDeadline();
        void refresh();
    }
    return refresh;
})();

async function post(path, body, errorMessages = {}) {
    const headers = new Headers();
    if (body !== undefined) headers.set("Content-Type", "application/json");
    const context = document.querySelector("[data-session-context]")?.dataset.sessionContext;
    if (context) headers.set("X-Sinete-Workspace", context);
    const response = await fetch(path, {
        method: "POST",
        credentials: "same-origin",
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        redirect: "error",
    });
    if (!response.ok) {
        if (response.headers.get("X-Sinete-Auth-Result") === "assurance-required") {
            throw new Error("Confirme sua identidade para continuar. Sua sessão continua ativa.", {
                cause: response.status,
            });
        }
        const messages = {
            400: "Confira os dados e tente novamente.",
            401: "O link, a passkey ou a sessão é inválida ou expirou.",
            403: "Você não tem permissão para essa operação.",
            429: "Muitas tentativas. Aguarde um minuto e tente novamente.",
            409: "Essa conta ou convite já está em uso ou deixou de estar disponível.",
        };
        throw new Error(errorMessages[response.status] || messages[response.status] || "O console não conseguiu concluir o pedido.", {
            cause: response.status,
        });
    }
    return response.status === 204 ? undefined : response.json();
}

async function passkey(action) {
    if (!window.isSecureContext || !window.PublicKeyCredential ||
        typeof PublicKeyCredential.prototype.toJSON !== "function" ||
        typeof PublicKeyCredential.parseCreationOptionsFromJSON !== "function" ||
        typeof PublicKeyCredential.parseRequestOptionsFromJSON !== "function") {
        throw new Error("Abra o console em um navegador atualizado com suporte a passkeys.");
    }
    if (action === "enroll") {
        if (!/^[0-9a-f]{64}$/.test(grant)) {
            throw new Error("Abra o link completo de convite ou de configuração para continuar.");
        }
        const options = await post("/auth/enroll/start", { grant });
        const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(options);
        const credential = await navigator.credentials.create({ publicKey });
        if (!credential) throw new Error("O cadastro da passkey foi cancelado.");
        await post("/auth/enroll/finish", credential.toJSON());
        grant = "";
        location.replace("/?enrolled=1");
    } else {
        const options = await post("/auth/login/start");
        const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(options);
        const credential = await navigator.credentials.get({ publicKey });
        if (!credential) throw new Error("O login foi cancelado.");
        await post("/auth/login/finish", credential.toJSON());
        location.replace("/");
    }
}

let busy = false;
async function perform(button, action, feedback = statusNode) {
    if (busy) return;
    busy = true;
    button.disabled = true;
    statusNode.textContent = "";
    if (feedback !== statusNode) feedback.textContent = "";
    try {
        await action();
    } catch (error) {
        if (error.cause === 401 || error.cause === 403) void refreshConsoleSession();
        if (feedback === statusNode) {
            feedback.textContent = error instanceof DOMException
                ? "O navegador não conseguiu concluir a operação com a passkey."
                : error.message;
        } else {
            feedback.textContent = error instanceof TypeError || error instanceof DOMException
                ? "Não foi possível concluir a operação. Tente novamente."
                : error.message;
            feedback.focus();
        }
    } finally {
        button.disabled = false;
        busy = false;
    }
}

if (new URLSearchParams(location.search).has("enrolled")) {
    history.replaceState(null, "", "/");
    statusNode.textContent = "Passkey cadastrada. Você já pode entrar.";
}

function disableAccount(button) {
    if (busy) return;
    const row = button.closest("tr");
    const name = row.querySelector(".user-identity").textContent;
    const username = row.querySelector(".user-handle").textContent;
    if (!confirm(`Desativar ${name} (${username}) e encerrar as sessões desta conta?`)) return;
    const feedback = row.querySelector(".user-action-error") ?? statusNode;
    void perform(button, async () => {
        await post(`/admin/users/${button.dataset.id}/disable`);
        location.reload();
    }, feedback);
}

async function revokeInvite(button) {
    if (!confirm("Revogar este convite?")) return;
    await post(`/admin/invites/${button.dataset.id}/revoke`);
    button.closest("li").remove();
    statusNode.textContent = "Convite revogado.";
}

document.addEventListener("click", (event) => {
    const button = event.target.closest("button[data-action]");
    if (!button) return;
    const action = button.dataset.action;
    if (action === "enroll" || action === "login") {
        void perform(button, () => passkey(action));
    } else if (action === "logout") {
        void perform(button, async () => {
            await post("/auth/logout");
            announceSessionChange();
            location.replace("/");
        });
    } else if (action === "disable") {
        disableAccount(button);
    } else if (action === "revoke") {
        void perform(button, () => revokeInvite(button));
    }
});

for (const form of document.querySelectorAll("form[data-usage-form]")) {
    form.addEventListener("submit", (event) => {
        event.preventDefault();
        const button = form.querySelector("button[type=submit]");
        const fields = Object.fromEntries(new FormData(form));
        void perform(button, async () => {
            await post(location.pathname, fields, {
                401: "Sua sessão expirou. Entre novamente no Sinete.",
                409: "A proposta já existe ou os dados mudaram. Atualize a página para conferir.",
                422: "Confira os campos da proposta e tente novamente.",
            });
            location.reload();
        }, form.querySelector(".usage-feedback"));
    });
}

const inviteForm = document.querySelector("#invite");
inviteForm?.addEventListener("submit", (event) => {
    event.preventDefault();
    const button = inviteForm.querySelector("button");
    void perform(button, async () => {
        const fields = new FormData(inviteForm);
        const username = fields.get("username");
        const isAdmin = fields.has("is_admin");
        const { id, claim_url: link } = await post("/admin/invites", {
            username,
            display_name: fields.get("display_name"),
            is_admin: isAdmin,
        });
        const list = document.querySelector("#pending-invites");
        const row = document.createElement("li");
        const revoke = document.createElement("button");
        revoke.type = "button";
        revoke.textContent = "Revogar";
        revoke.dataset.action = "revoke";
        revoke.dataset.id = id;
        row.append(`${username} · ${isAdmin ? "Administrador" : "Membro"} `, revoke);
        list.append(row);

        const result = document.querySelector("#invite-result");
        const input = document.querySelector("#invite-link");
        input.value = link;
        result.hidden = false;
        input.select();
        inviteForm.reset();
        statusNode.textContent = "Convite criado.";
    });
});
window.addEventListener("pagehide", () => {
    const link = document.querySelector("#invite-link");
    if (link) {
        link.value = "";
        document.querySelector("#invite-result").hidden = true;
    }
});
