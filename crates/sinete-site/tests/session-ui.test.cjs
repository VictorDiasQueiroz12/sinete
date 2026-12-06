"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

const script = fs.readFileSync(path.join(__dirname, "../src/console.js"), "utf8");
const sessionScript = script.slice(
    script.indexOf("const refreshConsoleSession"),
    script.indexOf("async function post("),
);
const START = 1800000000;
const session = {
    context: "org:admin",
    role: "admin",
    expires_at: START + 8 * 3600,
    privileged_until: START + 300,
    can_reauth: true,
    may_elevate: true,
    can_review_approvals: true,
};

function harness(required) {
    const timers = new Map();
    const events = new Map();
    let timerId = 0;
    let seconds = START;
    let replies = [{ status: 200, body: session }];
    const notice = { dataset: {}, hidden: true };
    const renew = { hidden: true, addEventListener() {} };
    const adminLink = { dataset: { sessionNeeds: "admin" } };
    const commonNav = { hidden: false, replaceChildren() {} };
    const roleLabel = {};
    const content = {
        hidden: false,
        cleared: false,
        contains: () => false,
        querySelector: () => null,
        replaceChildren() { this.cleared = true; },
    };
    const rail = {
        dataset: {
            sessionContext: session.context,
            sessionRequired: required,
            sessionRole: session.role,
            sessionExpires: session.expires_at,
            privilegedUntil: session.privileged_until,
        },
        querySelector(selector) {
            return { ".session-notice": notice, ".session-renew": renew }[selector] ?? {};
        },
    };
    const document = {
        hidden: false,
        querySelector(selector) {
            return {
                "[data-session-context]": rail,
                "[data-session-content]": content,
                "[data-session-role-label]": roleLabel,
            }[selector];
        },
        querySelectorAll(selector) {
            return {
                "[data-session-private]": [commonNav],
                "[data-session-needs]": [adminLink],
            }[selector];
        },
        addEventListener(name, handler) { events.set(name, handler); },
    };
    const clock = class extends Date {
        static now() { return seconds * 1000; }
    };
    const refresh = vm.runInNewContext(sessionScript + "\nrefreshConsoleSession", {
        Date: clock,
        document,
        window: {
            addEventListener(name, handler) { events.set(name, handler); },
        },
        sessionEvents: {
            addEventListener(name, handler) { events.set(name, handler); },
        },
        location: { pathname: "/downloads" },
        setTimeout(fn, ms) {
            const id = ++timerId;
            timers.set(id, { fn, ms });
            return id;
        },
        clearTimeout(id) { timers.delete(id); },
        async fetch() {
            const { status, body } = await replies.shift();
            return {
                status,
                ok: status === 200,
                async json() { return { ...body, server_now: seconds }; },
            };
        },
    });
    return {
        content, commonNav, notice, renew, adminLink, roleLabel,
        reply(body, status = 200) { replies.push({ status, body }); },
        at(timestamp) { seconds = timestamp; },
        emit(name, event = {}) { events.get(name)(event); },
        defer() {
            let finish;
            replies.push(new Promise(resolve => { finish = resolve; }));
            return body => finish({ status: 200, body });
        },
        refresh,
        confirmRotation() {
            const retry = [...timers.values()].find(timer => timer.ms === 250);
            assert.ok(retry, "session recheck must wait for the rotated cookie");
            retry.fn();
        },
    };
}

const settle = () => new Promise(resolve => setImmediate(resolve));

test("expiry of elevated access keeps member navigation and downloads visible", async () => {
    const ui = harness("member");
    await settle();
    assert.equal(ui.adminLink.hidden, false);
    ui.at(START + 301);
    ui.reply({ ...session, role: "member" });
    await ui.refresh();
    assert.equal(ui.content.hidden, false);
    assert.equal(ui.commonNav.hidden, false);
    assert.equal(ui.adminLink.hidden, true);
    assert.equal(ui.renew.hidden, false);
    assert.equal(ui.roleLabel.textContent, "Membro");
});

test("a page with admin data waits for a confirmed role while keeping common navigation", async () => {
    const ui = harness("admin");
    await settle();
    ui.at(START + 301);
    ui.reply({ ...session, role: "member" });
    await ui.refresh();
    assert.equal(ui.content.hidden, true);
    assert.equal(ui.content.cleared, false);
    assert.equal(ui.commonNav.hidden, false);
    assert.equal(ui.notice.dataset.state, "expired");
    ui.reply({ ...session, privileged_until: START + 600 });
    await ui.refresh();
    assert.equal(ui.content.hidden, false);
    assert.equal(ui.adminLink.hidden, false);
});

test("cookie rotation temporarily hides protected content and restores it for the same account", async () => {
    const ui = harness("admin");
    await settle();
    ui.reply(null, 401);
    ui.reply(session);
    const pending = ui.refresh();
    await settle();
    assert.equal(ui.content.hidden, true);
    assert.equal(ui.content.cleared, false);
    ui.confirmRotation();
    await pending;
    assert.equal(ui.content.hidden, false);
    assert.equal(ui.content.cleared, false);
});

test("an account switch erases previously rendered data even on downloads", async () => {
    const ui = harness("member");
    await settle();
    ui.reply({ ...session, context: "org:other-user" });
    await ui.refresh();
    assert.equal(ui.content.hidden, true);
    assert.equal(ui.content.cleared, true);
    assert.equal(ui.commonNav.hidden, true);
    assert.equal(ui.renew.hidden, true);
});

test("absolute session expiry clears rendered account data and navigation", async () => {
    const ui = harness("member");
    await settle();
    ui.at(session.expires_at + 1);
    ui.reply(null, 401);
    await ui.refresh();
    assert.equal(ui.content.hidden, true);
    assert.equal(ui.content.cleared, true);
    assert.equal(ui.commonNav.hidden, true);
    assert.equal(ui.notice.dataset.state, "blocked");
});


test("revoking the local administrator group hides the reviews even with an active SSO lease", async () => {
    const ui = harness("review");
    await settle();
    assert.equal(ui.content.hidden, false);
    ui.reply({ ...session, can_review_approvals: false });
    await ui.refresh();
    assert.equal(ui.content.hidden, true);
    assert.equal(ui.commonNav.hidden, false);
});


test("a restored browser page stays hidden while checking an account change", async () => {
    const ui = harness("member");
    await settle();
    ui.emit("pagehide");
    assert.equal(ui.content.hidden, true);
    const finish = ui.defer();
    ui.emit("pageshow", { persisted: true });
    await settle();
    assert.equal(ui.content.hidden, true);
    finish({ ...session, context: "org:replacement" });
    await settle();
    assert.equal(ui.content.cleared, true);
});

test("a response started before a login change cannot display the previous account", async () => {
    const ui = harness("admin");
    await settle();
    const stale = ui.defer();
    const pending = ui.refresh();
    await settle();
    const current = ui.defer();
    ui.emit("message", { data: "changed" });
    assert.equal(ui.content.hidden, true);
    stale(session);
    await pending;
    await settle();
    assert.equal(ui.content.hidden, true);
    assert.equal(ui.content.cleared, false);
    current({ ...session, context: "org:other-user" });
    await settle();
    assert.equal(ui.content.cleared, true);
});
