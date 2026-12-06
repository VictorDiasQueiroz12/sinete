"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

const script = fs.readFileSync(path.join(__dirname, "../src/inventory.js"), "utf8");
const proof = "a".repeat(64);
const consoleOrigin = "https://console.example.test";
const distinctVaultOrigin = "https://vault.example.test";

function harness(viaConsole, responses) {
    const events = new Map();
    const requests = [];
    const storage = new Map();
    let reloads = 0;
    const feedback = { dataset: {}, focus() {} };
    const button = { disabled: false };
    const record = { querySelector: () => ({ textContent: "A1" }) };
    class Form {
        dataset = { certificateOperation: "a1-delete", id: "certificate", version: "revision" };
        querySelector(selector) {
            return selector === "button[type=submit]" ? button : feedback;
        }
        closest(selector) {
            return selector === ".inventory-record" ? record : null;
        }
    }
    const inventory = {
        dataset: {
            vaultOrigin: viaConsole ? consoleOrigin : distinctVaultOrigin,
            ...(viaConsole ? { a1DeleteViaConsole: "true" } : {}),
        },
        addEventListener(name, handler) { events.set(name, handler); },
    };

    vm.runInNewContext(script, {
        document: {
            querySelector(selector) {
                return selector === "#certificate-inventory"
                    ? inventory
                    : { dataset: { sessionContext: "org:admin" } };
            },
        },
        Event, Headers, HTMLFormElement: Form, URL,
        async fetch(url, options) {
            requests.push({ url: String(url), ...options });
            const status = responses.shift();
            return {
                status,
                ok: status >= 200 && status < 300,
                async json() { assert.equal(status, 201); return { grant: proof }; },
            };
        },
        location: { hash: "", reload() { reloads++; } },
        sessionStorage: {
            getItem(key) { return storage.get(key); },
            setItem(key, value) { storage.set(key, value); },
            removeItem(key) { storage.delete(key); },
        },
        window: { addEventListener() {}, confirm: () => true },
    });

    return {
        button, feedback, requests, storage,
        reloads: () => reloads,
        submit: () => events.get("submit")({ target: new Form(), preventDefault() {} }),
    };
}

test("shared origin deletes through the Console and refreshes the inventory", async () => {
    const ui = harness(true, [204]);
    await ui.submit();

    assert.equal(ui.requests.length, 1);
    const [request] = ui.requests;
    assert.equal(request.url, "/certificates/a1/grant");
    assert.equal(request.method, "POST");
    assert.equal(request.credentials, "same-origin");
    assert.equal(request.redirect, "error");
    assert.equal(request.headers.get("X-Sinete-Workspace"), "org:admin");
    assert.equal(request.headers.has("Authorization"), false);
    assert.deepEqual(JSON.parse(request.body), {
        operation: "delete", id: "certificate", version_id: "revision",
    });
    assert.equal(ui.reloads(), 1);
    assert.equal(ui.storage.get("sinete-certificate-result"), "a1-delete");
});

test("shared origin never posts a browser grant to Vault on an unexpected response", async () => {
    for (const status of [201, 409, 502, 503]) {
        const ui = harness(true, [status]);
        await ui.submit();

        assert.equal(ui.requests.length, 1);
        assert.equal(ui.reloads(), 0);
        assert.equal(ui.button.disabled, false);
        assert.equal(ui.feedback.dataset.state, "error");
    }
});

test("without the console flag the page deletes through the distinct Vault URL with omitted credentials", async () => {
    const ui = harness(false, [201, 204]);
    await ui.submit();

    assert.equal(ui.requests.length, 2);
    const [, request] = ui.requests;
    assert.equal(request.url, distinctVaultOrigin + "/a1");
    assert.equal(request.method, "POST");
    assert.equal(request.credentials, "omit");
    assert.equal(request.redirect, "error");
    assert.equal(request.headers.Authorization, "Bearer " + proof);
    assert.equal(request.body, undefined);
    assert.equal(ui.reloads(), 1);
});
