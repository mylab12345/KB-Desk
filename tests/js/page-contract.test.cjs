#!/usr/bin/env node
/*
 * Contract test: web/index.html must only use a crypto API that web/crypto.js
 * actually exports, loaded exactly the way a browser loads it.
 *
 * This is the seam that broke before: the page called `window.KBCrypto`,
 * `hasSecureRandom`, `generateKeyPair`, `hexEncode/hexDecode` and a positional
 * `deriveSession(...)`, while crypto.js exposed a different surface and never
 * attached itself to `window`. Every unit test still passed (crypto.test.cjs
 * drives crypto.js's own API via module.exports) while the shipped viewer
 * could not connect at all. This test closes that gap:
 *
 *   1. crypto.js, executed as a browser classic script (no `module`), attaches
 *      itself to `window.KBCrypto`.
 *   2. Every `K.<name>` used in index.html exists on that export.
 *   3. None of the previously-broken call shapes reappear in index.html.
 *   4. The page's exact handshake call sequence works end to end
 *      (keypair -> hex -> deriveSession(object) -> confirm check -> AEAD
 *      frames -> replay rejection) against a host-side derivation.
 */
"use strict";
const assert = require("assert");
const fs = require("fs");
const path = require("path");
const vm = require("vm");

const root = path.join(__dirname, "..", "..", "crates", "kbdesk-web", "web");
const cryptoSrc = fs.readFileSync(path.join(root, "crypto.js"), "utf8");
const pageSrc = fs.readFileSync(path.join(root, "index.html"), "utf8");

let passed = 0;
const ok = (cond, name) => {
  assert.ok(cond, name);
  passed += 1;
  console.log("PASS " + name);
};

// ---- 1. browser-style load: classic script, window present, no module ----
const sandbox = {
  TextEncoder, TextDecoder, Uint8Array, Uint32Array, DataView, Math, Error,
  window: {},
};
sandbox.window.crypto = require("crypto").webcrypto;
vm.createContext(sandbox);
vm.runInContext(cryptoSrc, sandbox, { filename: "crypto.js" });

const K = sandbox.window.KBCrypto;
ok(K, "crypto.js attaches itself to window.KBCrypto in a browser");

// ---- 2. every K.<name> the page calls must exist on the export ----
// Only scan the inline script (from the `const K = ...` binding on) so HTML
// and CSS text can never produce false positives.
const anchor = pageSrc.indexOf("const K = window.KBCrypto");
ok(anchor !== -1, "index.html reads window.KBCrypto");
const script = pageSrc.slice(anchor);
const used = new Set();
for (const m of script.matchAll(/\bK\.([A-Za-z_$][\w$]*)/g)) used.add(m[1]);
ok(used.size >= 5, "found K.* call sites in index.html (found " + used.size + ")");
const missing = [...used].filter((n) => !(n in K));
assert.deepStrictEqual(missing, [], "index.html calls K.* names crypto.js does not export: " + missing);
ok(true, "all " + used.size + " K.* names used by the page exist in crypto.js: " + [...used].sort().join(", "));

// ---- 3. the previously-broken call shapes must not reappear ----
ok(!/K\.hasSecureRandom/.test(script), "page no longer calls the nonexistent K.hasSecureRandom");
ok(!/K\.generateKeyPair\b/.test(script), "page no longer calls the misspelled K.generateKeyPair");
ok(!/K\.hexEncode|K\.hexDecode/.test(script), "page no longer calls K.hexEncode/hexDecode (they are K.hex/K.unhex)");
ok(!/K\.deriveSession\(\s*[a-z]/.test(script), "page calls deriveSession with the object form, not positional args");

// ---- 4. the page's exact call sequence, functionally ----
// generateKeypair() -> { secret, publicKey }
const kp = K.generateKeypair();
ok(kp.secret.length === 32 && kp.publicKey.length === 32, "K.generateKeypair() -> { secret, publicKey } (32+32 bytes)");

// K.hex / K.unhex round trip
const pubHex = K.hex(kp.publicKey);
ok(pubHex.length === 64 && /^[0-9a-f]+$/.test(pubHex), "K.hex encodes lowercase 64-char hex");
ok(K.unhex(pubHex).every((b, i) => b === kp.publicKey[i]), "K.unhex decodes back to the same bytes");

// deriveSession({...}) object form, exactly as index.html passes it
const hostKp = K.generateKeypair();
const myNonce = K.randomBytes(16);
const hostNonce = K.randomBytes(16);
const s = K.deriveSession({
  mySecret: kp.secret, peerPublic: hostKp.publicKey,
  clientPublic: kp.publicKey, hostPublic: hostKp.publicKey,
  clientNonce: myNonce, hostNonce, hostId: "544228382",
  password: "correct horse battery staple", iAmViewer: true,
});
const h = K.deriveSession({
  mySecret: hostKp.secret, peerPublic: kp.publicKey,
  clientPublic: kp.publicKey, hostPublic: hostKp.publicKey,
  clientNonce: myNonce, hostNonce, hostId: "544228382",
  password: "correct horse battery staple", iAmViewer: false,
});
ok(K.ctEq(K.unhex(K.hex(s.myConfirm)), h.peerConfirm), "viewer/host confirmations cross-match (mutual auth)");

// Encrypted frames both ways, with the shapes the page uses
// (sendControlSecure -> txCipher.encrypt(kind, payload), rxCipher.decrypt).
const KIND_CONTROL = 1, KIND_VIDEO = 2;
const wire1 = s.send.encrypt(KIND_CONTROL, new TextEncoder().encode('{"StartStream":{"monitor":0,"quality":70,"fps":15}}'));
const back1 = h.recv.decrypt(KIND_CONTROL, wire1);
ok(new TextDecoder().decode(back1).includes("StartStream"), "viewer->host AEAD frame round-trips through the page's cipher API");
const wire2 = h.send.encrypt(KIND_VIDEO, new Uint8Array([0, 1, 0, 1, 0, 0xff, 0xd8]));
const back2 = s.recv.decrypt(KIND_VIDEO, wire2);
ok(back2.length === 7 && back2[5] === 0xff && back2[6] === 0xd8, "host->viewer video frame round-trips");

// Replay must be rejected (counters are strict).
let replayRejected = false;
try { h.recv.decrypt(KIND_CONTROL, wire1); } catch (e) { replayRejected = true; }
ok(replayRejected, "replayed frame is rejected by the page-side counter check");

console.log("\nALL " + passed + " PAGE-CONTRACT CHECKS PASS");
