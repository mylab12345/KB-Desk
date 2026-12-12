#!/usr/bin/env node
/*
 * Page interop test: run the SHIPPED browser-page code path against a real
 * KB-Desk host-side handshake.
 *
 * crypto.js is loaded with browser semantics (classic script, `window`, no
 * `module`) and driven with the exact call shapes web/index.html uses —
 * generateKeypair / hex / unhex / deriveSession({...}) / ctEq /
 * cipher.encrypt(kind, payload) / cipher.decrypt(kind, wire) — through a full
 * protocol-v2 session on a socket:
 *
 *   page (this file)                          host (tests/e2e/page_host.py)
 *   Hello(viewer)                      ──►
 *                                  ◄──  Hello(host, id)
 *   KeyExchangeInit(pubkey, nonce)   ──►
 *                                  ◄──  KeyExchangeReply(…, confirm)
 *   [verify host confirm via ctEq]
 *   KeyExchangeFinish(confirm)       ──►
 *                                  ◄──  🔒 AuthResult(ok)
 *   🔒 StartStream                   ──►
 *                                  ◄──  🔒 VideoFrame
 *   🔒 Input(MouseMove)              ──►
 *   🔒 Ping                          ──►
 *                                  ◄──  🔒 Pong
 *
 * The host side is the Python reference crypto (tests/e2e/kb_crypto.py), the
 * same implementation pinned to the Rust test vectors — so a pass proves the
 * fixed page code interoperates with what kbdesk-host runs.
 *
 * Skips (exit 0, loud message) when python3 or the `cryptography` module is
 * unavailable; force a specific interpreter with KB_DESK_PYTHON=/path/python.
 */
"use strict";
const assert = require("assert");
const fs = require("fs");
const net = require("net");
const path = require("path");
const vm = require("vm");
const { spawn } = require("child_process");

const repo = path.join(__dirname, "..", "..");
const PYTHON = process.env.KB_DESK_PYTHON || "python3";

// ---- load crypto.js exactly like a browser page ----
const cryptoSrc = fs.readFileSync(path.join(repo, "crates", "kbdesk-web", "web", "crypto.js"), "utf8");
const sandbox = {
  TextEncoder, TextDecoder, Uint8Array, Uint32Array, DataView, Math, Error,
  window: {},
};
sandbox.window.crypto = require("crypto").webcrypto;
vm.createContext(sandbox);
vm.runInContext(cryptoSrc, sandbox, { filename: "crypto.js" });
const K = sandbox.window.KBCrypto;
assert.ok(K, "window.KBCrypto must exist");
const te = new TextEncoder(), td = new TextDecoder();

const KIND_CONTROL = 1, KIND_VIDEO = 2;

// ---- framing, identical to web/index.html sendFrame / onPipeBytes ----
function sendFrame(sock, kind, payload) {
  const msg = new Uint8Array(5 + payload.length);
  new DataView(msg.buffer).setUint32(0, 1 + payload.length);
  msg[4] = kind;
  msg.set(payload, 5);
  sock.write(Buffer.from(msg));
}
const sendControlPlain = (sock, obj) => sendFrame(sock, KIND_CONTROL, te.encode(JSON.stringify(obj)));
const sendControlSecure = (sock, cipher, obj) => sendFrame(sock, KIND_CONTROL, cipher.encrypt(KIND_CONTROL, te.encode(JSON.stringify(obj))));

// ---- tiny promise frame reader (buffered stream -> {kind, payload}) ----
function makeFramer(sock) {
  let buf = Buffer.alloc(0);
  const waiters = [];
  const pump = () => {
    while (waiters.length) {
      if (buf.length < 4) break;
      const len = buf.readUInt32BE(0);
      if (buf.length < 4 + len) break;
      const kind = buf[4];
      const payload = new Uint8Array(buf.subarray(5, 4 + len));
      buf = buf.subarray(4 + len);
      waiters.shift().resolve({ kind, payload });
    }
  };
  sock.on("data", (d) => { buf = Buffer.concat([buf, d]); pump(); });
  sock.on("error", (e) => { while (waiters.length) waiters.shift().reject(e); });
  sock.on("end", () => { while (waiters.length) waiters.shift().reject(new Error("host closed early")); });
  return () => new Promise((resolve, reject) => { waiters.push({ resolve, reject }); pump(); });
}

const readSecure = (nextFrame, cipher) =>
  nextFrame().then(({ kind, payload }) => ({ kind, plain: cipher.decrypt(kind, payload) }));

function waitForReady(child) {
  return new Promise((resolve, reject) => {
    let out = "";
    const timer = setTimeout(() => reject(new Error("host stub never printed READY: " + out)), 15000);
    const done = (fn, arg) => { clearTimeout(timer); fn(arg); };
    const onData = (d) => {
      out += d;
      const m = out.match(/READY (\d+)/);
      if (m) done(resolve, parseInt(m[1], 10));
    };
    child.stdout.on("data", onData);
    child.on("exit", (code) => done(reject, new Error("host stub exited early (code " + code + "): " + out)));
  });
}

async function main() {
  // Pre-flight: interpreter + cryptography module (skip cleanly if missing).
  const probe = spawn(PYTHON, ["-c", "import cryptography"], { stdio: "ignore" });
  const havePy = await new Promise((r) => probe.on("exit", (c) => r(c === 0)));
  if (!havePy) {
    console.log("SKIP page-interop: python3 with the 'cryptography' module not available " +
                "(install it, or set KB_DESK_PYTHON=/path/to/python)");
    return;
  }

  const child = spawn(PYTHON, [path.join(repo, "tests", "e2e", "page_host.py")], { stdio: ["ignore", "pipe", "inherit"] });
  const childExit = new Promise((r) => child.on("exit", r));
  const port = await waitForReady(child);

  const sock = net.connect(port, "127.0.0.1");
  await new Promise((r) => sock.on("connect", r));
  const nextFrame = makeFramer(sock);
  let passed = 0;
  const ok = (cond, name) => { assert.ok(cond, name); passed += 1; console.log("PASS " + name); };

  // ===== the page's beginHandshake() — exact call shapes =====
  K.randomBytes(16);
  const kp = K.generateKeypair();
  const ephSecret = kp.secret, myPub = kp.publicKey, myNonce = K.randomBytes(16);
  sendControlPlain(sock, { Hello: { version: 2, role: "Viewer", id: "" } });
  ok(true, "page sent Hello (viewer)");

  // ===== handleFrame waitHello =====
  const hello = JSON.parse(td.decode((await nextFrame()).payload));
  ok(hello.Hello && hello.Hello.role === "Host" && hello.Hello.version === 2, "received host Hello (v2)");
  const hostId = hello.Hello.id || "";
  sendControlPlain(sock, { KeyExchangeInit: { pubkey: K.hex(myPub), nonce: K.hex(myNonce) } });

  // ===== handleFrame waitReply =====
  const reply = JSON.parse(td.decode((await nextFrame()).payload)).KeyExchangeReply;
  const hostPub = K.unhex(reply.pubkey);
  const hostNonce = K.unhex(reply.nonce);
  const s = K.deriveSession({
    mySecret: ephSecret, peerPublic: hostPub,
    clientPublic: myPub, hostPublic: hostPub,
    clientNonce: myNonce, hostNonce, hostId,
    password: "interop-test-password", iAmViewer: true,
  });
  ok(K.ctEq(K.unhex(reply.confirm), s.peerConfirm), "host key-confirmation verified via K.ctEq");
  const txCipher = s.send, rxCipher = s.recv;
  sendControlPlain(sock, { KeyExchangeFinish: { confirm: K.hex(s.myConfirm) } });

  // ===== handleFrame waitAuth — first encrypted frame =====
  const auth = JSON.parse(td.decode(rxCipher.decrypt(KIND_CONTROL, (await nextFrame()).payload)));
  ok(auth.AuthResult && auth.AuthResult.ok === true, "first AEAD frame decrypts to AuthResult(ok)");

  // ===== live session =====
  sendControlSecure(sock, txCipher, { StartStream: { monitor: 0, quality: 70, fps: 15 } });
  ok(true, "sent encrypted StartStream");

  const video = await readSecure(nextFrame, rxCipher);
  ok(video.kind === KIND_VIDEO && video.plain.length > 5, "encrypted video frame decrypted (" + video.plain.length + " bytes)");
  const dv = new DataView(video.plain.buffer, video.plain.byteOffset, video.plain.byteLength);
  ok(dv.getUint16(0) === 320 && dv.getUint16(2) === 200, "video header decodes to 320x200");

  sendControlSecure(sock, txCipher, { Input: { MouseMove: { x: 10, y: 20 } } });
  sendControlSecure(sock, txCipher, { Ping: 424242 });
  const pong = JSON.parse(td.decode((await readSecure(nextFrame, rxCipher)).plain));
  ok(pong.Pong === 424242, "encrypted Ping answered by encrypted Pong");

  sock.end();
  await childExit;
  console.log("\nALL " + passed + " PAGE-INTEROP CHECKS PASS (page code path <-> Python reference host)");
}

main().catch((e) => { console.error("FAIL " + e.message); process.exit(1); });
