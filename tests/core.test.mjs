import test from "node:test";
import assert from "node:assert";
import { strength, breachCount, passphrase, digest } from "../core.js";
import words from "../words.js";

test("strength ranks passwords sensibly", () => {
  assert.equal(strength("P@ssw0rd2024!").label, "Weak");
  assert.equal(strength("aaaaaaaa").label, "Weak");
  assert.equal(strength("vT9#qLm2!xRz7&Kp").label, "Strong");
});

test("breach check sends only a 5 character prefix", async () => {
  // SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
  let url;
  const fake = async u => { url = u; return { ok: true, text: async () => "1E4C9B93F3F0682250B6CF8331B7EE68FD8:42\r\nABC:1" }; };
  assert.equal(await breachCount("password", fake), 42);
  assert.ok(url.endsWith("/range/5BAA6"));
  await assert.rejects(breachCount("x", async () => ({ ok: false })));
});

test("passphrase and hashing", async () => {
  assert.equal(words.length, 7776);
  assert.ok(passphrase(["a"], 6) === "a-a-a-a-a-a");
  assert.equal(await digest("SHA-256", new TextEncoder().encode("abc")),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
});
