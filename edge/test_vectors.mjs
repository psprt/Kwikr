import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const { subtle } = webcrypto;
const here = dirname(fileURLToPath(import.meta.url));
const v = JSON.parse(readFileSync(join(here, "testdata", "ktp_vectors.json"), "utf8"));

const toHex = (buf) => Buffer.from(buf).toString("hex");
const fromHex = (hex) => Buffer.from(hex, "hex");

async function hkdf(secret, salt, info, len) {
  const base = await subtle.importKey("raw", secret, "HKDF", false, ["deriveBits"]);
  const bits = await subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info }, base, len * 8);
  return Buffer.from(bits);
}

async function run() {
  const alicePriv = await subtle.importKey("jwk", v.alice_priv_jwk, { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
  const bobPub = await subtle.importKey("jwk", v.bob_pub_jwk, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const shared = Buffer.from(await subtle.deriveBits({ name: "ECDH", public: bobPub }, alicePriv, 256));
  assert.equal(toHex(shared), v.shared_secret_hex, "ECDH shared secret mismatch");

  const sasHash = Buffer.from(await subtle.digest("SHA-256", shared));
  const sas = sasHash.subarray(0, 2).toString("hex").toUpperCase();
  assert.equal(sas, v.sas, "SAS mismatch");

  const baseSalt = Buffer.from("Kwikr-KTP/1-Salt");
  const legacyKey = await hkdf(shared, baseSalt, Buffer.from("Kwikr-AES-256-GCM"), 32);
  assert.equal(toHex(legacyKey), v.legacy_aes_key_hex, "legacy AES key mismatch");

  const c2sUnbound = await hkdf(shared, baseSalt, Buffer.from("Kwikr-KTP/1-C2S"), 32);
  const s2cUnbound = await hkdf(shared, baseSalt, Buffer.from("Kwikr-KTP/1-S2C"), 32);
  assert.equal(toHex(c2sUnbound), v.dir_unbound.c2s_key_hex, "unbound C2S key mismatch");
  assert.equal(toHex(s2cUnbound), v.dir_unbound.s2c_key_hex, "unbound S2C key mismatch");

  const bindHash = Buffer.from(await subtle.digest("SHA-256", Buffer.from(v.dir_bound.auth_binding)));
  const boundSalt = Buffer.from(await subtle.digest("SHA-256", Buffer.concat([baseSalt, Buffer.from([0x00]), bindHash])));
  const c2sBound = await hkdf(shared, boundSalt, Buffer.from("Kwikr-KTP/1-C2S"), 32);
  const s2cBound = await hkdf(shared, boundSalt, Buffer.from("Kwikr-KTP/1-S2C"), 32);
  assert.equal(toHex(c2sBound), v.dir_bound.c2s_key_hex, "bound C2S key mismatch");
  assert.equal(toHex(s2cBound), v.dir_bound.s2c_key_hex, "bound S2C key mismatch");

  // Deterministic salt||counter nonce + 28-byte header AAD AES-256-GCM encrypt/decrypt
  const iv = Buffer.alloc(12);
  fromHex(v.frame.nonce_salt_hex).copy(iv, 0);
  iv.writeBigUInt64BE(BigInt(v.frame.nonce_counter), 4);
  assert.equal(toHex(iv), v.frame.iv_hex, "deterministic IV mismatch");

  const header = Buffer.alloc(28);
  header[0] = 0x4b;
  header[1] = 0x01;
  header[2] = v.frame.type;
  header[3] = v.frame.flags;
  fromHex(v.frame.tx_id).copy(header, 4);
  header.writeUInt32BE(v.frame.chunk_index, 12);
  iv.copy(header, 16);
  assert.equal(toHex(header), v.frame.header_aad_hex, "28B header AAD mismatch");

  const gcmKey = await subtle.importKey("raw", c2sBound, "AES-GCM", false, ["encrypt", "decrypt"]);
  const ct = Buffer.from(
    await subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: header, tagLength: 128 },
      gcmKey,
      Buffer.from(v.frame.plain_utf8, "utf8")
    )
  );
  const frame = Buffer.concat([header, ct]);
  assert.equal(toHex(frame), v.frame.frame_hex, "frame ciphertext mismatch");

  const dec = Buffer.from(
    await subtle.decrypt(
      { name: "AES-GCM", iv: frame.subarray(16, 28), additionalData: frame.subarray(0, 28), tagLength: 128 },
      gcmKey,
      frame.subarray(28)
    )
  );
  assert.equal(dec.toString("utf8"), v.frame.plain_utf8, "frame plaintext mismatch");

  // Verify AAD tamper fails
  const badHeader = Buffer.from(header);
  badHeader[3] ^= 0x01;
  await assert.rejects(() =>
    subtle.decrypt({ name: "AES-GCM", iv, additionalData: badHeader, tagLength: 128 }, gcmKey, ct)
  );

  // 0x12 relay envelope wrap/unwrap
  const toBytes = Buffer.from(v.envelope.to_id, "utf8");
  const fromBytes = Buffer.from(v.envelope.from_id, "utf8");
  const env = Buffer.concat([Buffer.from([0x12, toBytes.length]), toBytes, Buffer.from([fromBytes.length]), fromBytes, frame]);
  assert.equal(toHex(env), v.envelope.envelope_hex, "0x12 envelope mismatch");
  assert.equal(env[0], 0x12);
  const tLen = env[1];
  const fLen = env[2 + tLen];
  assert.equal(env.subarray(2, 2 + tLen).toString("utf8"), v.envelope.to_id);
  assert.equal(env.subarray(3 + tLen, 3 + tLen + fLen).toString("utf8"), v.envelope.from_id);
  assert.equal(toHex(env.subarray(3 + tLen + fLen)), v.frame.frame_hex);

  console.log("OK: KTP/1 WebCrypto JS conformance vectors verified (ECDH, SAS, dir-v1, authBinding, 28B AAD GCM, 0x12 envelope)");
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
