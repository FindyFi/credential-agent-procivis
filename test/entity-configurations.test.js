// Tests of publish-entity-configurations against a simulated web. Needs no One Core instance or AWS.
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, beforeEach, test } from "node:test";
import { createPrivateKey, sign } from "node:crypto";
import { createFederationKey, didWebUrl, differences, publicJwk, run, s3Uri, verifyJwt } from "../scripts/publish-entity-configurations.js";

const ID = "https://core.example/ssi/issuer/1";
const DID = "did:web:core.example:ssi:did-web:v1:abc";
const TA = "https://ta.example";
const SERVED = `${ID}/.well-known/openid-federation`;
const encode = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");
const payloadOf = (jwt) => JSON.parse(Buffer.from(jwt.split(".")[1], "base64url").toString());
const jwtOf = (payload, jwk, kid = jwk.kid) => {
  const input = `${encode({ alg: "ES256", kid })}.${encode(payload)}`;
  const key = { key: createPrivateKey({ key: jwk, format: "jwk" }), dsaEncoding: "ieee-p1363" };
  return `${input}.${sign("sha256", Buffer.from(input), key).toString("base64url")}`;
};

const credentialKey = createFederationKey();
const taKey = createFederationKey();
const { kty, crv, x, y } = credentialKey;
const realFetch = globalThis.fetch;
let web, dir, configFile, uploads, output;

const readKey = (name = "issuer") => JSON.parse(readFileSync(join(dir, "keys", `${name}.json`), "utf8"));
const setStatementKeys = (...keys) => web.set(`${TA}/fetch?sub=${encodeURIComponent(ID)}`, jwtOf({ jwks: { keys } }, taKey));
const start = (options) => run(configFile, {
  log: (line) => output.push(line),
  uploader: async (uri, jwt) => { uploads.push([uri, jwt]); web.set(SERVED, jwt); },
  ...options,
});
const writeConfig = (changes = {}, issuer = {}) => writeFileSync(configFile, JSON.stringify({
  authority_hints: [TA],
  bucket: "my-bucket",
  lifetime_hours: 48,
  issuers: [{ identifier: ID, key_file: "keys/issuer.json", federation_entity: { display_name: "Issuer" }, ...issuer }],
  ...changes,
}));

before(() => {
  globalThis.fetch = async (url) => {
    const body = web.get(String(url));
    return new Response(body === undefined ? "" : typeof body === "string" ? body : JSON.stringify(body), { status: body === undefined ? 404 : 200 });
  };
});
after(() => { globalThis.fetch = realFetch; });

beforeEach(async (t) => {
  dir = mkdtempSync(join(tmpdir(), "entity-configurations-"));
  t.after?.(() => rmSync(dir, { recursive: true, force: true }));
  configFile = join(dir, "config.json");
  uploads = [];
  output = [];
  writeConfig();
  web = new Map([
    ["https://core.example/.well-known/openid-credential-issuer/ssi/issuer/1", { credential_issuer: ID, credential_endpoint: `${ID}/c` }],
    ["https://core.example/.well-known/oauth-authorization-server/ssi/issuer/1", {
      issuer: ID, token_endpoint: `${ID}/t`, signed_metadata: jwtOf({ iss: ID }, credentialKey, `${DID}#key-1`),
    }],
    ["https://core.example/ssi/did-web/v1/abc/did.json", {
      id: DID,
      verificationMethod: [{ id: `${DID}#key-1`, publicKeyJwk: { kty, crv, x, y } }],
      assertionMethod: [`${DID}#key-1`],
    }],
    [`${TA}/.well-known/openid-federation`, jwtOf({ metadata: { federation_entity: { federation_fetch_endpoint: `${TA}/fetch` } } }, taKey)],
  ]);
  assert.equal(await start({ createKeys: true }), true);
  setStatementKeys(publicJwk(readKey()));
});

test("creates a private key file once, and shows only the public key", async () => {
  const key = readKey();
  assert.equal(statSync(join(dir, "keys", "issuer.json")).mode & 0o777, 0o600);
  assert.ok(key.d);
  assert.ok(!output.join("\n").includes(key.d));
  await start({ createKeys: true });
  assert.deepEqual(readKey(), key);
  assert.deepEqual(uploads, []);
});

test("uploads a signed Entity Configuration with the credential keys in both places", async () => {
  assert.equal(await start({ upload: true }), true, output.join("\n"));
  const [[uri, jwt]] = uploads;
  assert.equal(uri, "s3://my-bucket/ssi/issuer/1/.well-known/openid-federation");
  const key = publicJwk(readKey());
  assert.ok(verifyJwt(jwt, key));
  const { iat, exp, ...payload } = payloadOf(jwt);
  assert.equal(exp - iat, 48 * 3600);
  const jwks = { keys: [{ kty, crv, x, y, kid: `${DID}#key-1`, use: "sig", alg: "ES256" }] };
  assert.deepEqual(payload, {
    iss: ID, sub: ID, jwks: { keys: [key] }, authority_hints: [TA],
    metadata: {
      federation_entity: { display_name: "Issuer" },
      openid_credential_issuer: { credential_issuer: ID, credential_endpoint: `${ID}/c`, jwks },
      vc_issuer: { jwks },
      oauth_authorization_server: { issuer: ID, token_endpoint: `${ID}/t` },
    },
  });
  output.length = 0;
  await start();
  assert.match(output.join("\n"), /changes: only iat and exp/);
});

test("uploads nothing without --upload", async () => {
  assert.equal(await start(), true, output.join("\n"));
  assert.deepEqual(uploads, []);
});

test("refuses to break the Trust Chain", async () => {
  setStatementKeys(publicJwk(createFederationKey()));
  assert.equal(await start({ upload: true }), false);
  assert.match(output.join("\n"), /FAILED: not in the statement of https:\/\/ta\.example/);
  setStatementKeys();
  assert.equal(await start({ upload: true }), false);
  web.delete(`${TA}/.well-known/openid-federation`);
  assert.equal(await start({ upload: true }), false);
  assert.deepEqual(uploads, []);
});

test("uploads a new issuer's Entity Configuration before the superior has a statement", async () => {
  web.delete(`${TA}/fetch?sub=${encodeURIComponent(ID)}`);
  assert.equal(await start({ upload: true }), true, output.join("\n"));
  assert.equal(uploads.length, 1);
  assert.match(output.join("\n"), /note: https:\/\/ta\.example has no statement about this issuer/);
});

test("doesn't take a failing superior for one without a statement", async () => {
  const fetchFromWeb = globalThis.fetch;
  globalThis.fetch = async (url) => (String(url).startsWith(`${TA}/fetch`) ? new Response("", { status: 500 }) : fetchFromWeb(url));
  try {
    assert.equal(await start({ upload: true }), false);
  } finally {
    globalThis.fetch = fetchFromWeb;
  }
  assert.match(output.join("\n"), /FAILED: .* returned 500/);
  assert.deepEqual(uploads, []);
});

test("rolls the key over without breaking the Trust Chain", async () => {
  const oldKey = readKey();
  const jwksOf = (jwt) => payloadOf(jwt).jwks.keys;

  // The old key signs, and the new one is announced
  writeConfig({}, { next_key_file: "keys/next.json" });
  assert.equal(await start({ createKeys: true }), true);
  const newKey = readKey("next");
  assert.deepEqual(readKey(), oldKey);
  assert.ok(!output.join("\n").includes(newKey.d));
  assert.equal(await start({ upload: true }), true, output.join("\n"));
  assert.deepEqual(jwksOf(uploads[0][1]), [publicJwk(oldKey), publicJwk(newKey)]);
  assert.ok(verifyJwt(uploads[0][1], publicJwk(oldKey)));
  assert.match(output.join("\n"), /next key \S+ is not yet in the statement/);

  // Switching too early is refused
  writeConfig({}, { key_file: "keys/next.json" });
  assert.equal(await start({ upload: true }), false);
  assert.equal(uploads.length, 1);

  // After the superior has added the new key, it signs alone
  setStatementKeys(publicJwk(oldKey), publicJwk(newKey));
  assert.equal(await start({ upload: true }), true, output.join("\n"));
  assert.deepEqual(jwksOf(uploads[1][1]), [publicJwk(newKey)]);
  assert.ok(verifyJwt(uploads[1][1], publicJwk(newKey)));
});

test("publishes Trust Marks, and doesn't remove them by accident", async () => {
  const type = "https://ta.example/marks/member";
  const mark = (claims = {}) => ({ trust_mark_type: type, trust_mark: jwtOf({ iss: TA, sub: ID, trust_mark_type: type, iat: 1, ...claims }, taKey) });
  const good = mark();
  writeConfig({}, { trust_marks: [good] });
  assert.equal(await start({ upload: true }), true, output.join("\n"));
  assert.deepEqual(payloadOf(uploads[0][1]).trust_marks, [good]);

  writeConfig();
  assert.equal(await start({ upload: true }), false);
  assert.match(output.at(-1), /FAILED: Trust Marks that are served now would be removed: https:\/\/ta\.example\/marks\/member/);
  assert.equal(uploads.length, 1);
  assert.equal(await start({ upload: true, removeTrustMarks: true }), true, output.join("\n"));
  assert.ok(!("trust_marks" in payloadOf(uploads[1][1])));

  // An empty list has nothing to lose, and older drafts use id for the type
  web.set(SERVED, jwtOf({ trust_marks: [] }, readKey()));
  assert.equal(await start({ upload: true }), true, output.join("\n"));
  web.set(SERVED, jwtOf({ trust_marks: [{ id: type, trust_mark: "x" }] }, readKey()));
  assert.equal(await start({ upload: true }), false);

  for (const [claims, message] of [[{ sub: TA }, /is about/], [{ exp: 2 }, /has expired/], [{ trust_mark_type: "else" }, /the type else inside/]]) {
    writeConfig({}, { trust_marks: [mark(claims)] });
    assert.equal(await start({ upload: true }), false);
    assert.match(output.filter((line) => line.includes("FAILED")).at(-1), message);
  }
  assert.equal(uploads.length, 3);
});

test("refuses issuer data it can't trust", async () => {
  const server = web.get("https://core.example/.well-known/oauth-authorization-server/ssi/issuer/1");
  const good = server.signed_metadata;
  server.signed_metadata = jwtOf({ iss: ID }, createFederationKey(), `${DID}#key-1`);
  assert.equal(await start({ upload: true }), false);
  assert.match(output.at(-1), /signed_metadata is not valid/);
  server.signed_metadata = undefined;
  assert.equal(await start({ upload: true }), false);
  assert.match(output.at(-1), /set signing_did/);
  writeConfig({}, { signing_did: DID });
  assert.equal(await start({ upload: true }), true, output.join("\n"));

  writeConfig();
  server.signed_metadata = good;
  web.get("https://core.example/.well-known/openid-credential-issuer/ssi/issuer/1").credential_issuer = "https://else.example";
  assert.equal(await start({ upload: true }), false);
  assert.equal(uploads.length, 1);
});

test("continues with the other issuers after a failure", async () => {
  const good = JSON.parse(readFileSync(configFile, "utf8")).issuers[0];
  writeConfig({ issuers: [{ ...good, identifier: "https://core.example/none" }, good] });
  assert.equal(await start({ upload: true }), false);
  assert.equal(uploads.length, 1);
});

test("checks the configuration", async () => {
  writeConfig({ authority_hints: [] });
  await assert.rejects(start(), /authority_hints/);
  writeConfig({ bucket: undefined });
  await assert.rejects(start({ upload: true }), /bucket/);
  for (const key_prefix of ["/procivis", "procivis/"]) {
    writeConfig({ key_prefix });
    await assert.rejects(start({ upload: true }), /key_prefix/);
  }
  writeConfig({}, { next_key_file: "keys/issuer.json" });
  await assert.rejects(start(), /same key_file/);
  writeConfig({}, { trust_marks: [{}] });
  await assert.rejects(start(), /trust_marks/);
  writeConfig({}, { federation_entity: {} });
  await assert.rejects(start(), /display_name/);
});

test("helpers", () => {
  assert.equal(didWebUrl("did:web:example.com"), "https://example.com/.well-known/did.json");
  assert.equal(didWebUrl("did:web:example.com%3A8443:a"), "https://example.com:8443/a/did.json");
  assert.throws(() => didWebUrl("did:key:z6"));
  assert.equal(s3Uri({ bucket: "b" }, "https://a.example/"), "s3://b/.well-known/openid-federation");
  assert.equal(
    s3Uri({ bucket: "b", key_prefix: "procivis", key_suffix: ".jwt" }, "https://a.example/ssi/1"),
    "s3://b/procivis/ssi/1/.well-known/openid-federation.jwt",
  );
  assert.deepEqual(differences({ iat: 1, metadata: { a: { x: 1 }, b: {} } }, { iat: 2, metadata: { a: { x: 2 } } }), ["metadata.a.x", "metadata.b"]);
});
