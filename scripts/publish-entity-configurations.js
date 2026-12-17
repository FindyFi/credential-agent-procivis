#!/usr/bin/env node
// Creates OpenID Federation Entity Configurations for credential issuers that run on Procivis One
// Core, which doesn't support OpenID Federation itself, and uploads them to the S3 bucket that serves
// <issuer>/.well-known/openid-federation. See "OpenID Federation" in README.md.
//
//   publish-entity-configurations config.json                 shows what would change
//   publish-entity-configurations config.json --create-keys   creates the missing federation keys
//   publish-entity-configurations config.json --upload        uploads the new Entity Configurations
//
// --remove-trust-marks allows an upload that removes Trust Marks that are served now.
//
// Uses only public data of the issuers, so it needs no access to the One Core API.

import { execFile } from "node:child_process";
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { isDeepStrictEqual, parseArgs } from "node:util";

const TIMEOUT = 30000; // ms per request
const DEFAULT_LIFETIME_HOURS = 7 * 24;
const CONTENT_TYPE = "application/entity-statement+jwt";
const WELL_KNOWN = "/.well-known/openid-federation";

/* JWTs and keys */

const encode = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");
const decode = (part) => JSON.parse(Buffer.from(part, "base64url").toString("utf8"));
const payloadOf = (jwt) => decode(jwt.split(".")[1]);

const sameKey = (a, b) => ["kty", "crv", "x", "y", "n", "e"].every((member) => a?.[member] === b?.[member]);

export function verifyJwt(jwt, jwk) {
  const [header, payload, signature] = jwt.split(".");
  const algorithms = { ES256: "sha256", ES384: "sha384", EdDSA: null };
  const { alg } = decode(header);
  if (!Object.hasOwn(algorithms, alg)) {
    throw new Error(`unsupported alg ${alg}`);
  }
  const key = { key: createPublicKey({ key: jwk, format: "jwk" }), dsaEncoding: "ieee-p1363" };
  return verify(algorithms[alg], Buffer.from(`${header}.${payload}`), key, Buffer.from(signature, "base64url"));
}

// The private JWK of a new Federation Entity Key. Its kid is the JWK thumbprint (RFC 7638).
export function createFederationKey() {
  const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const { kty, crv, x, y, d } = privateKey.export({ format: "jwk" });
  const kid = createHash("sha256").update(JSON.stringify({ crv, kty, x, y })).digest("base64url");
  return { kty, crv, x, y, d, kid, alg: "ES256", use: "sig" };
}

export const publicJwk = ({ d, ...jwk }) => jwk;

function signEntityConfiguration(payload, jwk) {
  const input = `${encode({ typ: "entity-statement+jwt", alg: "ES256", kid: jwk.kid })}.${encode(payload)}`;
  const key = { key: createPrivateKey({ key: jwk, format: "jwk" }), dsaEncoding: "ieee-p1363" };
  return `${input}.${sign("sha256", Buffer.from(input), key).toString("base64url")}`;
}

/* What the issuer publishes */

// Returns null if there is nothing at the URL
async function get(url) {
  const resp = await fetch(url, { signal: AbortSignal.timeout(TIMEOUT), cache: "no-store" });
  if (resp.status === 404) {
    await resp.body?.cancel();
    return null;
  }
  if (!resp.ok) {
    throw new Error(`${url} returned ${resp.status}`);
  }
  return (await resp.text()).trim();
}

async function getWellKnown(identifier, name) {
  const { origin, pathname } = new URL(identifier);
  const text = await get(`${origin}/.well-known/${name}${pathname.replace(/\/$/, "")}`);
  return text === null ? null : JSON.parse(text);
}

export function didWebUrl(did) {
  const match = /^did:web:([^:#?/]+)((?::[^:#?/]+)*)$/.exec(did);
  if (!match) {
    throw new Error(`not a did:web: ${did}`);
  }
  const path = match[2].split(":").slice(1).map(decodeURIComponent).join("/");
  return `https://${decodeURIComponent(match[1])}/${path || ".well-known"}/did.json`;
}

// The keys the DID uses to sign credentials. The kid is the full DID URL, as in the credentials.
async function credentialKeys(did) {
  const text = await get(didWebUrl(did));
  if (text === null) {
    throw new Error(`no DID document for ${did}`);
  }
  const document = JSON.parse(text);
  if (document.id !== did) {
    throw new Error(`the DID document of ${did} is about ${document.id}`);
  }
  const absolute = (id) => (id.startsWith("#") ? did + id : id);
  const methods = new Map((document.verificationMethod || []).map((method) => [absolute(method.id), method]));
  const keys = (document.assertionMethod || []).map((entry) => {
    const method = typeof entry === "string" ? methods.get(absolute(entry)) : entry;
    if (!method?.publicKeyJwk) {
      throw new Error(`${did} has an assertionMethod without a publicKeyJwk`);
    }
    const { d, ...jwk } = method.publicKeyJwk;
    return { ...jwk, kid: absolute(method.id), use: "sig", ...(!jwk.alg && jwk.crv === "P-256" && { alg: "ES256" }) };
  });
  if (!keys.length) {
    throw new Error(`${did} has no assertionMethod keys`);
  }
  return keys;
}

// The DID that signs the issuer's authorization server metadata. This is expected to
// be the DID that signs the credentials too; set signing_did in the configuration if it isn't.
async function didOfSignedMetadata(identifier, signedMetadata) {
  if (!signedMetadata) {
    throw new Error("the issuer has no signed_metadata that tells its DID: set signing_did in the configuration");
  }
  const { kid } = decode(signedMetadata.split(".")[0]);
  const did = String(kid).split("#")[0];
  const key = (await credentialKeys(did)).find((candidate) => candidate.kid === kid);
  if (!key || !verifyJwt(signedMetadata, key) || payloadOf(signedMetadata).iss !== identifier) {
    throw new Error("the issuer's signed_metadata is not valid");
  }
  return did;
}

/* The Entity Configuration */

// Signed with jwk. nextJwk, if any, is only announced, so that the superiors can add it to their statements.
export async function buildEntityConfiguration(issuer, { authority_hints, lifetime_hours = DEFAULT_LIFETIME_HOURS }, jwk, nextJwk) {
  const { identifier } = issuer;
  const issuerMetadata = await getWellKnown(identifier, "openid-credential-issuer");
  if (issuerMetadata?.credential_issuer !== identifier) {
    throw new Error(`the issuer metadata is about ${issuerMetadata?.credential_issuer ?? "nothing"}`);
  }
  const serverMetadata = await getWellKnown(identifier, "oauth-authorization-server");
  const did = issuer.signing_did || await didOfSignedMetadata(identifier, serverMetadata?.signed_metadata);
  const jwks = { keys: await credentialKeys(did) };

  // signed_metadata only repeats the metadata, which this Entity Configuration signs
  const withoutSigned = ({ signed_metadata, ...metadata }) => metadata;
  const metadata = {
    federation_entity: issuer.federation_entity,
    // DIIP looks for the credential signing keys in vc_issuer, and OpenID Federation for Wallet
    // Architectures in openid_credential_issuer
    openid_credential_issuer: { ...withoutSigned(issuerMetadata), jwks },
    vc_issuer: { jwks },
  };
  if (serverMetadata?.issuer === identifier) {
    metadata.oauth_authorization_server = withoutSigned(serverMetadata);
  }
  const iat = Math.floor(Date.now() / 1000);
  const payload = {
    iss: identifier,
    sub: identifier,
    iat,
    exp: iat + Math.round(lifetime_hours * 3600),
    jwks: { keys: [jwk, nextJwk].filter(Boolean).map(publicJwk) },
    authority_hints,
    metadata,
    ...(issuer.trust_marks?.length && { trust_marks: issuer.trust_marks }),
  };
  const jwt = signEntityConfiguration(payload, jwk);
  if (!verifyJwt(jwt, publicJwk(jwk))) {
    throw new Error("the new Entity Configuration has an invalid signature: is the key file intact?");
  }
  return jwt;
}

// The keys in the superior's statement about the issuer, or null if it has no statement about it
export async function statementKeys(superior, identifier) {
  const config = await get(superior.replace(/\/$/, "") + WELL_KNOWN);
  const endpoint = config && payloadOf(config).metadata?.federation_entity?.federation_fetch_endpoint;
  if (!endpoint) {
    throw new Error(`${superior} has no federation_fetch_endpoint`);
  }
  const url = new URL(endpoint);
  url.searchParams.set("sub", identifier);
  const statement = await get(url.href);
  return statement === null ? null : payloadOf(statement).jwks?.keys || [];
}

const includesKey = (keys, jwk) => keys.some((key) => key.kid === jwk.kid && sameKey(key, jwk));

// Throws if a Trust Mark in the configuration is not a current one about the issuer. Its issuer's
// signature is not checked.
function checkTrustMarks({ identifier, trust_marks = [] }) {
  for (const { trust_mark_type, trust_mark } of trust_marks) {
    let payload;
    try {
      payload = payloadOf(trust_mark);
    } catch {
      throw new Error(`the Trust Mark ${trust_mark_type} is not a JWT`);
    }
    if (payload.trust_mark_type !== trust_mark_type) throw new Error(`the Trust Mark ${trust_mark_type} has the type ${payload.trust_mark_type} inside`);
    if (payload.sub !== identifier) throw new Error(`the Trust Mark ${trust_mark_type} is about ${payload.sub}`);
    if (payload.exp !== undefined && payload.exp <= Date.now() / 1000) throw new Error(`the Trust Mark ${trust_mark_type} has expired`);
  }
}

// Types of the Trust Marks that are in the served payload but not in the new one. Older drafts call the type id.
export function removedTrustMarks(before, after) {
  const typesOf = ({ trust_marks }) => (trust_marks || []).map((mark) => mark.trust_mark_type ?? mark.id);
  const kept = new Set(typesOf(after));
  return [...new Set(typesOf(before))].filter((type) => !kept.has(type));
}

// Names of what differs between two payloads, down to the metadata parameters. iat and exp always do.
export function differences(before, after) {
  const names = [];
  const compare = (a, b, path, depth) => {
    for (const name of new Set([...Object.keys(a), ...Object.keys(b)])) {
      if (isDeepStrictEqual(a[name], b[name]) || (!path && ["iat", "exp"].includes(name))) continue;
      const isObject = (value) => value && typeof value === "object" && !Array.isArray(value);
      if (depth && isObject(a[name]) && isObject(b[name])) compare(a[name], b[name], `${path}${name}.`, depth - 1);
      else names.push(path + name);
    }
  };
  compare(before, after, "", 2);
  return names;
}

/* Uploading */

// The prefix and suffix are for servers that map the URL path to a different object key
export function s3Uri({ bucket, key_prefix = "", key_suffix = "" }, identifier) {
  const prefix = key_prefix && `/${key_prefix}`;
  return `s3://${bucket}${prefix}${new URL(identifier).pathname.replace(/\/$/, "")}${WELL_KNOWN}${key_suffix}`;
}

// With the AWS CLI, which finds its credentials as usual
function uploadToS3(uri, jwt) {
  const args = ["s3", "cp", "-", uri, "--content-type", CONTENT_TYPE, "--cache-control", "max-age=300"];
  return new Promise((done, fail) => {
    const child = execFile("aws", args, { timeout: TIMEOUT }, (error, stdout, stderr) => {
      if (!error) done();
      else fail(new Error(error.code === "ENOENT" ? "the AWS CLI (aws) is not installed" : `upload failed: ${stderr.trim() || error.message}`));
    });
    child.stdin.on("error", () => {}); // reported by the callback above
    child.stdin.end(jwt);
  });
}

/* The command */

function checkConfig(config) {
  const { authority_hints, bucket, key_prefix = "", key_suffix = "", issuers, lifetime_hours = DEFAULT_LIFETIME_HOURS } = config;
  if (!Array.isArray(authority_hints) || !authority_hints.length) throw new Error("authority_hints must list the superiors");
  if (!Array.isArray(issuers) || !issuers.length) throw new Error("issuers must list the issuers");
  if (bucket !== undefined && !/^[a-z0-9][a-z0-9.-]+$/.test(bucket)) throw new Error("bucket must be the name of an S3 bucket");
  if (typeof key_prefix !== "string" || /^\/|\/$/.test(key_prefix)) throw new Error("key_prefix must be a string that doesn't start or end with a slash");
  if (typeof key_suffix !== "string") throw new Error("key_suffix must be a string");
  if (!(lifetime_hours > 0)) throw new Error("lifetime_hours must be a positive number");
  for (const { identifier, key_file, next_key_file, federation_entity, trust_marks = [] } of issuers) {
    if (!URL.canParse(identifier) || new URL(identifier).protocol !== "https:") throw new Error(`identifier must be an https URL: ${identifier}`);
    if (!key_file) throw new Error(`${identifier} needs a key_file`);
    if (next_key_file === key_file) throw new Error(`${identifier} has the same key_file and next_key_file`);
    if (!federation_entity?.display_name) throw new Error(`${identifier} needs a federation_entity with a display_name`);
    if (!Array.isArray(trust_marks) || !trust_marks.every((mark) => mark?.trust_mark_type && typeof mark.trust_mark === "string")) {
      throw new Error(`trust_marks of ${identifier} must list objects with a trust_mark_type and a trust_mark`);
    }
  }
}

// Returns whether everything succeeded. One failing issuer doesn't stop the others.
export async function run(configFile, { createKeys = false, upload = false, removeTrustMarks = false, uploader = uploadToS3, log = console.log } = {}) {
  const config = JSON.parse(readFileSync(configFile, "utf8"));
  checkConfig(config);
  if (upload && !config.bucket) throw new Error("bucket is needed for uploading");
  let ok = true;
  for (const issuer of config.issuers) {
    const { identifier } = issuer;
    log(identifier);
    try {
      const [jwk, nextJwk] = [issuer.key_file, issuer.next_key_file].filter(Boolean).map((file) => {
        const keyFile = resolve(dirname(configFile), file);
        if (createKeys && !existsSync(keyFile)) {
          mkdirSync(dirname(keyFile), { recursive: true, mode: 0o700 });
          writeFileSync(keyFile, JSON.stringify(createFederationKey(), null, 2) + "\n", { mode: 0o600, flag: "wx" });
          log(`  created ${keyFile}`);
        }
        if (!existsSync(keyFile)) throw new Error(`${keyFile} doesn't exist: create it with --create-keys`);
        return JSON.parse(readFileSync(keyFile, "utf8"));
      });
      if (createKeys) {
        log(`  public key for the superior's statement:\n  ${JSON.stringify(publicJwk(jwk))}`);
        if (nextJwk) log(`  next public key:\n  ${JSON.stringify(publicJwk(nextJwk))}`);
        continue;
      }

      checkTrustMarks(issuer);
      const jwt = await buildEntityConfiguration(issuer, config, jwk, nextJwk);
      const url = identifier.replace(/\/$/, "") + WELL_KNOWN;
      const served = await get(url);
      const changes = served ? differences(payloadOf(served), payloadOf(jwt)) : ["everything: none is served now"];
      log(`  changes: ${changes.join(", ") || "only iat and exp"}`);
      const missing = [];
      for (const superior of config.authority_hints) {
        const keys = await statementKeys(superior, identifier);
        if (!keys) {
          // A new issuer: there is no Trust Chain to break, and the superior can make its statement from this
          log(`  note: ${superior} has no statement about this issuer, so there is no Trust Chain until it adds one with key ${jwk.kid}`);
        } else if (!includesKey(keys, jwk)) {
          missing.push(superior);
        } else if (nextJwk) {
          log(`  next key ${nextJwk.kid} is ${includesKey(keys, nextJwk) ? "" : "not yet "}in the statement of ${superior}`);
        }
      }
      if (missing.length) {
        throw new Error(`not in the statement of ${missing.join(", ")}: key ${jwk.kid}. Add it there first, or the Trust Chain breaks`);
      }
      const removed = served ? removedTrustMarks(payloadOf(served), payloadOf(jwt)) : [];
      if (removed.length && !removeTrustMarks) {
        throw new Error(`Trust Marks that are served now would be removed: ${removed.join(", ")}. Add them to trust_marks, or use --remove-trust-marks`);
      }
      if (!upload) continue;
      const uri = s3Uri(config, identifier);
      await uploader(uri, jwt);
      log(`  uploaded to ${uri}, valid until ${new Date(payloadOf(jwt).exp * 1000).toISOString()}`);
      if (await get(url) !== jwt) log(`  note: ${url} doesn't serve it yet; a cache may keep the old one for a while`);
    } catch (error) {
      ok = false;
      log(`  FAILED: ${error.message}`);
    }
  }
  if (!upload && !createKeys) log("Nothing was uploaded; use --upload to do it");
  return ok;
}

// realpath: npm runs the command through a link in node_modules/.bin
if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const usage = "Usage: publish-entity-configurations <config.json> [--create-keys | --upload] [--remove-trust-marks]";
  try {
    const { values, positionals } = parseArgs({
      allowPositionals: true,
      options: { "create-keys": { type: "boolean" }, upload: { type: "boolean" }, "remove-trust-marks": { type: "boolean" } },
    });
    if (positionals.length !== 1 || (values["create-keys"] && values.upload)) throw new Error(usage);
    const options = { createKeys: values["create-keys"], upload: values.upload, removeTrustMarks: values["remove-trust-marks"] };
    if (!await run(positionals[0], options)) process.exitCode = 1;
  } catch (error) {
    console.error(error.message);
    process.exitCode = 2;
  }
}
