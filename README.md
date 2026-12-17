# credential-agent-procivis

A small JavaScript client for the [Procivis One Core](https://github.com/procivis/one-core) REST API: organisations, keys, DIDs, credential schemas, issuance (OpenID4VCI) and verification (OpenID4VP).

Tested against One Core v1.90.0. No dependencies; needs Node.js 22 or later.

## Install

```sh
npm install credential-agent-procivis
```

## Usage

```js
import { Agent } from "credential-agent-procivis";

const agent = new Agent({ api_base: "https://one-core.example.com/api" });

// Either a static API token...
await agent.authenticate({ api_token: process.env.PROCIVIS_API_TOKEN });
// ...or OAuth client credentials (the token is renewed automatically)
// await agent.authenticate({ client_id, client_secret, token_endpoint });

// Organisation used for creating and listing keys, DIDs, schemas, credentials and proofs
await agent.setOrganization({ id: organisationId });

// Issue: returns an offer with a `url` for the wallet (e.g. as a QR code) and the credential `id`
const offer = await agent.issueCredential({
  credentialSchemaId,
  issuer: identifierId,
  protocol: "OPENID4VCI_FINAL1",
  claimValues: [{ claimId, value: "Alice", path: "Person/given_name" }],
});

// Verify: returns a request with a `url` for the wallet and the proof request `id`
const request = await agent.requestCredential({
  proofSchemaId,
  verifier: identifierId,
  protocol: "OPENID4VP_FINAL1",
});
const proof = await agent.getStatus(request.id); // proof.state, proof.proofInputs
```

See `index.js` for the full list of methods.

### Good to know

- **Errors:** a failed call returns `false` and logs the HTTP status, method, path and the server's error code and message. Tokens and request data are not logged. These throw instead: `new Agent()` without `api_base`, `authenticate()` without credentials or when login fails, and `createDID()`, `issueCredential()` and `requestCredential()` when creating the DID, credential or proof request fails. Network errors and requests taking over 30 seconds also throw.
- **Health:** `health()` checks the server's liveness endpoint and returns `true` or `false` (also `false` when the server can't be reached).
- **HTTPS:** use `https://` URLs for `api_base` and `token_endpoint`. Plain `http://` is not rejected, but it would send tokens unencrypted.
- **Lists:** `get…s()` methods fetch all pages and return them in one `values` array.
- **Organisation:** the organisation from `setOrganization()` is added automatically where the API accepts it; pass `organisationId` yourself to override it.

## Migrating credential schemas to One Core v1.90

One Core v1.90 renamed some credential schema fields and rejects the old names. The agent sends schemas as they are, so update schema files written for older versions with the command that comes with the package:

```sh
npx upgrade-credential-schema credentialschema.json > credentialschema.new.json
mv credentialschema.new.json credentialschema.json
```

(Write to a new file first: redirecting straight into the input file empties it.) Without the package installed, use `npx -p credential-agent-procivis upgrade-credential-schema …`.

It converts `formats[].schemaId` to `formats[].ecosystemSchemaId`, and `requiresWalletInstanceAttestation` and `keyStorageSecurity` to `walletAttestation.requireInstanceAttestation` and `walletAttestation.keyStorageSecurityLevel`. Fields already in the new form are kept, so running it on a migrated file changes nothing. Schemas written inline in code have to be edited by hand, and the `schemaId` filter of `getCredentialSchemas()` has to be replaced with `"ecosystemSchemaIds[]"`.

Later credential schema changes will be added to the same command.

## OpenID Federation

One Core doesn't publish OpenID Federation Entity Configurations. The `publish-entity-configurations` command creates and signs them for issuers whose `/.well-known/openid-federation` is served from an S3 bucket, for example through a CloudFront path. It needs the [AWS CLI](https://aws.amazon.com/cli/) for uploading, but no access to the One Core API.

For each issuer, it:

- fetches the credential issuer and authorization server metadata that One Core publishes;
- finds the keys that sign the credentials in the issuer's `did:web` document, and puts them in both `vc_issuer.jwks` and `openid_credential_issuer.jwks`;
- signs the Entity Configuration with the issuer's own federation key;
- checks the statements of the superiors in `authority_hints`, and refuses to upload if one of them has a statement about the issuer without that key, since the Trust Chain would break. If a superior has no statement yet, it uploads and tells so.

Copy `entity-configurations.example.json` to `entity-configurations.json`, fill it in, and run:

```sh
npx publish-entity-configurations entity-configurations.json --create-keys   # creates the missing keys, and shows the public keys
npx publish-entity-configurations entity-configurations.json                 # shows what would change
npx publish-entity-configurations entity-configurations.json --upload
```

For a new issuer, the superior can then create its Subordinate Statement from the published Entity Configuration. It should check that the `jwks` has the public key that `--create-keys` showed, since nothing else proves yet that the key is genuine.

After that, run it with `--upload` daily, so that changes in One Core are picked up and the Entity Configurations don't expire. It exits with 1 if any issuer failed.

- **`key_file`** holds a private key, readable only by its owner. Relative paths start from the configuration file's directory. Back the keys up: a lost key can't announce its replacement, so the Trust Chain breaks until both the superior's statement and the Entity Configuration have the new key. Use a separate key for each issuer.
- **`next_key_file`** is for replacing the key; see [Replacing a federation key](#replacing-a-federation-key).
- **`key_prefix`** and **`key_suffix`** (default empty) are for servers that map the URL path to a different object key. The object key is `<key_prefix>/<path of the issuer identifier>/.well-known/openid-federation<key_suffix>`. For example, `"procivis"` and `".jwt"` give `procivis/ssi/…/.well-known/openid-federation.jwt`. Write the prefix without slashes at its ends.
- **`lifetime_hours`** (default 168, a week) is how long an Entity Configuration is valid. Keep it at several times the interval between runs, so that a failed run can be fixed in time.
- **`signing_did`** sets the DID that signs the credentials. Without it, the command uses the DID that signs the `signed_metadata` of the authorization server metadata. Before the first upload, check that it is the one in the `kid` of an issued credential.
- **`trust_marks`** lists the issuer's Trust Marks, as `{ "trust_mark_type": "...", "trust_mark": "<JWT>" }`. The command checks that each is about the issuer and hasn't expired, but not its signature. It refuses to upload if Trust Marks that are served now would be removed; use `--remove-trust-marks` to remove them on purpose.
- **AWS permissions:** `s3:PutObject` on the issuers' `/.well-known/openid-federation` objects (with the `key_prefix` and `key_suffix`, if set) is enough.

### Replacing a federation key

The Trust Chain stays valid when the key that signs the Entity Configuration is always in the superior's statement:

1. Set `next_key_file` to a new file, and run the command with `--create-keys` and then with `--upload`. The Entity Configuration now has both keys, but `key_file` still signs it. This proves to the superior that the new key is genuine.
2. The superior updates its statement to have both keys. The command tells when the next key is there.
3. Wait until the superior's earlier statements, which have only the old key, have expired. Then set `key_file` to the new file, remove `next_key_file`, and run the command with `--upload`. The Entity Configuration now has only the new key, which signs it.
4. Wait until the Entity Configurations signed with the old key have expired (`lifetime_hours`). Then the superior removes the old key from its statement.

## Testing

`npm test` tests `publish-entity-configurations` without network access.


`test/live.js` runs every method against a live One Core instance. It creates test objects named `compat-test-*` in the given organisation and deletes them at the end, except one key per run, as keys cannot be deleted. Put the settings in `.env` (required; it is git-ignored):

```sh
PROCIVIS_API_BASE=https://one-core.example.com/api
PROCIVIS_ORG_ID=...
PROCIVIS_API_TOKEN=...
# or PROCIVIS_CLIENT_ID, PROCIVIS_CLIENT_SECRET and PROCIVIS_TOKEN_ENDPOINT
# optional: PROCIVIS_KEEP=1 to keep the created objects
```

```sh
npm run test:live
```

## Changelog

### Unreleased

- The new `publish-entity-configurations` command publishes OpenID Federation Entity Configurations for One Core issuers; see [OpenID Federation](#openid-federation).

### 0.1.0 (2026-11-16)

Support for One Core v1.90.0.

- **Breaking:** credential schemas must use the v1.90 field names (`formats[].ecosystemSchemaId`, `walletAttestation`), and the list filter is `ecosystemSchemaIds[]`. The new `upgrade-credential-schema` command converts older schema files; see [Migrating credential schemas](#migrating-credential-schemas-to-one-core-v190).
- The organisation is added only to requests that accept it. Fixes `updateOrganization()` and `generateCSR()`; `getCredentials()` and `getProofRequests()` now use the organisation set with `setOrganization()`.
- `issueCredential()` also returns the credential `id`.
- `getVersion()` and `health()` use the `/system` endpoints. `health()` now returns `true` or `false`.
- `getOrganization(id)` fetches the organisation; `getOrganization()` without an id still returns the one set with `setOrganization()`.
- `getDIDs()` works without parameters.
- `getTrustEntity()` returns `false` without calling the server; the endpoint no longer exists in One Core.
- `new Agent()` requires `api_base` and no longer logs in by itself; call `authenticate()`. `authenticate()` throws when no credentials are given.
- Calling `authenticate()` again replaces the `Authorization` header instead of adding a second one.
- Client-credentials tokens are renewed at 90% of their lifetime. A failed renewal is logged and retried every minute instead of crashing the process, and the renewal timer no longer keeps the process alive.
- Requests time out after 30 seconds.
- The package exports only its root (`exports` in package.json); importing internal files is no longer possible.
- `requestCredential()` throws if sharing the proof request fails.
- Logs contain only the HTTP status, path and the server's error code and message (for a failed login, the OAuth `error` and `error_description`): no tokens or request data. Credentials and the token are no longer visible when the agent object is logged, and `setAuthParams()` is no longer public.
- Query parameters set to `undefined` are left out instead of being sent as the text "undefined".
- Objects passed to the agent are no longer modified.
- Added the live test (`npm run test:live`) and the Apache-2.0 license text.
- Requires Node.js 22 or later (Node.js 20 is end of life).

### 0.0.8 (2026-06-17)

- All credential schema calls use the `/v2` API (deleting still uses `/v1`, which has no v2 equivalent).

### 0.0.7 (2026-06-16)

- Credential schemas are created and listed with the `/v2` API.

### 0.0.6 (2026-02-04)

- `clientIdScheme` is sent inside `params` when sharing a proof request.
- No `organisationId` is sent to `/credential` and `/proof-request`.

### 0.0.1 – 0.0.5 (2025-12-15 – 2025-12-18)

- First releases: the `Agent` class, `getStatus()`, and token renewal by re-authenticating.

## License

Apache-2.0, see [LICENSE](LICENSE).
