---
title: Key-bound tokens (DPoP)
identifier: dpop
order: 5
---

DPoP (RFC 9449) binds tokens to a key the client holds, so a copied token cannot be used without
it. The provider has to advertise `dpop_signing_alg_values_supported`.

## In the client

```ts
const client = new AuthClient({ clientId, issuer, redirectUri, dpop: true });

const response = await client.fetchWithToken(tokens.access_token, "https://api.example.com/reports");
```

Code exchanges, refreshes and device logins then send a proof. `fetchWithToken()` presents each
token the way it was issued: with a proof if it is bound, as a bearer token if not.

`dpop: true` makes a key that lasts as long as the client. That suits a browser tab that keeps its
tokens in memory. Anything that keeps tokens longer, or runs as several instances, needs the same
key each time:

```ts
import { exportDpopKey, generateDpopKey, importDpopKey } from "@wilsoon/auth-core";

// Once, then store it like a password:
const jwk = await exportDpopKey(await generateDpopKey({ extractable: true }));

// Every start:
const client = new AuthClient({ ...config, dpop: () => importDpopKey(JSON.parse(process.env.DPOP_KEY!)) });
```

Define that config once at module level. Losing the key ends every session whose refresh token is
bound to it.

## In the API

```ts
const claims = await client.verifyRequest(request, { requiredScopes: ["openid"] });
```

It accepts bearer tokens and bound tokens, and refuses a bound token without a proof from its key.
Pass `url` if a proxy changes `request.url`. Pass `isReplay` to refuse a proof seen before:

```ts
await client.verifyRequest(request, {
  url: `https://api.example.com${new URL(request.url).pathname}`,
  isReplay: async (id, ttl) => (await redis.set(`dpop:${id}`, "1", { nx: true, ex: ttl })) === null,
});
```

`verifyAccessToken()` on its own refuses bound tokens, because it never sees the proof.

## What it does not cover

- A session cookie is still a bearer credential. DPoP protects the tokens inside it when they are
  used at an API or refreshed, not the cookie at your own app.
- A script running in your page can use the key while the page is open, though it cannot copy a
  non-extractable one.
- `@wilsoon/auth-machine` does not send proofs yet.
