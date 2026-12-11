---
title: Microsoft Entra ID
identifier: entra
order: 3
---

[`@wilsoon/auth-provider-entra`](https://www.npmjs.com/package/@wilsoon/auth-provider-entra)
reads app roles into `roles`, keeps groups and object IDs, recognises app-only tokens, and
supports single- and multi-tenant apps.

```ts
import { createAuthClient } from "@wilsoon/auth-core";
import { entra, entraIssuer } from "@wilsoon/auth-provider-entra";

const client = createAuthClient({
  issuer: entraIssuer(process.env.ENTRA_TENANT_ID),
  clientId: process.env.ENTRA_CLIENT_ID,
  clientSecret: process.env.ENTRA_CLIENT_SECRET,
  redirectUri: "https://app.example.com/callback",
  apiAudience: process.env.ENTRA_API_CLIENT_ID,
  scope: ["openid", "profile", "email", "offline_access", `api://${process.env.ENTRA_API_CLIENT_ID}/Files.Read`],
  profile: entra(),
});
```

## What the profile sets

|                |                                                                                                                 |
| -------------- | --------------------------------------------------------------------------------------------------------------- |
| `roles`        | App roles from `roles`. Add directory roles (`wids`) with `entra({ directoryRoles: true })`                     |
| Extra fields   | `objectId` (`oid`), `tenantId` (`tid`), `groups`, `groupsOverage`, `directoryRoleIds` and `username`            |
| Client ID      | `azp` in v2.0 tokens, `appid` in v1.0 ones, so `resolveSession()` adds the session access token's roles         |
| Machine tokens | `idtyp: "app"` when present; otherwise no `scp` and a `sub` equal to the service principal's `oid`              |

Join users across apps on `objectId`, not `id`: Entra's `sub` differs per app registration,
while `oid` is the same everywhere in the tenant. Never authorize on `username`, which isn't
verified.

When a user is in too many groups to fit in a token, Entra leaves `groups` out. The profile
then sets `groupsOverage: true` with an empty `groups`; read the full list from Microsoft
Graph's `/users/{oid}/memberOf`.

## Multi-tenant apps

Each user's tokens carry their own tenant's issuer. Build the issuer from an alias and say
which tenants to accept:

```ts
const client = createAuthClient({
  issuer: entraIssuer("organizations"),
  clientId,
  profile: entra({ multiTenant: { tenants: [contosoTenantId, fabrikamTenantId] } }),
});
```

A token passes only when its `iss` is exactly the issuer of its own `tid`, and that tenant is
listed. `multiTenant: true` accepts every tenant, so anyone with a Microsoft work account can
sign in: check `user.tenantId` before trusting them with anything. For a sovereign cloud,
pass the same host to `entra({ authority })` as to `entraIssuer()`.

## Setting up Entra ID

1. **Use the tenant ID.** `entraIssuer()` needs the directory (tenant) ID GUID; a domain name
   gives an issuer that doesn't match the tokens.
2. **Ask for v2.0 access tokens.** In the API registration's manifest, set
   `api.requestedAccessTokenVersion` to `2`. v1.0 tokens have a different issuer and fail.
3. **Pin the audience.** A v2.0 access token's `aud` is the API's application (client) ID,
   not its `api://` URI.
4. **Only verify tokens for your own API.** Tokens for Microsoft Graph are for Graph alone.
5. **Register redirect URIs.** Entra only sends users back to URIs registered under
   **Authentication**, both after sign-in and after logout.
