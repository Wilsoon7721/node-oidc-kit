---
title: Keycloak
identifier: keycloak
order: 2
---

[`@wilsoon/auth-provider-keycloak`](https://www.npmjs.com/package/@wilsoon/auth-provider-keycloak)
reads Keycloak's realm and client roles into `roles`, recognises service account tokens, and
adds realm helpers under `client.keycloak`.

```ts
import { createAuthClient } from "@wilsoon/auth-core";
import { keycloak, keycloakIssuer } from "@wilsoon/auth-provider-keycloak";

const client = createAuthClient({
  issuer: keycloakIssuer("https://sso.example.com", "acme"),
  clientId: "web-app",
  clientSecret: process.env.KEYCLOAK_CLIENT_SECRET,
  redirectUri: "https://app.example.com/callback",
  apiAudience: "api",
  profile: keycloak(),
});
```

`keycloakIssuer(baseUrl, realm)` builds `<baseUrl>/realms/<realm>`. On Keycloak 16 and older,
include the `/auth` prefix in `baseUrl`.

## What the profile sets

|                |                                                                                                                       |
| -------------- | --------------------------------------------------------------------------------------------------------------------- |
| `roles`        | Realm roles and the token's own client roles (`resource_access.<azp>.roles`), without Keycloak's built-in roles       |
| Extra fields   | `realmRoles` and `clientRoles` (unfiltered), `groups` (full paths) and `username` (`preferred_username`)              |
| Machine tokens | Service account tokens, whose `client_id` equals `azp`. Their `sub` is a user ID, so RFC 9068's check alone misses them |

```ts
keycloak({
  clients: ["web-app", "billing-api"], // whose client roles go into `roles` (default: the token's `azp`)
  realmRoles: true, // include realm roles (default true)
  keepBuiltInRoles: false, // keep offline_access, uma_authorization, default-roles-* (default false)
  prefixClientRoles: false, // write client roles as `<client>:<role>` (default false)
});
```

Turn on `prefixClientRoles` when a realm role and a client role share a name, such as
`admin`, and must not mean the same thing.

## Extensions and helpers

`client.keycloak.realm` is the realm name, and `client.keycloak.accountConsoleUrl()` links to
the page where users manage their profile, password and sessions.

`hasRealmRole`, `hasClientRole`, `getRealmRoles` and `getClientRoles` read the raw claims, so
they also work on service account tokens, where core leaves `roles` empty:

```ts
import { hasClientRole, hasRealmRole } from "@wilsoon/auth-provider-keycloak";

const claims = await client.verifyAccessToken(token, { allowMachineTokens: true });
if (claims.tokenUse === "client" && hasRealmRole(claims, "reports-reader")) return serveReport();
if (hasClientRole(claims, "billing-api", "invoice-admin")) return editInvoice();
```

## Setting up Keycloak

1. **Add an audience.** Keycloak's access tokens carry `aud: "account"` or none, and core
   refuses an access token without the audience you pin. Add an **Audience** mapper to the
   client with your API's identifier, and set the same value as `apiAudience`.
2. **Roles in ID tokens.** The built-in `roles` scope puts roles only in the access token.
   `resolveSession()` reads them from there, but `verifyIdToken()` on its own returns none
   unless you turn on **Add to ID token** for the role mappers.
3. **Groups.** Add a **Group Membership** mapper with the claim name `groups`.
4. **Logout.** `client.getLogoutUrl()` uses the realm's `end_session_endpoint`. Register the
   URI under **Valid post logout redirect URIs**.
