---
title: Auth0
identifier: auth0
order: 5
---

[`@wilsoon/auth-provider-auth0`](https://www.npmjs.com/package/@wilsoon/auth-provider-auth0)
reads RBAC permissions and namespaced roles, keeps the Organization, recognises
machine-to-machine tokens, and builds `/v2/logout` URLs.

```ts
import { createAuthClient } from "@wilsoon/auth-core";
import { auth0, auth0Issuer } from "@wilsoon/auth-provider-auth0";

const client = createAuthClient({
  issuer: auth0Issuer("acme.us.auth0.com"),
  clientId: process.env.AUTH0_CLIENT_ID,
  clientSecret: process.env.AUTH0_CLIENT_SECRET,
  redirectUri: "https://app.example.com/callback",
  apiAudience: "https://api.example.com",
  profile: auth0({ rolesClaim: "https://example.com/roles" }),
});

// Without `audience`, Auth0 issues an opaque access token that nothing can verify.
const { url } = await client.createAuthorizeUrl({ extraParams: client.auth0.authorizeParams() });
```

## What the profile sets

|                |                                                                                                          |
| -------------- | -------------------------------------------------------------------------------------------------------- |
| `permissions`  | The `permissions` claim, with RBAC and **Add Permissions in the Access Token** on                        |
| `roles`        | The exact claim named by `rolesClaim`. Empty without one: Auth0 has no standard roles claim             |
| Extra fields   | `organizationId` (`org_id`), `organizationName` (`org_name`) and `identityProvider` (the `sub` prefix)   |
| Machine tokens | `gty: "client-credentials"`, or a `sub` of `<azp>@clients`                                               |

Auth0 custom claims must be namespaced URLs. Core's `rolesClaim` treats dots as a path, so it
can't address them; the profile's `rolesClaim` reads the key as-is.

## Extensions

- **`client.auth0.authorizeParams({ organization })`**: `{ audience }` from `apiAudience`,
  plus `organization` when given. Pass it as `extraParams`.
- **`client.auth0.logoutUrl(returnTo, { federated })`**: Auth0's `/v2/logout` URL. Tenants with
  **RP-Initiated Logout End Session Endpoint Discovery** on can use `getLogoutUrl()` instead.
- **`client.auth0.domain`**: the tenant or custom domain.

## Setting up Auth0

1. **Create an API** and use its identifier as `apiAudience`. Turn on **RBAC** and
   **Add Permissions in the Access Token** for `permissions`.
2. **Roles need an Action**, since Auth0 doesn't put them in tokens by itself:

   ```js
   exports.onExecutePostLogin = async (event, api) => {
     const roles = event.authorization?.roles ?? [];
     api.idToken.setCustomClaim("https://example.com/roles", roles);
     api.accessToken.setCustomClaim("https://example.com/roles", roles);
   };
   ```

3. **Logout.** Add your return URL under the application's **Allowed Logout URLs**.
