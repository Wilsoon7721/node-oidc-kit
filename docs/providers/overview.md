---
title: Provider packages
identifier: overview
order: 1
---

Core works with any conforming OpenID provider on configuration alone. A provider profile
handles one provider's quirks for you: where it puts roles, how it marks machine tokens, how
its issuer URLs are built, and the helpers it needs under `client.<name>`.

| Package                                                                | Provider           | What it adds                                                                |
| ---------------------------------------------------------------------- | ------------------ | --------------------------------------------------------------------------- |
| [`@wilsoon/auth-provider-keycloak`](/node-oidc-kit/providers/keycloak) | Keycloak           | Realm and client roles, service account tokens, account console URL         |
| [`@wilsoon/auth-provider-entra`](/node-oidc-kit/providers/entra)       | Microsoft Entra ID | App roles, groups and overage, app-only tokens, multi-tenant apps           |
| [`@wilsoon/auth-provider-okta`](/node-oidc-kit/providers/okta)         | Okta               | Groups as roles, `cid` and `uid` matching, service app tokens               |
| [`@wilsoon/auth-provider-auth0`](/node-oidc-kit/providers/auth0)       | Auth0              | RBAC permissions, namespaced roles, Organizations, M2M tokens, `/v2/logout` |
| [`@wilsoon/auth-provider-cognito`](/node-oidc-kit/providers/cognito)   | Amazon Cognito     | User pool groups, access token verification, hosted UI logout               |

They live in [wilsoon-auth-providers-ext](https://github.com/Wilsoon7721/wilsoon-auth-providers-ext),
one package per provider. Each needs `@wilsoon/auth-core` 3.2 or later.

```bash
pnpm add @wilsoon/auth-core @wilsoon/auth-provider-keycloak
```

## Using a profile

Pass it as `profile` to `createAuthClient`:

```ts
import { createAuthClient } from "@wilsoon/auth-core";
import { keycloak, keycloakIssuer } from "@wilsoon/auth-provider-keycloak";

const client = createAuthClient({
  issuer: keycloakIssuer("https://sso.example.com", "acme"),
  clientId: "web-app",
  redirectUri: "https://app.example.com/callback",
  apiAudience: "api",
  profile: keycloak(),
});

client.keycloak.accountConsoleUrl();
```

Use `createAuthClient` rather than `new AuthClient`, and don't annotate the config as
`AuthConfig`: both widen `profile` and lose its name. With the name kept, `client.<name>` is
typed, and `verifyIdToken()`, `resolveSession()` and `handleCallback()` return the profile's
extra user fields, typed. Each package also exports a user type, such as `KeycloakUser`, for
annotating your own functions.

A `rolesClaim` or `permissionsClaim` in your config still wins over the profile.

## Versions

Each package's major version matches the auth-core major it supports, so
`@wilsoon/auth-provider-okta@3` goes with `@wilsoon/auth-core@3`. Minor and patch versions
move independently.

## Providers without a package

Not every provider needs one. **Google** works with plain core: its ID tokens verify as they
are, and its access tokens are opaque, so there is nothing to map. Ask for
`access_type: "offline"` to get a refresh token, restrict a Workspace domain with the
verified `hd` claim rather than the email suffix, and clear your own session on logout,
since Google has no `end_session_endpoint`.

For a provider with no package, set `rolesClaim` and `permissionsClaim`, or write a profile:
see [Pointing it at your own provider](/node-oidc-kit/core-concepts/your-own-provider).
New profiles are welcome as pull requests to the providers repo.
