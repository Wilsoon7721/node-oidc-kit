---
title: Okta
identifier: okta
order: 4
---

[`@wilsoon/auth-provider-okta`](https://www.npmjs.com/package/@wilsoon/auth-provider-okta)
reads groups into `roles`, reads the client from `cid` and the user from `uid`, recognises
service app tokens, and builds authorization server issuers.

```ts
import { createAuthClient } from "@wilsoon/auth-core";
import { okta, oktaIssuer } from "@wilsoon/auth-provider-okta";

const client = createAuthClient({
  issuer: oktaIssuer("acme.okta.com"), // https://acme.okta.com/oauth2/default
  clientId: process.env.OKTA_CLIENT_ID,
  clientSecret: process.env.OKTA_CLIENT_SECRET,
  redirectUri: "https://app.example.com/callback",
  apiAudience: "api://default",
  scope: ["openid", "profile", "email", "groups", "offline_access"],
  profile: okta(),
});
```

## What the profile sets

|                |                                                                                                       |
| -------------- | ----------------------------------------------------------------------------------------------------- |
| `roles`        | Group names from `groups`, without `Everyone`. Turn off with `okta({ groupsAsRoles: false })`         |
| Extra fields   | `userId` (the `00u…` ID), `groups` and `username` (`preferred_username`)                              |
| Client ID      | `cid`, which Okta uses instead of `client_id` or `azp`                                                |
| User ID        | `uid`, so `resolveSession()` matches an access token to its user even though its `sub` is the login   |
| Machine tokens | Service app tokens: `sub` equals `cid` and there's no `uid`                                           |

`okta({ ignoreGroups })` changes which groups stay out of `roles` (default `["Everyone"]`);
they stay in `groups`. `client.okta.orgUrl` and `client.okta.authorizationServerId` describe
the issuer.

## Setting up Okta

1. **Use a custom authorization server.** The org authorization server
   (`oktaIssuer(domain, null)`) signs users in, but its access tokens are only for Okta's own
   APIs, and the profile warns when you use it. Every org has a custom server called
   `default`, whose audience is `api://default`.
2. **Add a groups claim** in the authorization server's **Claims**, with a filter such as
   "Matches regex `.*`". Add it to the ID token too if you verify ID tokens on their own.
3. **Pin the audience** to the authorization server's audience.
4. **Logout.** `client.getLogoutUrl()` uses the server's `end_session_endpoint`. Add the URI
   under the app's **Sign-out redirect URIs**.

Okta's free Integrator plan doesn't allow `client_credentials` on custom authorization
servers, so service app tokens need a paid org.
