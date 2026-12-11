---
title: Amazon Cognito
identifier: cognito
order: 6
---

[`@wilsoon/auth-provider-cognito`](https://www.npmjs.com/package/@wilsoon/auth-provider-cognito)
reads user pool groups into `roles`, verifies access tokens by their `client_id`, keeps
usernames, IAM roles and federated identities, and builds hosted UI logout URLs.

```ts
import { createAuthClient } from "@wilsoon/auth-core";
import { cognito, cognitoAudience, cognitoIssuer } from "@wilsoon/auth-provider-cognito";

const client = createAuthClient({
  issuer: cognitoIssuer("eu-west-1_AbC123"),
  clientId: process.env.COGNITO_CLIENT_ID,
  clientSecret: process.env.COGNITO_CLIENT_SECRET,
  redirectUri: "https://app.example.com/callback",
  apiAudience: cognitoAudience(process.env.COGNITO_CLIENT_ID),
  profile: cognito(),
});

const logout = await client.cognito.logoutUrl("https://app.example.com/");
```

## Access tokens

Cognito access tokens name their app client in `client_id` and carry no `aud`. The profile
reads `client_id` as the audience, only for tokens whose `token_use` is `access`. Pin it with
`cognitoAudience(clientId)`, which gives `cognito:client_id:<clientId>`.

{% callout type="warning" title="Don't pin the bare client ID" %}
An ID token's `aud` is the bare client ID, so pinning it would let ID tokens pass as access
tokens. The profile refuses to start if `apiAudience` is the bare client ID.
{% /callout %}

With the audience pinned, `verifyAccessToken()`, `verifyMachineToken()` and the access token
groups in `resolveSession()` all work.

## What the profile sets

|              |                                                                                                       |
| ------------ | ----------------------------------------------------------------------------------------------------- |
| `roles`      | Group names from `cognito:groups`. Turn off with `cognito({ groupsAsRoles: false })`                  |
| Extra fields | `groups`, `username`, `iamRoles` (`cognito:roles`), `preferredIamRole` and `identityProvider`         |
| Audience     | `cognito:client_id:<client_id>` for access tokens                                                     |

A federated user also lands in a group Cognito creates for their provider, such as
`eu-west-1_AbC123_Google`, which shows up in `roles` like any other.

## Extensions

`client.cognito.region` and `client.cognito.userPoolId` come from the issuer.
`client.cognito.logoutUrl(logoutUri)` builds the hosted UI's `/logout` URL, because Cognito
advertises no `end_session_endpoint`. Set the domain with `cognito({ domain })` if it can't
be read from the authorization endpoint.

## Setting up Cognito

1. **Give the pool a domain**, Cognito's or your own, for the hosted UI (managed login).
2. **App client.** Turn on the authorization code grant with the `openid` scope, and add your
   callback and sign-out URLs.
3. **Groups.** Create groups and add users. They appear in both tokens as `cognito:groups`.
