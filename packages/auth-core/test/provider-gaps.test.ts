import { afterAll, afterEach, beforeAll, describe, expect, expectTypeOf, it } from 'vitest';
import { AuthClient, type AuthConfig, type AuthenticatedUser, createAuthClient, defineProfile, IssuerMismatchError, MemoryStorage, TokenVerificationError } from '../src/index';
import { API_AUDIENCE, CLIENT_ID, type FakeIdp, startFakeIdp } from './fake-idp';

let idp: FakeIdp;

const config = (overrides: Partial<AuthConfig> = {}): AuthConfig => ({
    clientId: CLIENT_ID,
    issuer: idp.issuer,
    redirectUri: 'http://localhost:3000/callback',
    apiAudience: API_AUDIENCE,
    ...overrides,
});

beforeAll(async () => {
    idp = await startFakeIdp();
});

afterEach(() => {
    idp.setAdvertisedIssuer(null);
});

afterAll(async () => {
    await idp.close();
});

describe('scopes from scp', () => {
    it('reads scp as an array or a string when there is no scope claim', async () => {
        const client = new AuthClient(config(), new MemoryStorage());

        const okta = await client.verifyAccessToken(await idp.mintAccessToken({ scope: undefined, scp: ['openid', 'reports:read'] }), { requiredScopes: ['reports:read'] });
        expect(okta.scopes).toEqual(['openid', 'reports:read']);

        const entra = await client.verifyAccessToken(await idp.mintAccessToken({ scope: undefined, scp: 'Files.Read User.Read' }));
        expect(entra.scopes).toEqual(['Files.Read', 'User.Read']);
    });

    it('prefers scope over scp', async () => {
        const client = new AuthClient(config(), new MemoryStorage());
        const claims = await client.verifyAccessToken(await idp.mintAccessToken({ scope: 'openid', scp: ['admin'] }));
        expect(claims.scopes).toEqual(['openid']);
    });
});

describe('userIdOf', () => {
    // Okta: the access token's `sub` is the user's login and `uid` their ID, which is the ID token's `sub`.
    const oktaLike = defineProfile({ name: 'okta-like', userIdOf: (claims) => (typeof claims.uid === 'string' ? claims.uid : undefined) });
    const oktaAccess = () => idp.mintAccessToken({ sub: 'ada@example.com', uid: 'user-1', groups: ['Report Viewers'] });

    it("matches a session's access token to its user through the profile", async () => {
        const client = new AuthClient(config({ rolesClaim: 'groups', profile: oktaLike }), new MemoryStorage());
        const user = await client.resolveSession({ id_token: await idp.mintIdToken(), access_token: await oktaAccess() });
        expect(user.roles).toEqual(['Report Viewers']);
    });

    it('merges nothing without it, because the subjects differ', async () => {
        const client = new AuthClient(config({ rolesClaim: 'groups' }), new MemoryStorage());
        const user = await client.resolveSession({ id_token: await idp.mintIdToken(), access_token: await oktaAccess() });
        expect(user.roles).toEqual([]);
    });

    it('still refuses an access token that belongs to another user', async () => {
        const client = new AuthClient(config({ rolesClaim: 'groups', profile: oktaLike }), new MemoryStorage());
        const user = await client.resolveSession({ id_token: await idp.mintIdToken(), access_token: await idp.mintAccessToken({ sub: 'eve@example.com', uid: 'user-2', groups: ['Admins'] }) });
        expect(user.roles).toEqual([]);
    });
});

describe('accessTokenAudience', () => {
    // Cognito: access tokens carry `client_id` and `token_use: "access"`, but no `aud`.
    const cognitoLike = defineProfile({ name: 'cognito-like', accessTokenAudience: (claims) => (claims.token_use === 'access' && typeof claims.client_id === 'string' ? claims.client_id : undefined) });
    const cognitoAccess = (overrides: Record<string, unknown> = {}) => idp.mintAccessToken({ aud: undefined, token_use: 'access', client_id: CLIENT_ID, 'cognito:groups': ['admins'], ...overrides });
    const client = (profile = cognitoLike) => new AuthClient(config({ apiAudience: CLIENT_ID, rolesClaim: 'cognito:groups', profile }), new MemoryStorage());

    it('verifies a token without aud against the audience the profile reads', async () => {
        const claims = await client().verifyAccessToken(await cognitoAccess());
        expect(claims).toMatchObject({ audience: [], clientId: CLIENT_ID, roles: ['admins'] });
    });

    it('refuses it when that audience is not the pinned one', async () => {
        await expect(client().verifyAccessToken(await cognitoAccess({ client_id: 'another-app' }))).rejects.toThrow(TokenVerificationError);
    });

    it('refuses it when the profile names no audience, such as for an ID token', async () => {
        await expect(client().verifyAccessToken(await cognitoAccess({ token_use: 'id' }))).rejects.toThrow(/missing required "aud"/);
    });

    it('refuses it without the hook, as before', async () => {
        const plain = new AuthClient(config({ apiAudience: CLIENT_ID }), new MemoryStorage());
        await expect(plain.verifyAccessToken(await cognitoAccess())).rejects.toThrow(TokenVerificationError);
    });

    it('never consults the hook when aud is present', async () => {
        await expect(client().verifyAccessToken(await cognitoAccess({ aud: 'https://someone-else.example.com' }))).rejects.toThrow(/unexpected "aud"/);
    });

    it("adds the session access token's roles", async () => {
        const user = await client().resolveSession({ id_token: await idp.mintIdToken(), access_token: await cognitoAccess() });
        expect(user.roles).toEqual(['admins']);
    });
});

describe('acceptIssuer', () => {
    // Multi-tenant Entra ID: discovery advertises a `{tenantid}` template, and each token carries its own tenant's issuer.
    const template = () => `${idp.issuer}/{tenantid}/v2.0`;
    const tenantIssuer = (tid: string) => `${idp.issuer}/${tid}/v2.0`;
    const multiTenant = () => defineProfile({ name: 'entra-like', acceptIssuer: (issuer, claims) => (claims ? typeof claims.tid === 'string' && issuer === tenantIssuer(claims.tid) : issuer === template()) });

    it('lets discovery advertise an issuer the profile accepts', async () => {
        idp.setAdvertisedIssuer(template());
        await expect(new AuthClient(config(), new MemoryStorage()).verifyIdToken(await idp.mintIdToken())).rejects.toThrow(IssuerMismatchError);

        const client = new AuthClient(config({ profile: multiTenant() }), new MemoryStorage());
        const user = await client.verifyIdToken(await idp.mintIdToken({ tid: 'tenant-a' }, { issuer: tenantIssuer('tenant-a') }));
        expect(user.issuer).toBe(tenantIssuer('tenant-a'));
    });

    it("refuses a token whose issuer its claims don't prove", async () => {
        idp.setAdvertisedIssuer(template());
        const client = new AuthClient(config({ profile: multiTenant() }), new MemoryStorage());
        await expect(client.verifyIdToken(await idp.mintIdToken({ tid: 'tenant-a' }, { issuer: tenantIssuer('tenant-b') }))).rejects.toThrow(/unexpected "iss"/);
        await expect(client.verifyAccessToken(await idp.mintAccessToken({ tid: 'tenant-a' }, { issuer: 'https://evil.example.com' }))).rejects.toThrow(TokenVerificationError);
    });

    it('still accepts the advertised issuer itself', async () => {
        const client = new AuthClient(config({ profile: multiTenant() }), new MemoryStorage());
        await expect(client.verifyAccessToken(await idp.mintAccessToken())).resolves.toMatchObject({ issuer: idp.issuer });
    });
});

describe('typed profile users', () => {
    const groupsProfile = defineProfile({ name: 'groups', mapUser: (claims) => ({ groups: Array.isArray(claims.groups) ? (claims.groups as string[]) : [], tenantId: typeof claims.tid === 'string' ? claims.tid : undefined }) });

    it("types the profile's fields on every method that returns a user", async () => {
        const client = createAuthClient({ ...config(), profile: groupsProfile }, new MemoryStorage());

        // Typed through calls, because ReturnType of an overloaded method reads its last signature rather than the one a call resolves to.
        const _typesOnly = async () => {
            expectTypeOf((await client.resolveSession({})).groups).toEqualTypeOf<string[]>();
            expectTypeOf((await client.handleCallback(''))?.user?.tenantId).toEqualTypeOf<string | undefined>();
        };
        expectTypeOf(client).toMatchTypeOf<AuthClient>();

        const user = await client.verifyIdToken(await idp.mintIdToken({ groups: ['admins'] }));
        expectTypeOf(user).toEqualTypeOf<AuthenticatedUser & { groups: string[]; tenantId: string | undefined }>();
        expect(user.groups).toEqual(['admins']);
    });

    it('leaves a client without a profile typed as before', () => {
        const client = createAuthClient({ clientId: CLIENT_ID, issuer: idp.issuer }, new MemoryStorage());
        const _typesOnly = async () => expectTypeOf(await client.verifyIdToken('')).toEqualTypeOf<AuthenticatedUser>();
    });
});
