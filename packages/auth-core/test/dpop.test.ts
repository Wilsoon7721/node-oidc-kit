import { decodeJwt, decodeProtectedHeader } from 'jose';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { AuthClient, createDpopProof, DpopError, exportDpopKey, generateDpopKey, importDpopKey, MemoryStorage, NoTokenError, verifyDpopProof, type AuthConfig, type DpopKey } from '../src/index';
import { API_AUDIENCE, CLIENT_ID, startFakeIdp, type FakeIdp } from './fake-idp';

let idp: FakeIdp;
let key: DpopKey;
const API_URL = 'https://api.example.com/reports';

const client = (config: Partial<AuthConfig> = {}) => new AuthClient({ clientId: CLIENT_ID, issuer: idp.issuer, redirectUri: 'http://localhost:3000/callback', apiAudience: API_AUDIENCE, ...config }, new MemoryStorage());

/** A token endpoint that binds to whatever key signed the proof, as a real one does. */
const bindTokens = () =>
    idp.setTokenHandler(async (_params, headers) => {
        const jkt = await verifyDpopProof(String(headers.dpop), { method: 'POST', url: `${idp.issuer}/api/token` });
        return { body: { access_token: await idp.mintAccessToken({ cnf: { jkt } }), token_type: 'DPoP', refresh_token: 'next' } };
    });

const apiRequest = (headers: Record<string, string>, method = 'GET', url = API_URL) => new Request(url, { method, headers });

beforeAll(async () => {
    idp = await startFakeIdp();
    key = await generateDpopKey();
});
afterEach(() => {
    idp.setTokenHandler(null);
    idp.setDpopAlgorithms(null);
});
afterAll(() => idp.close());

describe('getting bound tokens', () => {
    it('sends no proof unless configured', async () => {
        let proof: unknown = 'unset';
        idp.setTokenHandler(async (_params, headers) => {
            proof = headers.dpop;
            return { body: { access_token: await idp.mintAccessToken(), token_type: 'Bearer' } };
        });
        await client().refreshAccessToken('r');
        expect(proof).toBeUndefined();
    });

    it('binds the code exchange, refresh and device poll to one key', async () => {
        idp.setDpopAlgorithms(['ES256']);
        bindTokens();
        const bound = client({ dpop: true });

        const exchanged = await bound.exchangeCodeForToken('code', 'verifier');
        const refreshed = await bound.refreshAccessToken('r');
        const polled = await bound.pollDeviceToken({ deviceCode: 'd', interval: 1 });

        const thumbprints = [exchanged, refreshed, polled.state === 'done' ? polled.value : null].map((tokens) => (decodeJwt(tokens!.access_token).cnf as { jkt: string }).jkt);
        expect(new Set(thumbprints).size).toBe(1);
    });

    it('answers a nonce challenge once, and keeps the nonce for later', async () => {
        idp.setDpopAlgorithms(['ES256']);
        const nonces: unknown[] = [];
        idp.setTokenHandler(async (_params, headers) => {
            const { nonce } = decodeJwt(String(headers.dpop));
            nonces.push(nonce);
            if (nonce !== 'n1') return { status: 400, body: { error: 'use_dpop_nonce' }, headers: { 'DPoP-Nonce': 'n1' } };
            return { body: { access_token: await idp.mintAccessToken(), token_type: 'DPoP' } };
        });
        const bound = client({ dpop: key });
        await bound.refreshAccessToken('a');
        await bound.refreshAccessToken('b');
        expect(nonces).toEqual([undefined, 'n1', 'n1']);

        idp.setTokenHandler(() => ({ status: 400, body: { error: 'use_dpop_nonce' }, headers: { 'DPoP-Nonce': 'n2' } }));
        const before = idp.tokenHits;
        await expect(bound.refreshAccessToken('c')).rejects.toThrow();
        expect(idp.tokenHits - before).toBe(2);
    });

    it('refuses a provider without DPoP before spending the code, and one that ignores the proof', async () => {
        const before = idp.tokenHits;
        await expect(client({ dpop: key }).exchangeCodeForToken('code', 'verifier')).rejects.toThrow(DpopError);
        expect(idp.tokenHits).toBe(before);

        idp.setDpopAlgorithms(['ES256']);
        await expect(client({ dpop: key }).exchangeCodeForToken('code', 'verifier')).rejects.toThrow(/ignored the DPoP proof/);
    });

    it('loads the key again after its source failed', async () => {
        idp.setDpopAlgorithms(['ES256']);
        bindTokens();
        let calls = 0;
        const bound = client({ dpop: async () => { if (++calls === 1) throw new Error('locked'); return key; } });
        await expect(bound.refreshAccessToken('r')).rejects.toThrow('locked');
        await bound.refreshAccessToken('r');
        await bound.refreshAccessToken('r2');
        expect(calls).toBe(2);
    });
});

describe('using tokens', () => {
    it('presents a bound token with a proof and an unbound one as a bearer token', async () => {
        const bound = client({ dpop: key });
        const token = await idp.mintAccessToken({ cnf: { jkt: key.thumbprint } });
        await bound.getUser(token);
        expect(idp.userinfoHeaders.authorization).toBe(`DPoP ${token}`);
        await expect(verifyDpopProof(String(idp.userinfoHeaders.dpop), { method: 'GET', url: `${idp.issuer}/api/userinfo`, accessToken: token })).resolves.toBe(key.thumbprint);

        const plain = await idp.mintAccessToken();
        await bound.getUser(plain);
        expect(idp.userinfoHeaders.authorization).toBe(`Bearer ${plain}`);
        expect(idp.userinfoHeaders.dpop).toBeUndefined();
    });

    it('says so when the token belongs to another key', async () => {
        const token = await idp.mintAccessToken({ cnf: { jkt: 'other' } });
        await expect(client({ dpop: key }).fetchWithToken(token, API_URL)).rejects.toThrow(DpopError);
        await expect(client().fetchWithToken(token, API_URL)).rejects.toThrow(DpopError);
    });
});

describe('verifyRequest', () => {
    const proofFor = (accessToken: string, signer = key, url = API_URL) => createDpopProof(signer, { method: 'GET', url, accessToken });

    it('accepts bearer tokens and bound tokens with their proof', async () => {
        const plain = await idp.mintAccessToken();
        expect((await client().verifyRequest(apiRequest({ authorization: `Bearer ${plain}` }))).subject).toBe('user-1');

        const token = await idp.mintAccessToken({ cnf: { jkt: key.thumbprint } });
        const headers = { authorization: `DPoP ${token}`, dpop: await proofFor(token) };
        expect((await client().verifyRequest(apiRequest(headers, 'GET', `${API_URL}?page=2`))).subject).toBe('user-1');
    });

    it('uses the public URL when a proxy changed the request', async () => {
        const token = await idp.mintAccessToken({ cnf: { jkt: key.thumbprint } });
        const request = apiRequest({ authorization: `DPoP ${token}`, dpop: await proofFor(token) }, 'GET', 'http://10.0.0.2:3000/reports');
        await expect(client().verifyRequest(request)).rejects.toThrow(DpopError);
        await expect(client().verifyRequest(request, { url: API_URL })).resolves.toBeDefined();
    });

    it('refuses every way of using a stolen bound token', async () => {
        const token = await idp.mintAccessToken({ cnf: { jkt: key.thumbprint } });
        const other = await idp.mintAccessToken({ cnf: { jkt: key.thumbprint }, jti: 'jti-2' });
        const plain = await idp.mintAccessToken();
        const thief = await generateDpopKey();
        const attempts: Record<string, Record<string, string>> = {
            bearer: { authorization: `Bearer ${token}` },
            'bearer with a proof': { authorization: `Bearer ${token}`, dpop: await proofFor(token) },
            'no proof': { authorization: `DPoP ${token}` },
            'another key': { authorization: `DPoP ${token}`, dpop: await proofFor(token, thief) },
            'proof for another token': { authorization: `DPoP ${token}`, dpop: await proofFor(other) },
            'proof for another URL': { authorization: `DPoP ${token}`, dpop: await proofFor(token, key, 'https://api.example.com/other') },
            'unbound token': { authorization: `DPoP ${plain}`, dpop: await proofFor(plain) },
        };
        for (const [name, headers] of Object.entries(attempts)) await expect(client().verifyRequest(apiRequest(headers)), name).rejects.toThrow(DpopError);
        await expect(client().verifyRequest(apiRequest({ authorization: `DPoP ${token}`, dpop: await proofFor(token) }, 'POST'))).rejects.toThrow(DpopError);
        await expect(client().verifyAccessToken(token)).rejects.toThrow(DpopError);
        await expect(client().verifyRequest(apiRequest({}))).rejects.toThrow(NoTokenError);
    });

    it('refuses a replay when the caller tracks proofs', async () => {
        const token = await idp.mintAccessToken({ cnf: { jkt: key.thumbprint } });
        const headers = { authorization: `DPoP ${token}`, dpop: await proofFor(token) };
        const seen = new Set<string>();
        const isReplay = (id: string) => seen.has(id) || !seen.add(id);
        await client().verifyRequest(apiRequest(headers), { isReplay });
        await expect(client().verifyRequest(apiRequest(headers), { isReplay })).rejects.toThrow(/already used/);
    });
});

describe('keys', () => {
    it('round-trips an extractable key and never puts the private half in a proof', async () => {
        const original = await generateDpopKey({ extractable: true });
        const restored = await importDpopKey(JSON.parse(JSON.stringify(await exportDpopKey(original))));
        expect(restored.thumbprint).toBe(original.thumbprint);

        const proof = await createDpopProof(restored, { method: 'get', url: API_URL });
        expect(decodeProtectedHeader(proof).jwk).not.toHaveProperty('d');
        await expect(verifyDpopProof(proof, { method: 'GET', url: API_URL })).resolves.toBe(original.thumbprint);
        await expect(importDpopKey(original.publicJwk)).rejects.toThrow(DpopError);
    });
});
