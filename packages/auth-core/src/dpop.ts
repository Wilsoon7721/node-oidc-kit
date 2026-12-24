import { calculateJwkThumbprint, EmbeddedJWK, exportJWK, generateKeyPair, importJWK, jwtVerify, SignJWT, type JWK, type KeyLike } from "jose";
import { DpopError } from "./errors";
import { getWebCrypto } from "./utils";

/** The algorithm this library's own proofs are signed with, which RFC 9449 providers support in practice. */
const PROOF_ALGORITHM = "ES256";

/** The proof algorithms {@link verifyDpopProof} accepts. All asymmetric: a shared key proves nothing about who holds it. */
export const DPOP_ALGORITHMS: readonly string[] = ["ES256", "EdDSA", "RS256"];

const DEFAULT_PROOF_AGE_SECONDS = 180;
const DEFAULT_PROOF_TOLERANCE_SECONDS = 60;

/** The key pair tokens are bound to. Make one with {@link generateDpopKey}. */
export interface DpopKey {
  /** Signs the proofs. Non-extractable in browsers unless asked otherwise. */
  privateKey: KeyLike | Uint8Array;
  /** The public half, sent inside every proof. */
  publicJwk: JWK;
  /** The RFC 7638 thumbprint, which bound tokens carry as `cnf.jkt`. */
  thumbprint: string;
}

/**
 * Generates a key for DPoP (RFC 9449).
 *
 * @param options Set `extractable` to be able to save the key with {@link exportDpopKey}.
 */
export async function generateDpopKey(options: { extractable?: boolean } = {}): Promise<DpopKey> {
  const { privateKey, publicKey } = await generateKeyPair(PROOF_ALGORITHM, { extractable: options.extractable === true });
  const { kty, crv, x, y } = await exportJWK(publicKey);
  const publicJwk: JWK = { kty, crv, x, y };
  return { privateKey, publicJwk, thumbprint: await calculateJwkThumbprint(publicJwk) };
}

/**
 * The private JWK of an extractable key, for a CLI or server that has to keep it as long as its refresh token.
 * Store it like a password, and refrain from storing it beside the tokens it protects.
 */
export async function exportDpopKey(key: DpopKey): Promise<JWK> {
  return exportJWK(key.privateKey);
}

/** @throws {DpopError} If the JWK is not a private P-256 key. */
export async function importDpopKey(jwk: JWK): Promise<DpopKey> {
  const { kty, crv, x, y, d } = jwk ?? {};
  if (kty !== "EC" || crv !== "P-256" || !x || !y || !d) throw new DpopError("A DPoP key must be a private P-256 JWK, as returned by exportDpopKey().");

  const publicJwk: JWK = { kty, crv, x, y };
  return { privateKey: await importJWK({ ...publicJwk, d }, PROOF_ALGORITHM), publicJwk, thumbprint: await calculateJwkThumbprint(publicJwk) };
}

/** What a proof is for. */
export interface DpopProofTarget {
  /** The request's HTTP method. */
  method: string;
  /** The request's URL. The query and fragment are ignored. */
  url: string | URL;
  /** The access token sent with the request, when there is one. */
  accessToken?: string;
}

const targetUrl = (value: string | URL): string => {
  const url = new URL(value);
  return `${url.origin}${url.pathname}`;
};

const accessTokenHash = async (token: string): Promise<string> => {
  const digest = new Uint8Array(await getWebCrypto().subtle.digest("SHA-256", new TextEncoder().encode(token)));
  return btoa(String.fromCharCode(...digest))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=/g, "");
};

/** Signs the `DPoP` header for one request. A proof is single-use, so make a new one for every attempt. */
export async function createDpopProof(key: DpopKey, target: DpopProofTarget & { nonce?: string }): Promise<string> {
  return new SignJWT({
    jti: getWebCrypto().randomUUID(),
    htm: target.method.toUpperCase(),
    htu: targetUrl(target.url),
    ...(target.accessToken ? { ath: await accessTokenHash(target.accessToken) } : {}),
    ...(target.nonce ? { nonce: target.nonce } : {}),
  })
    .setProtectedHeader({ alg: PROOF_ALGORITHM, typ: "dpop+jwt", jwk: key.publicJwk })
    .setIssuedAt()
    .sign(key.privateKey);
}

/** Options for {@link verifyDpopProof}. */
export interface VerifyDpopProofOptions extends DpopProofTarget {
  /** How old a proof may be, in seconds (default 180). */
  maxAgeSeconds?: number;
  /** Leeway for clocks that disagree, in seconds (default 60). */
  clockToleranceSeconds?: number;
  /**
   * Records a proof's id and answers whether it was seen before, e.g. a Redis `SET NX` kept for `ttlSeconds`.
   * Without it a proof captured in transit can be replayed on the same method and URL until it ages out.
   */
  isReplay?: (id: string, ttlSeconds: number) => boolean | Promise<boolean>;
}

/**
 * Checks a `DPoP` header against the request it came with: signature, method, URL, age and access token.
 * The caller still has to compare the thumbprint with the token's `cnf.jkt`, which {@link AuthClient.verifyRequest} does.
 *
 * @returns The thumbprint of the key that signed it.
 * @throws {DpopError} If any check fails.
 */
export async function verifyDpopProof(proof: string, options: VerifyDpopProofOptions): Promise<string> {
  const maxAge = options.maxAgeSeconds ?? DEFAULT_PROOF_AGE_SECONDS;
  const tolerance = options.clockToleranceSeconds ?? DEFAULT_PROOF_TOLERANCE_SECONDS;

  let claims: Record<string, unknown>;
  let thumbprint: string;
  try {
    const { payload, protectedHeader } = await jwtVerify(proof, EmbeddedJWK, { typ: "dpop+jwt", algorithms: [...DPOP_ALGORITHMS], maxTokenAge: maxAge, clockTolerance: tolerance, requiredClaims: ["jti", "htm", "htu"] });
    if ("d" in (protectedHeader.jwk as object)) throw new Error("the proof contains a private key");
    claims = payload;
    thumbprint = await calculateJwkThumbprint(protectedHeader.jwk as JWK);
  } catch (error) {
    throw new DpopError("The DPoP proof is malformed, expired or not signed by its own key.", { cause: error });
  }

  if (typeof claims.jti !== "string" || !claims.jti) throw new DpopError("The DPoP proof has no usable `jti`.");
  if (claims.htm !== options.method.toUpperCase()) throw new DpopError("The DPoP proof is for another method.");

  let provenUrl: string | undefined;
  try {
    provenUrl = targetUrl(claims.htu as string);
  } catch {}
  if (provenUrl !== targetUrl(options.url)) throw new DpopError(`The DPoP proof is for another URL than ${targetUrl(options.url)}.`);

  if (options.accessToken !== undefined && claims.ath !== (await accessTokenHash(options.accessToken))) throw new DpopError("The DPoP proof is for another access token.");
  if (await options.isReplay?.(`${thumbprint}:${claims.jti}`, maxAge + 2 * tolerance)) throw new DpopError("The DPoP proof was already used.");

  return thumbprint;
}

/** The key a token's claims say it is bound to, if any. */
export function boundKeyOf(claims: Readonly<Record<string, unknown>>): string | undefined {
  const jkt = (claims.cnf as { jkt?: unknown } | null | undefined)?.jkt;
  return typeof jkt === "string" && jkt.length > 0 ? jkt : undefined;
}
