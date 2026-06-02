'use strict';

const { generateKeyPair, exportSPKI, exportPKCS8, SignJWT, CompactEncrypt } = require('jose');
const { handler: decryptorHandler } = require('../src/decryptor/handler');
const { handler: encryptorHandler } = require('../src/encryptor/handler');

/**
 * Helper: construye un JWE de prueba que encapsula un JWT firmado.
 *
 * @param {object} payload - Claims de negocio a incluir en el JWT.
 * @param {import('jose').KeyLike} jwtPrivKey - Clave privada RS256 para firmar el JWT.
 * @param {import('jose').KeyLike} jwePublicKey - Clave pública RSA-OAEP-256 para encriptar el JWE.
 * @param {number} [expOverride] - Valor de `exp` a usar en lugar del default (now + 900).
 * @returns {Promise<string>} JWE compacto de 5 segmentos.
 */
async function createTestJwe(payload, jwtPrivKey, jwePublicKey, expOverride) {
  const now = Math.floor(Date.now() / 1000);
  const claims = {
    ...payload,
    iss: 'secure-token-pipeline',
    iat: now,
    exp: expOverride ?? now + 900,
    jti: 'test-jti',
  };
  const jwt = await new SignJWT(claims)
    .setProtectedHeader({ alg: 'RS256' })
    .sign(jwtPrivKey);
  const jwe = await new CompactEncrypt(new TextEncoder().encode(jwt))
    .setProtectedHeader({ alg: 'RSA-OAEP-256', enc: 'A256GCM' })
    .encrypt(jwePublicKey);
  return jwe;
}

describe('Decryptor Lambda', () => {
  // JWE key pair (RSA-OAEP-256): used to encrypt/decrypt the JWE wrapper
  let jwePublicKey;
  let jwePrivatePem;
  let jwePublicPem;

  // JWT key pair (valid): used to sign/verify the inner JWT
  let jwtPrivateKey;
  let jwtPublicPem;
  let jwtPrivatePem;

  // JWT key pair (wrong): used to produce a JWT with an invalid signature
  let jwtPrivateKeyWrong;

  // Saved valid env values for afterEach restore
  let savedPrivateKeyPem;
  let savedJwtPublicKeyPem;

  beforeAll(async () => {
    // Generate JWE key pair
    const jweKeyPair = await generateKeyPair('RSA-OAEP-256', { modulusLength: 2048 });
    jwePublicKey = jweKeyPair.publicKey;
    jwePrivatePem = await exportPKCS8(jweKeyPair.privateKey);
    jwePublicPem = await exportSPKI(jweKeyPair.publicKey);

    // Generate valid JWT key pair
    const jwtKeyPair = await generateKeyPair('RS256', { modulusLength: 2048 });
    jwtPrivateKey = jwtKeyPair.privateKey;
    jwtPublicPem = await exportSPKI(jwtKeyPair.publicKey);
    jwtPrivatePem = await exportPKCS8(jwtKeyPair.privateKey);

    // Generate wrong JWT key pair (for invalid-signature test)
    const jwtKeyPairWrong = await generateKeyPair('RS256', { modulusLength: 2048 });
    jwtPrivateKeyWrong = jwtKeyPairWrong.privateKey;

    // Set env vars for decryptor
    process.env.PRIVATE_KEY_PEM = jwePrivatePem;
    process.env.JWT_PUBLIC_KEY_PEM = jwtPublicPem;

    // Set env vars for encryptor (used in e2e test)
    process.env.PUBLIC_KEY_PEM = jwePublicPem;
    process.env.JWT_PRIVATE_KEY_PEM = jwtPrivatePem;

    // Save valid values for afterEach restore
    savedPrivateKeyPem = jwePrivatePem;
    savedJwtPublicKeyPem = jwtPublicPem;
  });

  afterEach(() => {
    // Restore valid env vars after each test so error tests don't bleed into others
    process.env.PRIVATE_KEY_PEM = savedPrivateKeyPem;
    process.env.JWT_PUBLIC_KEY_PEM = savedJwtPublicKeyPem;
  });

  // 1. Happy path: valid JWE → HTTP 200 with original claims in payload
  test('valid JWE returns HTTP 200 with original payload claims', async () => {
    const originalPayload = { userId: 'u-123', role: 'admin' };
    const token = await createTestJwe(originalPayload, jwtPrivateKey, jwePublicKey);

    const response = await decryptorHandler({ body: { token } });

    expect(response.statusCode).toBe(200);
    const parsed = JSON.parse(response.body);
    expect(parsed.payload).toBeDefined();
    expect(parsed.payload.userId).toBe('u-123');
    expect(parsed.payload.role).toBe('admin');
  });

  // 2. JWT signed with wrong key → HTTP 401
  test('JWE with JWT signed by wrong key returns HTTP 401', async () => {
    const token = await createTestJwe({ userId: 'u-999' }, jwtPrivateKeyWrong, jwePublicKey);

    const response = await decryptorHandler({ body: { token } });

    expect(response.statusCode).toBe(401);
  });

  // 3. Expired JWT → HTTP 401
  test('JWE with expired JWT returns HTTP 401', async () => {
    const now = Math.floor(Date.now() / 1000);
    const token = await createTestJwe({ userId: 'u-expired' }, jwtPrivateKey, jwePublicKey, now - 100);

    const response = await decryptorHandler({ body: { token } });

    expect(response.statusCode).toBe(401);
    const parsed = JSON.parse(response.body);
    expect(parsed.error).toBe('Token has expired');
  });

  // 4. Token absent → HTTP 400
  test('absent token returns HTTP 400', async () => {
    const response = await decryptorHandler({ body: {} });

    expect(response.statusCode).toBe(400);
    const parsed = JSON.parse(response.body);
    expect(parsed.error).toBe('Token is required');
  });

  // 5. Token with 4 segments → HTTP 400
  test('token with 4 segments returns HTTP 400', async () => {
    const response = await decryptorHandler({ body: { token: 'a.b.c.d' } });

    expect(response.statusCode).toBe(400);
    const parsed = JSON.parse(response.body);
    expect(parsed.error).toBe('Invalid JWE format');
  });

  // 6. Token with 6 segments → HTTP 400
  test('token with 6 segments returns HTTP 400', async () => {
    const response = await decryptorHandler({ body: { token: 'a.b.c.d.e.f' } });

    expect(response.statusCode).toBe(400);
    const parsed = JSON.parse(response.body);
    expect(parsed.error).toBe('Invalid JWE format');
  });

  // 7. Invalid PRIVATE_KEY_PEM → HTTP 500
  test('invalid PRIVATE_KEY_PEM returns HTTP 500', async () => {
    process.env.PRIVATE_KEY_PEM = 'invalid';
    const token = await createTestJwe({ userId: 'u-123' }, jwtPrivateKey, jwePublicKey);

    const response = await decryptorHandler({ body: { token } });

    expect(response.statusCode).toBe(500);
    const parsed = JSON.parse(response.body);
    expect(parsed.error).toBe('Cryptographic operation failed');
  });

  // 8. End-to-end: Encryptor → Decryptor
  test('end-to-end: encryptor output can be decrypted by decryptor', async () => {
    const encryptorResponse = await encryptorHandler({
      body: JSON.stringify({ userId: 'u-123', role: 'admin' }),
    });

    expect(encryptorResponse.statusCode).toBe(200);
    const { token } = JSON.parse(encryptorResponse.body);

    const decryptorResponse = await decryptorHandler({ body: { token } });

    expect(decryptorResponse.statusCode).toBe(200);
    const { payload } = JSON.parse(decryptorResponse.body);
    expect(payload.userId).toBe('u-123');
    expect(payload.role).toBe('admin');
  });
});
