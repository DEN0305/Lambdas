'use strict';

const { generateKeyPair, exportSPKI, exportPKCS8, compactDecrypt, decodeJwt } = require('jose');
const { handler } = require('../src/encryptor/handler');

describe('Encryptor Lambda', () => {
  let jwePrivateKey;
  let jwtPublicKey;
  let validJwePublicPem;
  let validJwtPrivatePem;

  beforeAll(async () => {
    // Generate JWE key pair (RSA-OAEP-256)
    const jweKeyPair = await generateKeyPair('RSA-OAEP-256', { modulusLength: 2048 });
    jwePrivateKey = jweKeyPair.privateKey;
    validJwePublicPem = await exportSPKI(jweKeyPair.publicKey);

    // Generate JWT key pair (RS256)
    const jwtKeyPair = await generateKeyPair('RS256', { modulusLength: 2048 });
    jwtPublicKey = jwtKeyPair.publicKey;
    validJwtPrivatePem = await exportPKCS8(jwtKeyPair.privateKey);

    // Set valid env vars
    process.env.PUBLIC_KEY_PEM = validJwePublicPem;
    process.env.JWT_PRIVATE_KEY_PEM = validJwtPrivatePem;
  });

  afterEach(() => {
    // Restore valid env vars after each test so error tests don't bleed into others
    process.env.PUBLIC_KEY_PEM = validJwePublicPem;
    process.env.JWT_PRIVATE_KEY_PEM = validJwtPrivatePem;
  });

  // 1. Happy path: valid JSON payload → HTTP 200 with 5-segment token
  test('valid JSON payload returns HTTP 200 with a 5-segment JWE token', async () => {
    const event = { body: JSON.stringify({ userId: 'u-123', role: 'admin' }) };
    const response = await handler(event);

    expect(response.statusCode).toBe(200);
    const parsed = JSON.parse(response.body);
    expect(parsed.token).toBeDefined();
    expect(parsed.token.split('.').length).toBe(5);
  });

  // 2. JWE is decryptable with the corresponding private key
  test('produced JWE can be decrypted with the JWE private key', async () => {
    const event = { body: JSON.stringify({ userId: 'u-123', role: 'admin' }) };
    const response = await handler(event);
    const { token } = JSON.parse(response.body);

    await expect(compactDecrypt(token, jwePrivateKey)).resolves.toBeDefined();
  });

  // 3. Internal JWT contains iss, iat, exp, jti claims
  test('internal JWT contains iss, iat, exp, jti claims', async () => {
    const event = { body: JSON.stringify({ userId: 'u-123', role: 'admin' }) };
    const response = await handler(event);
    const { token } = JSON.parse(response.body);

    const { plaintext } = await compactDecrypt(token, jwePrivateKey);
    const jwt = new TextDecoder().decode(plaintext);
    const claims = decodeJwt(jwt);

    expect(claims.iss).toBeDefined();
    expect(claims.iat).toBeDefined();
    expect(claims.exp).toBeDefined();
    expect(claims.jti).toBeDefined();
  });

  // 4. exp is at least 14 min 59 sec in the future
  test('exp claim is at least 14 minutes and 59 seconds after now', async () => {
    const event = { body: JSON.stringify({ userId: 'u-123', role: 'admin' }) };
    const response = await handler(event);
    const { token } = JSON.parse(response.body);

    const { plaintext } = await compactDecrypt(token, jwePrivateKey);
    const jwt = new TextDecoder().decode(plaintext);
    const claims = decodeJwt(jwt);

    const minExp = Math.floor(Date.now() / 1000) + 14 * 60 + 59;
    expect(claims.exp).toBeGreaterThanOrEqual(minExp);
  });

  // 5. event.body absent → HTTP 400
  test('absent event.body returns HTTP 400', async () => {
    const response = await handler({});
    expect(response.statusCode).toBe(400);
  });

  // 6. event.body empty string → HTTP 400
  test('empty event.body returns HTTP 400', async () => {
    const response = await handler({ body: '' });
    expect(response.statusCode).toBe(400);
  });

  // 7. event.body non-JSON → HTTP 400
  test('non-JSON event.body returns HTTP 400', async () => {
    const response = await handler({ body: 'not-json' });
    expect(response.statusCode).toBe(400);
  });

  // 8. Invalid PUBLIC_KEY_PEM → HTTP 500
  test('invalid PUBLIC_KEY_PEM returns HTTP 500', async () => {
    process.env.PUBLIC_KEY_PEM = 'invalid-key';
    const response = await handler({ body: JSON.stringify({ userId: 'u-123' }) });
    expect(response.statusCode).toBe(500);
  });
});
