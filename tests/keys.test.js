'use strict';

const { generateKeyPair, exportSPKI, exportPKCS8 } = require('jose');
const { importPublicKey, importPrivateKey, importJwtPrivateKey, importJwtPublicKey } = require('../src/utils/keys');

describe('Key_Utility', () => {
  let publicPem;
  let privatePem;

  beforeAll(async () => {
    const { publicKey, privateKey } = await generateKeyPair('RS256', { modulusLength: 2048 });
    publicPem = await exportSPKI(publicKey);
    privatePem = await exportPKCS8(privateKey);
  });

  // --- Happy path: valid PEMs ---

  test('importPublicKey with valid PEM resolves without error', async () => {
    await expect(importPublicKey(publicPem)).resolves.toBeDefined();
  });

  test('importPrivateKey with valid PEM resolves without error', async () => {
    await expect(importPrivateKey(privatePem)).resolves.toBeDefined();
  });

  test('importJwtPrivateKey with valid PEM resolves without error', async () => {
    await expect(importJwtPrivateKey(privatePem)).resolves.toBeDefined();
  });

  test('importJwtPublicKey with valid PEM resolves without error', async () => {
    await expect(importJwtPublicKey(publicPem)).resolves.toBeDefined();
  });

  // --- Error path: empty PEM ---

  test('importPublicKey with empty PEM throws error mentioning importPublicKey', async () => {
    await expect(importPublicKey('')).rejects.toThrow(/importPublicKey/);
  });

  test('importPrivateKey with empty PEM throws error mentioning importPrivateKey', async () => {
    await expect(importPrivateKey('')).rejects.toThrow(/importPrivateKey/);
  });

  test('importJwtPrivateKey with empty PEM throws error mentioning importJwtPrivateKey', async () => {
    await expect(importJwtPrivateKey('')).rejects.toThrow(/importJwtPrivateKey/);
  });

  test('importJwtPublicKey with empty PEM throws error mentioning importJwtPublicKey', async () => {
    await expect(importJwtPublicKey('')).rejects.toThrow(/importJwtPublicKey/);
  });

  // --- Error path: null / undefined ---

  test('importPublicKey with null throws error', async () => {
    await expect(importPublicKey(null)).rejects.toThrow();
  });

  test('importPublicKey with undefined throws error', async () => {
    await expect(importPublicKey(undefined)).rejects.toThrow();
  });

  // --- Error path: malformed (non-empty) PEM — triggers jose catch re-throw ---

  test('importPublicKey with malformed PEM throws error mentioning importPublicKey', async () => {
    await expect(importPublicKey('not-a-valid-pem')).rejects.toThrow(/importPublicKey/);
  });

  test('importPrivateKey with malformed PEM throws error mentioning importPrivateKey', async () => {
    await expect(importPrivateKey('not-a-valid-pem')).rejects.toThrow(/importPrivateKey/);
  });

  test('importJwtPrivateKey with malformed PEM throws error mentioning importJwtPrivateKey', async () => {
    await expect(importJwtPrivateKey('not-a-valid-pem')).rejects.toThrow(/importJwtPrivateKey/);
  });

  test('importJwtPublicKey with malformed PEM throws error mentioning importJwtPublicKey', async () => {
    await expect(importJwtPublicKey('not-a-valid-pem')).rejects.toThrow(/importJwtPublicKey/);
  });
});
