'use strict';

const { generateKeyPair, exportSPKI, exportPKCS8 } = require('jose');

/**
 * Genera dos pares de claves RSA 2048-bit:
 * uno para encriptación/desencriptación JWE y otro para firma/verificación JWT.
 * Imprime las cuatro claves en formato PEM a stdout, listas para usar como variables de entorno.
 */
(async function main() {
  // Par de claves para JWE (RSA-OAEP-256)
  const { publicKey: jwePublicKey, privateKey: jwePrivateKey } =
    await generateKeyPair('RS256', { modulusLength: 2048 });

  // Par de claves para JWT (RS256)
  const { publicKey: jwtPublicKey, privateKey: jwtPrivateKey } =
    await generateKeyPair('RS256', { modulusLength: 2048 });

  // Exportar a PEM
  const jwePublicPem = await exportSPKI(jwePublicKey);
  const jwePrivatePem = await exportPKCS8(jwePrivateKey);
  const jwtPrivatePem = await exportPKCS8(jwtPrivateKey);
  const jwtPublicPem = await exportSPKI(jwtPublicKey);

  // Imprimir a stdout con etiquetas
  process.stdout.write('=== JWE Keys ===\n');
  process.stdout.write(`PUBLIC_KEY_PEM=${jwePublicPem}\n`);
  process.stdout.write(`PRIVATE_KEY_PEM=${jwePrivatePem}\n`);
  process.stdout.write('=== JWT Keys ===\n');
  process.stdout.write(`JWT_PRIVATE_KEY_PEM=${jwtPrivatePem}\n`);
  process.stdout.write(`JWT_PUBLIC_KEY_PEM=${jwtPublicPem}\n`);
})();
