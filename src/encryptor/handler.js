'use strict';

const { SignJWT, CompactEncrypt } = require('jose');
const { importPublicKey, importJwtPrivateKey } = require('../utils/keys');

/**
 * Handler de la Encryptor Lambda.
 *
 * Recibe un evento Lambda con `event.body` como string JSON, construye un JWT
 * firmado con RS256 y lo encripta como JWE compacto (RSA-OAEP-256 / A256GCM).
 *
 * @param {object} event - Evento Lambda.
 * @param {string} [event.body] - Payload JSON serializado como string.
 * @returns {Promise<{statusCode: number, body: string}>} Respuesta HTTP con el
 *   token JWE en caso de éxito, o un mensaje de error en caso de fallo.
 */
async function handler(event) {
  // --- 4.1: Validación de entrada ---

  // Validar que event.body esté presente y no sea cadena vacía
  if (!event.body || event.body === '') {
    return {
      statusCode: 400,
      body: JSON.stringify({ error: 'Body is required' }),
    };
  }

  // Parsear el body como JSON
  let payload;
  try {
    payload = JSON.parse(event.body);
  } catch (_err) {
    return {
      statusCode: 400,
      body: JSON.stringify({ error: 'Body must be valid JSON' }),
    };
  }

  // Construir claims con timestamps en segundos (no milisegundos)
  const nowInSeconds = Math.floor(Date.now() / 1000);
  const claims = {
    ...payload,
    iss: 'secure-token-pipeline',
    iat: nowInSeconds,
    exp: nowInSeconds + 900,
    jti: crypto.randomUUID(),
  };

  // --- 4.2: Firma JWT y encriptación JWE ---

  try {
    // Importar claves desde variables de entorno
    const [jwtPrivateKey, publicKey] = await Promise.all([
      importJwtPrivateKey(process.env.JWT_PRIVATE_KEY_PEM),
      importPublicKey(process.env.PUBLIC_KEY_PEM),
    ]);

    // Firmar JWT con RS256
    const jwt = await new SignJWT(claims)
      .setProtectedHeader({ alg: 'RS256' })
      .sign(jwtPrivateKey);

    // Encriptar JWE con RSA-OAEP-256 / A256GCM
    const jwe = await new CompactEncrypt(new TextEncoder().encode(jwt))
      .setProtectedHeader({ alg: 'RSA-OAEP-256', enc: 'A256GCM' })
      .encrypt(publicKey);

    return {
      statusCode: 200,
      body: JSON.stringify({ token: jwe }),
    };
  } catch (_err) {
    return {
      statusCode: 500,
      body: JSON.stringify({ error: 'Cryptographic operation failed' }),
    };
  }
}

module.exports = { handler };
