'use strict';

const { compactDecrypt, jwtVerify } = require('jose');
const { importPrivateKey, importJwtPublicKey } = require('../utils/keys');

/**
 * Handler de la Decryptor Lambda.
 *
 * Recibe un evento Lambda con `event.body.token` como string JWE compacto,
 * lo desencripta con la clave privada RSA y verifica la firma del JWT interno.
 * Retorna el payload original si todas las validaciones pasan.
 *
 * @param {object} event - Evento Lambda.
 * @param {object} [event.body] - Objeto con el campo `token`.
 * @param {string} [event.body.token] - Token JWE compacto de 5 segmentos.
 * @returns {Promise<{statusCode: number, body: string}>} Respuesta HTTP con el
 *   payload decodificado en caso de éxito, o un mensaje de error en caso de fallo.
 */
async function handler(event) {
  // --- 6.1: Validación de entrada ---

  // Validar que event.body?.token esté presente y no sea vacío
  const token = event.body?.token;
  if (!token || token === '') {
    return {
      statusCode: 400,
      body: JSON.stringify({ error: 'Token is required' }),
    };
  }

  // Validar que el token tenga exactamente 5 segmentos separados por '.'
  if (token.split('.').length !== 5) {
    return {
      statusCode: 400,
      body: JSON.stringify({ error: 'Invalid JWE format' }),
    };
  }

  // --- 6.2: Desencriptación JWE y verificación JWT ---

  // Importar claves desde variables de entorno
  let privateKey;
  let jwtPublicKey;
  try {
    [privateKey, jwtPublicKey] = await Promise.all([
      importPrivateKey(process.env.PRIVATE_KEY_PEM),
      importJwtPublicKey(process.env.JWT_PUBLIC_KEY_PEM),
    ]);
  } catch (_err) {
    return {
      statusCode: 500,
      body: JSON.stringify({ error: 'Cryptographic operation failed' }),
    };
  }

  // Desencriptar JWE
  let plaintext;
  try {
    const result = await compactDecrypt(token, privateKey);
    plaintext = result.plaintext;
  } catch (_err) {
    return {
      statusCode: 500,
      body: JSON.stringify({ error: 'Cryptographic operation failed' }),
    };
  }

  // Decodificar el plaintext para obtener el JWT string
  const jwtString = new TextDecoder().decode(plaintext);

  // Verificar JWT con RS256
  let jwtPayload;
  try {
    const { payload } = await jwtVerify(jwtString, jwtPublicKey, { algorithms: ['RS256'] });
    jwtPayload = payload;
  } catch (err) {
    if (err.code === 'ERR_JWT_EXPIRED' || (err.message && err.message.toLowerCase().includes('expired'))) {
      return {
        statusCode: 401,
        body: JSON.stringify({ error: 'Token has expired' }),
      };
    }
    return {
      statusCode: 401,
      body: JSON.stringify({ error: 'Signature verification failed' }),
    };
  }

  // Verificar que payload.iss esté presente
  if (!jwtPayload.iss) {
    return {
      statusCode: 401,
      body: JSON.stringify({ error: 'Token issuer missing' }),
    };
  }

  return {
    statusCode: 200,
    body: JSON.stringify({ payload: jwtPayload }),
  };
}

module.exports = { handler };
