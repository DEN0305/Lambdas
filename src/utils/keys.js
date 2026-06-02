'use strict';

const { importSPKI, importPKCS8 } = require('jose');

/**
 * Importa una clave pública RSA para encriptación JWE (RSA-OAEP-256).
 * @param {string} pem - Clave pública en formato PEM.
 * @returns {Promise<import('jose').KeyLike>} La clave importada lista para usar con jose.
 * @throws {Error} Si el PEM es vacío, null, undefined o malformado.
 */
async function importPublicKey(pem) {
  if (!pem || typeof pem !== 'string' || pem.trim() === '') {
    throw new Error('importPublicKey: PEM inválido o vacío');
  }
  try {
    return await importSPKI(pem, 'RSA-OAEP-256');
  } catch (err) {
    throw new Error(`importPublicKey: fallo al importar clave — ${err.message}`);
  }
}

/**
 * Importa una clave privada RSA para desencriptación JWE (RSA-OAEP-256).
 * @param {string} pem - Clave privada en formato PEM.
 * @returns {Promise<import('jose').KeyLike>} La clave importada lista para usar con jose.
 * @throws {Error} Si el PEM es vacío, null, undefined o malformado.
 */
async function importPrivateKey(pem) {
  if (!pem || typeof pem !== 'string' || pem.trim() === '') {
    throw new Error('importPrivateKey: PEM inválido o vacío');
  }
  try {
    return await importPKCS8(pem, 'RSA-OAEP-256');
  } catch (err) {
    throw new Error(`importPrivateKey: fallo al importar clave — ${err.message}`);
  }
}

/**
 * Importa una clave privada RSA para firma JWT (RS256).
 * @param {string} pem - Clave privada en formato PEM.
 * @returns {Promise<import('jose').KeyLike>} La clave importada lista para usar con jose.
 * @throws {Error} Si el PEM es vacío, null, undefined o malformado.
 */
async function importJwtPrivateKey(pem) {
  if (!pem || typeof pem !== 'string' || pem.trim() === '') {
    throw new Error('importJwtPrivateKey: PEM inválido o vacío');
  }
  try {
    return await importPKCS8(pem, 'RS256');
  } catch (err) {
    throw new Error(`importJwtPrivateKey: fallo al importar clave — ${err.message}`);
  }
}

/**
 * Importa una clave pública RSA para verificación JWT (RS256).
 * @param {string} pem - Clave pública en formato PEM.
 * @returns {Promise<import('jose').KeyLike>} La clave importada lista para usar con jose.
 * @throws {Error} Si el PEM es vacío, null, undefined o malformado.
 */
async function importJwtPublicKey(pem) {
  if (!pem || typeof pem !== 'string' || pem.trim() === '') {
    throw new Error('importJwtPublicKey: PEM inválido o vacío');
  }
  try {
    return await importSPKI(pem, 'RS256');
  } catch (err) {
    throw new Error(`importJwtPublicKey: fallo al importar clave — ${err.message}`);
  }
}

module.exports = { importPublicKey, importPrivateKey, importJwtPrivateKey, importJwtPublicKey };
