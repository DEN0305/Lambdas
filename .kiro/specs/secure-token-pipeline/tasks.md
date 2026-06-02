# Implementation Plan: Secure Token Pipeline

## Overview

Implementación incremental del pipeline criptográfico en Node.js 20 con CommonJS. Se construye de abajo hacia arriba: primero la configuración del proyecto, luego la utilidad de claves, después los handlers de las Lambdas, y finalmente las suites de pruebas. Cada paso integra lo anterior para evitar código huérfano.

## Tasks

- [x] 1. Configurar el proyecto Node.js y las dependencias
  - Crear `package.json` con `jose` como dependencia de producción, `jest@^29` y `fast-check@^3` como dependencias de desarrollo
  - Agregar script `"test": "jest --coverage"` en `package.json`
  - Crear `jest.config.js` con `testEnvironment: 'node'`, `collectCoverage: true`, patrón `**/*.test.js`, y `coverageThreshold` al 90% en statements, branches, functions y lines
  - Crear la estructura de directorios: `src/encryptor/`, `src/decryptor/`, `src/utils/`, `scripts/`, `tests/`
  - _Requirements: 7.1, 7.2, 7.3, 7.4, 7.5_

- [ ] 2. Implementar Key_Utility (`src/utils/keys.js`)
  - [x] 2.1 Implementar las cuatro funciones de importación de claves PEM
    - Exportar `importPublicKey(pem)` usando `jose.importSPKI` con `alg: 'RSA-OAEP-256'`
    - Exportar `importPrivateKey(pem)` usando `jose.importPKCS8` con `alg: 'RSA-OAEP-256'`
    - Exportar `importJwtPrivateKey(pem)` usando `jose.importPKCS8` con `alg: 'RS256'`
    - Exportar `importJwtPublicKey(pem)` usando `jose.importSPKI` con `alg: 'RS256'`
    - Validar que el PEM no sea vacío, `null` ni `undefined` antes de llamar a `jose`; lanzar `Error('<functionName>: PEM inválido o vacío')` si falla
    - Re-lanzar errores de `jose` con mensaje `'<functionName>: fallo al importar clave — <mensaje original>'`
    - Usar `module.exports` con las cuatro funciones
    - _Requirements: 1.1, 1.2, 1.3, 1.4, 1.5, 1.6_

  - [ ]* 2.2 Escribir prueba de propiedad para Key_Utility (Property 1)
    - **Property 1: PEM inválido siempre lanza error descriptivo**
    - Usar `fc.oneof(fc.constant(''), fc.constant(null), fc.constant(undefined), fc.string())` filtrado para excluir PEMs válidos
    - Verificar que cada una de las cuatro funciones lanza un error cuyo mensaje identifica la función que falló
    - Configurar con `numRuns: 100`
    - **Validates: Requirements 1.5**

  - [ ]* 2.3 Escribir unit tests para Key_Utility (`tests/keys.test.js`)
    - `beforeAll`: generar un par de claves RSA con `jose.generateKeyPair('RS256', { modulusLength: 2048 })` y exportar a PEM
    - Test: `importPublicKey` con PEM válido resuelve sin error
    - Test: `importPrivateKey` con PEM válido resuelve sin error
    - Test: `importJwtPrivateKey` con PEM válido resuelve sin error
    - Test: `importJwtPublicKey` con PEM válido resuelve sin error
    - Test: cada función lanza con PEM vacío
    - _Requirements: 1.1, 1.2, 1.3, 1.4, 1.5_

- [x] 3. Implementar Key_Generator (`scripts/generate-keys.js`)
  - Usar `jose.generateKeyPair('RS256', { modulusLength: 2048 })` dos veces: un par para JWE y otro para JWT
  - Exportar cada clave a PEM con `jose.exportSPKI` / `jose.exportPKCS8`
  - Imprimir a stdout con etiquetas `=== JWE Keys ===` y `=== JWT Keys ===` y los nombres de variable `PUBLIC_KEY_PEM`, `PRIVATE_KEY_PEM`, `JWT_PRIVATE_KEY_PEM`, `JWT_PUBLIC_KEY_PEM`
  - El script debe completar y salir sin interacción del usuario
  - _Requirements: 2.1, 2.2, 2.3, 2.4_

- [ ] 4. Implementar Encryptor Lambda (`src/encryptor/handler.js`)
  - [x] 4.1 Implementar validación de entrada y construcción de claims
    - Validar que `event.body` esté presente y no sea cadena vacía; retornar HTTP 400 con `{"error": "Body is required"}` si falla
    - Parsear `JSON.parse(event.body)` en bloque try/catch; retornar HTTP 400 con `{"error": "Body must be valid JSON"}` si lanza
    - Construir claims: `{ ...payload, iss: 'secure-token-pipeline', iat: now, exp: now + 900, jti: crypto.randomUUID() }`
    - _Requirements: 3.1, 3.2, 3.7, 3.8_

  - [x] 4.2 Implementar firma JWT y encriptación JWE
    - Importar `JWT_PRIVATE_KEY_PEM` y `PUBLIC_KEY_PEM` desde `process.env` usando Key_Utility; capturar errores y retornar HTTP 500 con `{"error": "Cryptographic operation failed"}`
    - Firmar JWT con `new SignJWT(claims).setProtectedHeader({ alg: 'RS256' }).sign(jwtPrivateKey)`
    - Encriptar JWE con `new CompactEncrypt(new TextEncoder().encode(jwt)).setProtectedHeader({ alg: 'RSA-OAEP-256', enc: 'A256GCM' }).encrypt(publicKey)`
    - Retornar HTTP 200 con `{"token": jwe}`
    - Exportar `handler` como named export con `module.exports = { handler }`; no usar default export
    - No usar `jsonwebtoken` ni `aws-sdk`
    - _Requirements: 3.3, 3.4, 3.5, 3.6, 3.9, 3.10, 3.11, 3.12_

  - [ ]* 2.4 Escribir prueba de propiedad para Encryptor — estructura JWE (Property 2)
    - **Property 2: Encryptor produce JWE con estructura y algoritmos correctos**
    - Usar `fc.object()` para generar payloads JSON arbitrarios
    - Verificar que la respuesta sea HTTP 200, que `token` tenga exactamente 5 segmentos separados por punto, y que el header JWE decodificado contenga `alg: "RSA-OAEP-256"` y `enc: "A256GCM"`
    - Configurar con `numRuns: 100`
    - **Validates: Requirements 3.4, 3.5, 3.6**

  - [ ]* 2.5 Escribir prueba de propiedad para Encryptor — claims JWT internos (Property 3)
    - **Property 3: JWT interno contiene claims correctos para cualquier payload**
    - Usar `fc.object()` para generar payloads JSON arbitrarios
    - Desencriptar el JWE resultante y verificar que el JWT interno contenga todos los campos del payload original, `iss: "secure-token-pipeline"`, `iat`, `exp = iat + 900`, y `jti` en formato UUID v4
    - Verificar que el header JWT tenga `alg: "RS256"`
    - Configurar con `numRuns: 100`
    - **Validates: Requirements 3.1, 3.2, 3.3**

  - [ ]* 2.6 Escribir prueba de propiedad para Encryptor — strings no-JSON (Property 4)
    - **Property 4: Strings no-JSON siempre producen HTTP 400 en el Encryptor**
    - Usar `fc.string()` filtrado para excluir strings que sean JSON válido
    - Verificar que la respuesta sea siempre HTTP 400
    - Configurar con `numRuns: 100`
    - **Validates: Requirements 3.8**

  - [ ]* 2.7 Escribir unit tests para Encryptor Lambda (`tests/encryptor.test.js`)
    - `beforeAll`: generar par de claves RSA con `jose.generateKeyPair`, exportar a PEM, setear `process.env.PUBLIC_KEY_PEM` y `process.env.JWT_PRIVATE_KEY_PEM`
    - Test: payload JSON válido → HTTP 200 con `token` de 5 segmentos (Requirement 5.1)
    - Test: JWE producido puede desencriptarse con la clave privada correspondiente (Requirement 5.2)
    - Test: JWT interno contiene claims `iss`, `iat`, `exp`, `jti` (Requirement 5.3)
    - Test: `exp` es al menos 14 minutos y 59 segundos después de `iat` (Requirement 5.4)
    - Test: `event.body` ausente → HTTP 400 (Requirement 5.5)
    - Test: `event.body` vacío → HTTP 400 (Requirement 5.5)
    - Test: `event.body` no-JSON → HTTP 400 (Requirement 5.6)
    - Test: `PUBLIC_KEY_PEM` inválido → HTTP 500 (Requirement 5.7)
    - _Requirements: 5.1, 5.2, 5.3, 5.4, 5.5, 5.6, 5.7, 5.8, 5.9, 5.10_

- [x] 5. Checkpoint — Verificar Encryptor y Key_Utility
  - Ensure all tests pass, ask the user if questions arise.

- [ ] 6. Implementar Decryptor Lambda (`src/decryptor/handler.js`)
  - [x] 6.1 Implementar validación de entrada del token JWE
    - Validar que `event.body?.token` esté presente y no sea vacío; retornar HTTP 400 con `{"error": "Token is required"}` si falla
    - Validar que el token tenga exactamente 5 segmentos separados por `.`; retornar HTTP 400 con `{"error": "Invalid JWE format"}` si falla
    - _Requirements: 4.5, 4.6_

  - [x] 6.2 Implementar desencriptación JWE y verificación JWT
    - Importar `PRIVATE_KEY_PEM` y `JWT_PUBLIC_KEY_PEM` desde `process.env` usando Key_Utility; capturar errores y retornar HTTP 500 con `{"error": "Cryptographic operation failed"}`
    - Desencriptar JWE con `compactDecrypt(token, privateKey)`; capturar errores y retornar HTTP 500
    - Verificar JWT con `jwtVerify(jwt, jwtPublicKey, { algorithms: ['RS256'] })`; capturar `JWTExpired` y retornar HTTP 401 con `{"error": "Token has expired"}`, capturar errores de firma y retornar HTTP 401 con `{"error": "Signature verification failed"}`
    - Verificar que `payload.iss` esté presente; retornar HTTP 401 con `{"error": "Token issuer missing"}` si falta
    - Retornar HTTP 200 con `{"payload": jwtPayload}`
    - Exportar `handler` como named export con `module.exports = { handler }`; no usar default export
    - No usar `jsonwebtoken` ni `aws-sdk`
    - _Requirements: 4.1, 4.2, 4.3, 4.4, 4.7, 4.8, 4.9, 4.10, 4.11, 4.12_

  - [ ]* 6.3 Escribir prueba de propiedad para Decryptor — round-trip (Property 5)
    - **Property 5: Round-trip Encryptor → Decryptor preserva el payload original**
    - Usar `fc.object()` para generar payloads JSON arbitrarios
    - Llamar al handler del Encryptor con el payload, luego pasar el token resultante al handler del Decryptor
    - Verificar que la respuesta final sea HTTP 200 y que `payload` contenga todos los campos del objeto original
    - Configurar con `numRuns: 100`
    - **Validates: Requirements 3.1, 4.1, 4.2, 4.3, 4.4**

  - [ ]* 6.4 Escribir prueba de propiedad para Decryptor — formato inválido (Property 6)
    - **Property 6: Tokens con formato inválido siempre producen HTTP 400 en el Decryptor**
    - Usar `fc.string()` o `fc.array(fc.string())` para generar strings con número de segmentos distinto de 5 al separar por `.`
    - Verificar que la respuesta sea siempre HTTP 400
    - Configurar con `numRuns: 100`
    - **Validates: Requirements 4.6**

  - [x]* 6.5 Escribir unit tests para Decryptor Lambda (`tests/decryptor.test.js`)
    - `beforeAll`: generar dos pares de claves RSA con `jose.generateKeyPair`, exportar a PEM, setear `process.env.PRIVATE_KEY_PEM` y `process.env.JWT_PUBLIC_KEY_PEM`
    - Test: JWE válido → HTTP 200 con `payload` conteniendo los claims originales (Requirement 6.1)
    - Test: JWE cuyo JWT fue firmado con clave incorrecta → HTTP 401 (Requirement 6.2)
    - Test: JWE cuyo JWT tiene `exp` en el pasado → HTTP 401 (Requirement 6.3)
    - Test: `event.body.token` ausente → HTTP 400 (Requirement 6.4)
    - Test: token con 4 segmentos → HTTP 400 (Requirement 6.5)
    - Test: token con 6 segmentos → HTTP 400 (Requirement 6.5)
    - Test: `PRIVATE_KEY_PEM` inválido → HTTP 500 (Requirement 6.6)
    - Test end-to-end: llamar Encryptor handler → Decryptor handler → HTTP 200 con payload original (Requirement 6.7)
    - _Requirements: 6.1, 6.2, 6.3, 6.4, 6.5, 6.6, 6.7, 6.8, 6.9, 6.10_

- [x] 7. Checkpoint final — Verificar pipeline completo
  - Ensure all tests pass, ask the user if questions arise.

## Notes

- Las tareas marcadas con `*` son opcionales y pueden omitirse para un MVP más rápido
- Todos los archivos usan CommonJS (`require`/`module.exports`) — no se usa `import`/`export`
- Los property tests usan `fast-check` con mínimo 100 iteraciones (`numRuns: 100`)
- Cada tarea referencia los requisitos específicos para trazabilidad
- Los checkpoints aseguran validación incremental antes de continuar
- Las property tests validan propiedades universales de corrección; los unit tests validan ejemplos y casos borde específicos
- El script `generate-keys.js` es solo para pruebas locales; en producción las claves se inyectan como variables de entorno
