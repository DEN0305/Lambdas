# Design Document

## Overview

El **Secure Token Pipeline** es un sistema de dos AWS Lambda functions en Node.js 20 que implementa un flujo criptográfico de extremo a extremo: firma JWT + encriptación JWE en la entrada, y desencriptación JWE + validación JWT en la salida. El objetivo es proteger payloads JSON arbitrarios durante su transmisión usando estándares JOSE (JSON Object Signing and Encryption).

```
Cliente → [Encryptor Lambda] → JWE compacto → [Decryptor Lambda] → Payload original
```

El pipeline usa dos pares de claves RSA 2048-bit independientes:
- **Par JWE**: clave pública para encriptar, clave privada para desencriptar.
- **Par JWT**: clave privada para firmar, clave pública para verificar.

Toda la criptografía se delega a la librería `jose`, que implementa los estándares RFC 7516 (JWE), RFC 7515 (JWS) y RFC 7519 (JWT) de forma nativa en Node.js sin depender del módulo `crypto` directamente.

---

## Architecture

### Diagrama de flujo

```mermaid
flowchart TD
    A[Cliente HTTP] -->|event.body: JSON string| B[Encryptor Lambda]
    B --> C{Validar body}
    C -->|body ausente o vacío| D[HTTP 400]
    C -->|body no es JSON válido| D
    C -->|JSON válido| E[Parsear payload]
    E --> F[Construir JWT claims\niss, iat, exp+15min, jti=UUID v4]
    F --> G[Firmar JWT con RS256\nJWT_PRIVATE_KEY_PEM]
    G --> H[Encriptar JWE\nRSA-OAEP-256 / A256GCM\nPUBLIC_KEY_PEM]
    H -->|HTTP 200 token: JWE| I[Cliente HTTP]

    I -->|event.body.token: JWE string| J[Decryptor Lambda]
    J --> K{Validar token}
    K -->|token ausente| L[HTTP 400]
    K -->|formato inválido ≠5 segmentos| L
    K -->|5 segmentos| M[Desencriptar JWE\nPRIVATE_KEY_PEM]
    M -->|fallo criptográfico| N[HTTP 500]
    M -->|JWT string| O[Verificar firma RS256\nJWT_PUBLIC_KEY_PEM]
    O -->|firma inválida| P[HTTP 401]
    O -->|JWT válido| Q{Verificar claims}
    Q -->|exp en el pasado| R[HTTP 401]
    Q -->|iss ausente| R
    Q -->|todo válido| S[HTTP 200 payload: claims]
```

### Estructura de archivos del proyecto

```
secure-token-pipeline/
├── src/
│   ├── encryptor/
│   │   └── handler.js          # Encryptor Lambda handler
│   ├── decryptor/
│   │   └── handler.js          # Decryptor Lambda handler
│   └── utils/
│       └── keys.js             # Key_Utility: importación de claves PEM
├── scripts/
│   └── generate-keys.js        # Key_Generator: genera pares RSA para pruebas
├── tests/
│   ├── encryptor.test.js       # Test suite del Encryptor Lambda
│   └── decryptor.test.js       # Test suite del Decryptor Lambda
├── package.json
└── jest.config.js
```

### Dependencias

| Paquete | Versión | Rol |
|---------|---------|-----|
| `jose`  | ^5.x    | JWE, JWS, JWT (producción) |
| `jest`  | ^29.x   | Test runner (desarrollo) |

No se usa `jsonwebtoken`, `aws-sdk`, ni el módulo `crypto` de Node.js directamente en los handlers.

---

## Components and Interfaces

### Key_Utility (`src/utils/keys.js`)

Módulo CommonJS que expone cuatro funciones async para importar claves RSA en formato PEM usando `jose`.

```js
/**
 * Importa una clave pública RSA para encriptación JWE (RSA-OAEP-256).
 * @param {string} pem - Clave pública en formato PEM.
 * @returns {Promise<KeyLike>}
 * @throws {Error} Si el PEM es malformado o vacío.
 */
async function importPublicKey(pem)

/**
 * Importa una clave privada RSA para desencriptación JWE (RSA-OAEP-256).
 * @param {string} pem - Clave privada en formato PEM.
 * @returns {Promise<KeyLike>}
 * @throws {Error} Si el PEM es malformado o vacío.
 */
async function importPrivateKey(pem)

/**
 * Importa una clave privada RSA para firma JWT (RS256).
 * @param {string} pem - Clave privada en formato PEM.
 * @returns {Promise<KeyLike>}
 * @throws {Error} Si el PEM es malformado o vacío.
 */
async function importJwtPrivateKey(pem)

/**
 * Importa una clave pública RSA para verificación JWT (RS256).
 * @param {string} pem - Clave pública en formato PEM.
 * @returns {Promise<KeyLike>}
 * @throws {Error} Si el PEM es malformado o vacío.
 */
async function importJwtPublicKey(pem)
```

**Decisión de diseño**: Cada función especifica el algoritmo de uso (`alg`) en la llamada a `jose.importSPKI` / `jose.importPKCS8`. Esto garantiza que una clave importada para JWE no pueda usarse accidentalmente para JWT y viceversa.

**Manejo de errores**: Si el PEM es una cadena vacía o `null`/`undefined`, la función lanza `new Error('importPublicKey: PEM inválido o vacío')` antes de llamar a `jose`. Si `jose` lanza durante la importación, el error se re-lanza con contexto adicional.

---

### Encryptor Lambda (`src/encryptor/handler.js`)

```js
/**
 * Handler de la Encryptor Lambda.
 * @param {object} event - Evento Lambda con event.body (string JSON).
 * @returns {Promise<{statusCode: number, body: string}>}
 */
async function handler(event)
```

**Flujo interno**:
1. Validar `event.body` (presente y no vacío) → 400 si falla.
2. Parsear `JSON.parse(event.body)` → 400 si lanza.
3. Importar `JWT_PRIVATE_KEY_PEM` y `PUBLIC_KEY_PEM` desde `process.env` usando Key_Utility → 500 si falla.
4. Construir claims: `{ ...payload, iss: 'secure-token-pipeline', iat: now, exp: now + 900, jti: uuid() }`.
5. Firmar JWT con `new SignJWT(claims).setProtectedHeader({ alg: 'RS256' }).sign(jwtPrivateKey)`.
6. Encriptar JWE con `new CompactEncrypt(encoder.encode(jwt)).setProtectedHeader({ alg: 'RSA-OAEP-256', enc: 'A256GCM' }).encrypt(publicKey)`.
7. Retornar `{ statusCode: 200, body: JSON.stringify({ token: jwe }) }`.

**Generación de `jti`**: Se usa `crypto.randomUUID()` de Node.js (disponible desde v14.17) para generar el UUID v4. Esta es la única interacción con el módulo `crypto` nativo, y es para generación de IDs, no para operaciones criptográficas de claves.

---

### Decryptor Lambda (`src/decryptor/handler.js`)

```js
/**
 * Handler de la Decryptor Lambda.
 * @param {object} event - Evento Lambda con event.body.token (string JWE).
 * @returns {Promise<{statusCode: number, body: string}>}
 */
async function handler(event)
```

**Flujo interno**:
1. Validar `event.body?.token` (presente y no vacío) → 400 si falla.
2. Validar que el token tenga exactamente 5 segmentos separados por `.` → 400 si falla.
3. Importar `PRIVATE_KEY_PEM` y `JWT_PUBLIC_KEY_PEM` desde `process.env` usando Key_Utility → 500 si falla.
4. Desencriptar JWE con `compactDecrypt(token, privateKey)` → 500 si falla por clave inválida.
5. Verificar JWT con `jwtVerify(jwt, jwtPublicKey, { algorithms: ['RS256'] })` → 401 si firma inválida o token expirado.
6. Verificar que `payload.iss` esté presente → 401 si falta.
7. Retornar `{ statusCode: 200, body: JSON.stringify({ payload: jwtPayload }) }`.

**Decisión de diseño**: La validación del formato de 5 segmentos se hace antes de cualquier operación criptográfica para evitar errores crípticos de `jose` y retornar mensajes de error claros al cliente.

---

### Key_Generator (`scripts/generate-keys.js`)

Script standalone que usa `jose.generateKeyPair('RS256', { modulusLength: 2048 })` dos veces para producir los dos pares de claves, los exporta a PEM con `exportSPKI` / `exportPKCS8`, y los imprime a stdout con etiquetas.

```
=== JWE Keys ===
PUBLIC_KEY_PEM=-----BEGIN PUBLIC KEY-----
...
PRIVATE_KEY_PEM=-----BEGIN PRIVATE KEY-----
...

=== JWT Keys ===
JWT_PRIVATE_KEY_PEM=-----BEGIN PRIVATE KEY-----
...
JWT_PUBLIC_KEY_PEM=-----BEGIN PUBLIC KEY-----
...
```

---

## Data Models

### Evento de entrada — Encryptor Lambda

```json
{
  "body": "{\"userId\": \"abc123\", \"role\": \"admin\"}"
}
```

`event.body` es un string JSON serializado (convención API Gateway).

### Respuesta exitosa — Encryptor Lambda (HTTP 200)

```json
{
  "statusCode": 200,
  "body": "{\"token\": \"eyJhbGciOiJSU0EtT0FFUC0yNTYiLCJlbmMiOiJBMjU2R0NNIn0.abc.def.ghi.jkl\"}"
}
```

### Evento de entrada — Decryptor Lambda

```json
{
  "body": {
    "token": "eyJhbGciOiJSU0EtT0FFUC0yNTYiLCJlbmMiOiJBMjU2R0NNIn0.abc.def.ghi.jkl"
  }
}
```

### Respuesta exitosa — Decryptor Lambda (HTTP 200)

```json
{
  "statusCode": 200,
  "body": "{\"payload\": {\"userId\": \"abc123\", \"role\": \"admin\", \"iss\": \"secure-token-pipeline\", \"iat\": 1700000000, \"exp\": 1700000900, \"jti\": \"550e8400-e29b-41d4-a716-446655440000\"}}"
}
```

### Estructura interna del JWT (claims)

| Claim | Tipo | Descripción |
|-------|------|-------------|
| `iss` | string | Siempre `"secure-token-pipeline"` |
| `iat` | number | Unix timestamp de emisión |
| `exp` | number | `iat + 900` (15 minutos) |
| `jti` | string | UUID v4 generado aleatoriamente |
| `...payload` | any | Campos del payload de negocio original |

### Variables de entorno requeridas

| Variable | Lambda | Descripción |
|----------|--------|-------------|
| `PUBLIC_KEY_PEM` | Encryptor | Clave pública RSA para encriptación JWE |
| `JWT_PRIVATE_KEY_PEM` | Encryptor | Clave privada RSA para firma JWT |
| `PRIVATE_KEY_PEM` | Decryptor | Clave privada RSA para desencriptación JWE |
| `JWT_PUBLIC_KEY_PEM` | Decryptor | Clave pública RSA para verificación JWT |

### Respuestas de error

| Código | Condición | Ejemplo de body |
|--------|-----------|-----------------|
| 400 | Body ausente/vacío | `{"error": "Body is required"}` |
| 400 | Body no es JSON válido | `{"error": "Body must be valid JSON"}` |
| 400 | Token ausente | `{"error": "Token is required"}` |
| 400 | Formato JWE inválido | `{"error": "Invalid JWE format"}` |
| 401 | Firma JWT inválida | `{"error": "Signature verification failed"}` |
| 401 | Token expirado | `{"error": "Token has expired"}` |
| 500 | Fallo criptográfico | `{"error": "Cryptographic operation failed"}` |

---

## Correctness Properties

*A property is a characteristic or behavior that should hold true across all valid executions of a system — essentially, a formal statement about what the system should do. Properties serve as the bridge between human-readable specifications and machine-verifiable correctness guarantees.*

### Property 1: PEM inválido siempre lanza error descriptivo

*For any* string que no sea un PEM RSA válido (cadena vacía, `null`, texto aleatorio, PEM truncado), llamar a cualquiera de las cuatro funciones de Key_Utility (`importPublicKey`, `importPrivateKey`, `importJwtPrivateKey`, `importJwtPublicKey`) SHALL lanzar un error cuyo mensaje identifica qué clave falló al importarse.

**Validates: Requirements 1.5**

---

### Property 2: Encryptor produce JWE con estructura y algoritmos correctos

*For any* objeto JSON válido enviado como `event.body`, el Encryptor Lambda SHALL retornar HTTP 200 con un campo `token` que:
- Consiste en exactamente cinco segmentos separados por punto.
- Tiene un header JWE con `alg: "RSA-OAEP-256"` y `enc: "A256GCM"`.

**Validates: Requirements 3.4, 3.5, 3.6**

---

### Property 3: JWT interno contiene claims correctos para cualquier payload

*For any* objeto JSON válido enviado como `event.body`, el JWT interno al JWE producido por el Encryptor SHALL contener:
- Todos los campos del payload original como claims.
- Los claims estándar `iss` (valor `"secure-token-pipeline"`), `iat`, `exp` (= `iat + 900`), y `jti` (formato UUID v4).
- El header JWT con `alg: "RS256"`.

**Validates: Requirements 3.1, 3.2, 3.3**

---

### Property 4: Strings no-JSON siempre producen HTTP 400 en el Encryptor

*For any* string que no sea JSON válido enviado como `event.body`, el Encryptor Lambda SHALL retornar HTTP 400.

**Validates: Requirements 3.8**

---

### Property 5: Round-trip Encryptor → Decryptor preserva el payload original

*For any* objeto JSON válido como payload de entrada, encriptarlo con el Encryptor Lambda y luego desencriptarlo con el Decryptor Lambda SHALL producir una respuesta HTTP 200 cuyo campo `payload` contiene todos los campos del objeto original.

**Validates: Requirements 3.1, 4.1, 4.2, 4.3, 4.4**

---

### Property 6: Tokens con formato inválido siempre producen HTTP 400 en el Decryptor

*For any* string con un número de segmentos distinto de cinco (separados por punto), el Decryptor Lambda SHALL retornar HTTP 400.

**Validates: Requirements 4.6**

---

## Error Handling

### Estrategia general

Todos los errores se capturan en bloques `try/catch` en cada handler. Ningún error expone material de claves, stack traces internos, ni detalles criptográficos en la respuesta HTTP.

### Tabla de errores por componente

#### Key_Utility

| Condición | Comportamiento |
|-----------|---------------|
| PEM vacío o `null`/`undefined` | Lanza `Error('importPublicKey: PEM inválido o vacío')` (nombre de función específico) |
| PEM malformado (jose lanza) | Re-lanza con mensaje `'importPublicKey: fallo al importar clave — <mensaje original>'` |

#### Encryptor Lambda

| Condición | HTTP | Body |
|-----------|------|------|
| `event.body` ausente o vacío | 400 | `{"error": "Body is required"}` |
| `event.body` no es JSON válido | 400 | `{"error": "Body must be valid JSON"}` |
| Clave inválida/ausente en env vars | 500 | `{"error": "Cryptographic operation failed"}` |
| Fallo en SignJWT o CompactEncrypt | 500 | `{"error": "Cryptographic operation failed"}` |

#### Decryptor Lambda

| Condición | HTTP | Body |
|-----------|------|------|
| `event.body.token` ausente | 400 | `{"error": "Token is required"}` |
| Token sin exactamente 5 segmentos | 400 | `{"error": "Invalid JWE format"}` |
| Clave inválida/ausente en env vars | 500 | `{"error": "Cryptographic operation failed"}` |
| Fallo en compactDecrypt | 500 | `{"error": "Cryptographic operation failed"}` |
| Firma JWT inválida | 401 | `{"error": "Signature verification failed"}` |
| JWT expirado (`exp` en el pasado) | 401 | `{"error": "Token has expired"}` |
| `iss` ausente en JWT | 401 | `{"error": "Token issuer missing"}` |

### Principios de seguridad en errores

- Los mensajes de error HTTP **nunca** incluyen el contenido de variables de entorno, valores de claves PEM, ni detalles del stack trace.
- Los errores criptográficos de `jose` se capturan y se reemplazan por mensajes genéricos antes de retornar al cliente.
- Los errores de validación de entrada (400) sí pueden incluir información descriptiva sobre qué campo faltó o fue inválido, ya que no exponen información interna del sistema.

---

## Testing Strategy

### Enfoque dual

El proyecto usa dos tipos de pruebas complementarias:

1. **Pruebas de ejemplo (unit tests)**: Verifican comportamientos específicos con entradas concretas — casos de error, condiciones de borde, y flujos nominales específicos.
2. **Pruebas de propiedades (property-based tests)**: Verifican propiedades universales que deben cumplirse para cualquier entrada válida, usando generación aleatoria de datos.

### Librería de property-based testing

Se usa **[fast-check](https://github.com/dubzzz/fast-check)** (versión ^3.x) como librería de PBT para Node.js/Jest. Es la opción más madura del ecosistema JavaScript, con soporte nativo para Jest y generadores arbitrarios ricos.

```bash
npm install --save-dev fast-check
```

Cada property test se configura con mínimo **100 iteraciones** (`numRuns: 100`).

### Estructura de los test files

#### `tests/encryptor.test.js`

```
describe('Encryptor Lambda')
  beforeAll: generar par de claves RSA con jose.generateKeyPair, exportar a PEM, setear process.env
  
  // Unit tests (ejemplo)
  test: body ausente → 400
  test: body vacío → 400
  test: body no-JSON → 400
  test: PUBLIC_KEY_PEM inválido → 500
  test: JWT_PRIVATE_KEY_PEM inválido → 500
  
  // Property tests
  test [PROPERTY 2]: fc.property(fc.object(), payload → JWE tiene 5 segmentos y headers correctos)
  test [PROPERTY 3]: fc.property(fc.object(), payload → JWT contiene claims originales + estándar)
  test [PROPERTY 4]: fc.property(fc.string() filtrado no-JSON, string → 400)
```

#### `tests/decryptor.test.js`

```
describe('Decryptor Lambda')
  beforeAll: generar dos pares de claves RSA, exportar a PEM, setear process.env
  
  // Unit tests (ejemplo)
  test: token ausente → 400
  test: token con 4 segmentos → 400
  test: token con 6 segmentos → 400
  test: JWT firmado con clave incorrecta → 401
  test: JWT expirado → 401
  test: PRIVATE_KEY_PEM inválido → 500
  
  // Property tests
  test [PROPERTY 5]: fc.property(fc.object(), payload → round-trip produce payload original)
  test [PROPERTY 6]: fc.property(fc.string() con ≠5 segmentos, token → 400)
  
  // Integration test
  test: end-to-end Encryptor → Decryptor con payload real
```

#### `tests/keys.test.js`

```
describe('Key_Utility')
  beforeAll: generar par de claves RSA
  
  // Unit tests
  test: importPublicKey con PEM válido → resuelve sin error
  test: importPrivateKey con PEM válido → resuelve sin error
  test: importJwtPrivateKey con PEM válido → resuelve sin error
  test: importJwtPublicKey con PEM válido → resuelve sin error
  
  // Property test
  test [PROPERTY 1]: fc.property(fc.oneof(fc.constant(''), fc.string()), pem → lanza error descriptivo)
```

### Configuración de property tests

Cada property test incluye un comentario de trazabilidad:

```js
// Feature: secure-token-pipeline, Property 2: Encryptor produce JWE con estructura y algoritmos correctos
await fc.assert(
  fc.asyncProperty(fc.object(), async (payload) => {
    // ...
  }),
  { numRuns: 100 }
);
```

### Cobertura mínima

La configuración de Jest en `jest.config.js` enforza:

```js
coverageThreshold: {
  global: {
    statements: 90,
    branches: 90,
    functions: 90,
    lines: 90,
  },
},
```

### Módulo CommonJS

Todos los archivos usan `require`/`module.exports` para evitar transpilación. No se usa `import`/`export` en ningún archivo fuente ni de prueba.

### Comando de ejecución

```bash
npm test
# Ejecuta: jest --coverage
```
