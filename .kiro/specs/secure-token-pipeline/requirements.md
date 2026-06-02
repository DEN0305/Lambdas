# Requirements Document

## Introduction

Este feature implementa un pipeline seguro de tokens compuesto por dos AWS Lambda functions en Node.js 20. La primera Lambda (Encryptora) recibe un payload JSON, genera un JWT firmado con RS256 y lo encripta como JWE usando RSA-OAEP-256/A256GCM. La segunda Lambda (Decryptora) recibe el JWE, lo desencripta, valida la firma del JWT interno y devuelve el payload original. Ambas Lambdas se apoyan en una utilidad compartida de importación de claves y en un script de generación de claves RSA para entornos de prueba. El conjunto incluye pruebas unitarias con Jest 29 con cobertura mínima del 90%.

## Glossary

- **Encryptor_Lambda**: La AWS Lambda function responsable de firmar y encriptar el payload de entrada, produciendo un JWE compacto.
- **Decryptor_Lambda**: La AWS Lambda function responsable de desencriptar el JWE y validar el JWT interno, devolviendo el payload original.
- **JWE**: JSON Web Encryption — token compacto de cinco segmentos separados por punto que encapsula contenido cifrado.
- **JWT**: JSON Web Token — token compacto firmado que contiene claims sobre una entidad.
- **JWS**: JSON Web Signature — mecanismo de firma digital aplicado al JWT.
- **RSA-OAEP-256**: Algoritmo de encriptación de clave asimétrica usado para proteger la clave de contenido del JWE.
- **A256GCM**: Algoritmo de encriptación de contenido simétrico (AES-256-GCM) usado dentro del JWE.
- **RS256**: Algoritmo de firma digital RSA con SHA-256 usado para firmar el JWT.
- **Key_Utility**: Módulo `src/utils/keys.js` que expone funciones async para importar claves PEM usando la librería `jose`.
- **Key_Generator**: Script `scripts/generate-keys.js` que genera pares de claves RSA 2048 bits para pruebas.
- **jose**: Librería npm que implementa JWE, JWS y JWT de forma nativa en Node.js.
- **PEM**: Formato de codificación Base64 para claves criptográficas.
- **Claims**: Conjunto de atributos codificados dentro del JWT (iss, iat, exp, jti, y el payload de negocio).
- **jti**: Identificador único del JWT generado aleatoriamente (UUID v4).
- **iss**: Claim estándar del JWT que identifica al emisor del token.
- **iat**: Claim estándar del JWT que indica el momento de emisión (Unix timestamp).
- **exp**: Claim estándar del JWT que indica el momento de expiración (Unix timestamp).
- **JWE_Compact**: Representación serializada del JWE en cinco segmentos separados por punto.
- **Test_Suite**: Conjunto de pruebas Jest 29 que valida el comportamiento de cada Lambda y el pipeline completo.

---

## Requirements

### Requirement 1: Importación de claves PEM

**User Story:** As a Lambda developer, I want a shared utility that imports RSA PEM keys using `jose`, so that both Lambdas can load cryptographic keys consistently without duplicating logic.

#### Acceptance Criteria

1. THE Key_Utility SHALL export an async function `importPublicKey(pem)` that imports an RSA public key in PEM format for JWE encryption using RSA-OAEP-256.
2. THE Key_Utility SHALL export an async function `importPrivateKey(pem)` that imports an RSA private key in PEM format for JWE decryption using RSA-OAEP-256.
3. THE Key_Utility SHALL export an async function `importJwtPrivateKey(pem)` that imports an RSA private key in PEM format for JWT signing using RS256.
4. THE Key_Utility SHALL export an async function `importJwtPublicKey(pem)` that imports an RSA public key in PEM format for JWT verification using RS256.
5. IF a PEM string provided to any Key_Utility function is malformed or empty, THEN THE Key_Utility SHALL throw an error with a descriptive message identifying which key failed to import.
6. THE Key_Utility SHALL use only the `jose` library for all key import operations and SHALL NOT use Node.js built-in `crypto` module directly for key parsing.

---

### Requirement 2: Generación de claves RSA para pruebas

**User Story:** As a developer, I want a script that generates RSA 2048-bit key pairs, so that I can obtain valid PEM keys for local testing and environment variable configuration without external tooling.

#### Acceptance Criteria

1. THE Key_Generator SHALL generate two independent RSA 2048-bit key pairs: one pair for JWE encryption/decryption and one pair for JWT signing/verification.
2. WHEN the Key_Generator is executed with `node scripts/generate-keys.js`, THE Key_Generator SHALL print all four keys (two public, two private) to stdout in PEM format, each labeled with its intended purpose.
3. THE Key_Generator SHALL produce output that is directly usable as values for the environment variables `PUBLIC_KEY_PEM`, `PRIVATE_KEY_PEM`, `JWT_PRIVATE_KEY_PEM`, and `JWT_PUBLIC_KEY_PEM`.
4. THE Key_Generator SHALL complete execution and exit without requiring user interaction.

---

### Requirement 3: Firma y encriptación del payload (Encryptor Lambda)

**User Story:** As an API consumer, I want to send a JSON payload to the Encryptor Lambda and receive a JWE token, so that the payload is cryptographically protected for secure transmission.

#### Acceptance Criteria

1. WHEN the Encryptor_Lambda receives an event with a non-empty `event.body` containing a valid JSON string, THE Encryptor_Lambda SHALL parse the JSON and use its fields as JWT claims.
2. WHEN generating the JWT, THE Encryptor_Lambda SHALL include the claims `iss`, `iat`, `exp`, and `jti` in addition to the payload claims, where `exp` is set to 15 minutes after `iat` and `jti` is a randomly generated UUID v4.
3. WHEN generating the JWT, THE Encryptor_Lambda SHALL sign it using RS256 with the private key loaded from the environment variable `JWT_PRIVATE_KEY_PEM`.
4. WHEN the signed JWT is produced, THE Encryptor_Lambda SHALL encrypt it as a JWE using RSA-OAEP-256 as the key algorithm and A256GCM as the content encryption algorithm, using the public key loaded from the environment variable `PUBLIC_KEY_PEM`.
5. WHEN encryption succeeds, THE Encryptor_Lambda SHALL return HTTP status 200 with a response body containing the JWE compact serialization in the field `token`.
6. THE Encryptor_Lambda SHALL produce a JWE compact serialization consisting of exactly five segments separated by periods.
7. IF `event.body` is absent or an empty string, THEN THE Encryptor_Lambda SHALL return HTTP status 400 with an error message indicating that the body is required.
8. IF `event.body` is present but is not valid JSON, THEN THE Encryptor_Lambda SHALL return HTTP status 400 with an error message indicating that the body must be valid JSON.
9. IF a cryptographic operation fails due to an invalid or missing key, THEN THE Encryptor_Lambda SHALL return HTTP status 500 with an error message indicating a cryptographic failure, without exposing key material in the response.
10. THE Encryptor_Lambda SHALL export a named function `handler` and SHALL NOT use a default export.
11. THE Encryptor_Lambda SHALL use only the `jose` library for JWT and JWE operations and SHALL NOT use the `jsonwebtoken` package.
12. THE Encryptor_Lambda SHALL NOT use the `aws-sdk` package within the handler; all key material SHALL be read exclusively from environment variables.

---

### Requirement 4: Desencriptación y validación del token (Decryptor Lambda)

**User Story:** As an API consumer, I want to send a JWE token to the Decryptor Lambda and receive the original payload, so that I can securely retrieve the protected data after transmission.

#### Acceptance Criteria

1. WHEN the Decryptor_Lambda receives an event with `event.body.token` containing a string with exactly five period-separated segments, THE Decryptor_Lambda SHALL attempt to decrypt it as a JWE using the private key loaded from the environment variable `PRIVATE_KEY_PEM`.
2. WHEN JWE decryption succeeds, THE Decryptor_Lambda SHALL validate the JWT signature using RS256 with the public key loaded from the environment variable `JWT_PUBLIC_KEY_PEM`.
3. WHEN JWT validation succeeds, THE Decryptor_Lambda SHALL verify that the `exp` claim is in the future and that the `iss` claim is present.
4. WHEN all validations pass, THE Decryptor_Lambda SHALL return HTTP status 200 with a response body containing the full decoded JWT payload in the field `payload`.
5. IF `event.body.token` is absent or undefined, THEN THE Decryptor_Lambda SHALL return HTTP status 400 with an error message indicating that the token is required.
6. IF `event.body.token` is present but does not consist of exactly five period-separated segments, THEN THE Decryptor_Lambda SHALL return HTTP status 400 with an error message indicating an invalid JWE format.
7. IF the JWT signature is invalid, THEN THE Decryptor_Lambda SHALL return HTTP status 401 with an error message indicating signature verification failure.
8. IF the JWT `exp` claim is in the past, THEN THE Decryptor_Lambda SHALL return HTTP status 401 with an error message indicating that the token has expired.
9. IF a cryptographic operation fails due to an invalid or missing key, THEN THE Decryptor_Lambda SHALL return HTTP status 500 with an error message indicating a cryptographic failure, without exposing key material in the response.
10. THE Decryptor_Lambda SHALL export a named function `handler` and SHALL NOT use a default export.
11. THE Decryptor_Lambda SHALL use only the `jose` library for JWE and JWT operations and SHALL NOT use the `jsonwebtoken` package.
12. THE Decryptor_Lambda SHALL NOT use the `aws-sdk` package within the handler; all key material SHALL be read exclusively from environment variables.

---

### Requirement 5: Pruebas unitarias del Encryptor Lambda

**User Story:** As a developer, I want a complete Jest test suite for the Encryptor Lambda, so that I can verify its behavior across all success and failure scenarios with at least 90% code coverage.

#### Acceptance Criteria

1. THE Test_Suite SHALL include a test that verifies a valid JSON payload produces a response with HTTP status 200 and a `token` field containing a JWE compact serialization of exactly five period-separated segments.
2. THE Test_Suite SHALL include a test that verifies the JWE produced by the Encryptor_Lambda can be decrypted using the corresponding RSA private key via the `jose` library.
3. THE Test_Suite SHALL include a test that verifies the JWT internal to the JWE contains the claims `iss`, `iat`, `exp`, and `jti`.
4. THE Test_Suite SHALL include a test that verifies the `exp` claim of the internal JWT is set to a value at least 14 minutes and 59 seconds after the `iat` claim.
5. THE Test_Suite SHALL include a test that verifies an event with an absent or empty `event.body` produces a response with HTTP status 400.
6. THE Test_Suite SHALL include a test that verifies an event with a non-JSON `event.body` string produces a response with HTTP status 400.
7. THE Test_Suite SHALL include a test that verifies an invalid `PUBLIC_KEY_PEM` environment variable causes the handler to return HTTP status 500.
8. WHEN the Test_Suite runs, THE Test_Suite SHALL generate RSA key pairs once in a `beforeAll` block using `jose.generateKeyPair` and SHALL NOT read key material from external files.
9. THE Test_Suite SHALL set cryptographic key environment variables (`PUBLIC_KEY_PEM`, `JWT_PRIVATE_KEY_PEM`) directly on `process.env` within the test setup.
10. THE Test_Suite SHALL achieve a minimum of 90% coverage in statements, branches, functions, and lines for the Encryptor_Lambda handler module.

---

### Requirement 6: Pruebas unitarias del Decryptor Lambda

**User Story:** As a developer, I want a complete Jest test suite for the Decryptor Lambda, so that I can verify its behavior across all success and failure scenarios with at least 90% code coverage.

#### Acceptance Criteria

1. THE Test_Suite SHALL include a test that verifies a valid JWE token produces a response with HTTP status 200 and a `payload` field containing the original claims.
2. THE Test_Suite SHALL include a test that verifies a JWE whose internal JWT was signed with a different private key produces a response with HTTP status 401.
3. THE Test_Suite SHALL include a test that verifies a JWE whose internal JWT has an `exp` claim in the past produces a response with HTTP status 401.
4. THE Test_Suite SHALL include a test that verifies an event with an absent `event.body.token` produces a response with HTTP status 400.
5. THE Test_Suite SHALL include a test that verifies an event with a `token` value that does not have exactly five period-separated segments produces a response with HTTP status 400.
6. THE Test_Suite SHALL include a test that verifies an invalid `PRIVATE_KEY_PEM` environment variable causes the handler to return HTTP status 500.
7. THE Test_Suite SHALL include an end-to-end integration test that calls the Encryptor_Lambda handler followed by the Decryptor_Lambda handler and verifies that the final response has HTTP status 200 and the `payload` field matches the original input payload.
8. WHEN the Test_Suite runs, THE Test_Suite SHALL generate RSA key pairs once in a `beforeAll` block using `jose.generateKeyPair` and SHALL NOT read key material from external files.
9. THE Test_Suite SHALL set cryptographic key environment variables (`PRIVATE_KEY_PEM`, `JWT_PUBLIC_KEY_PEM`) directly on `process.env` within the test setup.
10. THE Test_Suite SHALL achieve a minimum of 90% coverage in statements, branches, functions, and lines for the Decryptor_Lambda handler module.

---

### Requirement 7: Configuración del proyecto y cobertura de pruebas

**User Story:** As a developer, I want a properly configured Jest and npm project, so that I can run all tests with a single command and enforce the 90% coverage threshold automatically.

#### Acceptance Criteria

1. THE project SHALL include a `package.json` that declares `jose` as a production dependency and `jest` version 29 as a development dependency.
2. THE project SHALL include a `jest.config.js` that sets the test environment to `node`, enables coverage collection, and enforces a minimum threshold of 90% for statements, branches, functions, and lines.
3. WHEN `npm test` is executed, THE Test_Suite SHALL run all test files matching the pattern `**/*.test.js` and produce a coverage report.
4. IF the coverage of any module falls below 90% in any of the four metrics, THEN THE Test_Suite SHALL exit with a non-zero status code.
5. THE project SHALL use CommonJS module format (`require`/`module.exports`) consistently across all source and test files to avoid transpilation requirements.
```
