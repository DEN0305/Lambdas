# Guía de despliegue — Secure Token Pipeline

## Prerequisitos

### 1. Instalar AWS SAM CLI (MANUAL — no se puede hacer automáticamente)

Descarga el instalador desde la página oficial:
👉 https://docs.aws.amazon.com/serverless-application-model/latest/developerguide/install-sam-cli.html

Para Windows, descarga el `.msi` y ejecútalo. Luego verifica:
```
sam --version
```

### 2. Configurar credenciales AWS (MANUAL)

Necesitas un usuario IAM con permisos para crear Lambdas, API Gateway, CloudFormation e IAM roles.

```
aws configure
```

Te pedirá:
- AWS Access Key ID
- AWS Secret Access Key
- Default region (ej: `us-east-1`)
- Default output format: `json`

### 3. Generar las claves PEM

```
node scripts/generate-keys.js
```

Guarda las 4 claves que imprime en consola. Las necesitarás en el paso de despliegue.

---

## Despliegue

### Opción A — Script automático (PowerShell)

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\scripts\deploy.ps1 -Region us-east-1 -StackName secure-token-pipeline
```

El script te pedirá las 4 claves PEM interactivamente y ejecutará `sam build` + `sam deploy`.

### Opción B — Comandos manuales

```bash
# 1. Build
sam build

# 2. Deploy (reemplaza los valores de las claves)
sam deploy \
  --stack-name secure-token-pipeline \
  --region us-east-1 \
  --resolve-s3 \
  --capabilities CAPABILITY_IAM \
  --confirm-changeset \
  --parameter-overrides \
    "PublicKeyPem=<PUBLIC_KEY_PEM>" \
    "PrivateKeyPem=<PRIVATE_KEY_PEM>" \
    "JwtPrivateKeyPem=<JWT_PRIVATE_KEY_PEM>" \
    "JwtPublicKeyPem=<JWT_PUBLIC_KEY_PEM>"
```

> **Nota sobre claves multilínea**: Las claves PEM tienen saltos de línea. En PowerShell/bash,
> pásalas entre comillas dobles. Si hay problemas, reemplaza los `\n` por el carácter literal
> usando un archivo de parámetros (ver abajo).

### Opción C — Archivo de parámetros (recomendado para claves largas)

Crea un archivo `params.json` (NO lo subas a git):

```json
[
  { "ParameterKey": "PublicKeyPem",     "ParameterValue": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n" },
  { "ParameterKey": "PrivateKeyPem",    "ParameterValue": "-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----\n" },
  { "ParameterKey": "JwtPrivateKeyPem", "ParameterValue": "-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----\n" },
  { "ParameterKey": "JwtPublicKeyPem",  "ParameterValue": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n" }
]
```

Luego:
```bash
sam build
sam deploy --stack-name secure-token-pipeline --region us-east-1 \
  --resolve-s3 --capabilities CAPABILITY_IAM \
  --parameter-overrides file://params.json
```

---

## Probar las Lambdas desplegadas

### Paso 1 — Obtener las URLs del API Gateway

Después del deploy, SAM muestra los Outputs. También puedes consultarlos con:

```
aws cloudformation describe-stacks \
  --stack-name secure-token-pipeline \
  --query "Stacks[0].Outputs" \
  --output table
```

Verás algo como:
```
EncryptEndpoint: https://abc123.execute-api.us-east-1.amazonaws.com/prod/encrypt
DecryptEndpoint: https://abc123.execute-api.us-east-1.amazonaws.com/prod/decrypt
```

### Paso 2 — Llamar al Encryptor

```bash
curl -X POST https://<API_ID>.execute-api.us-east-1.amazonaws.com/prod/encrypt \
  -H "Content-Type: application/json" \
  -d '{"body": "{\"userId\": \"u-123\", \"role\": \"admin\"}"}'
```

Respuesta esperada:
```json
{
  "statusCode": 200,
  "body": "{\"token\": \"eyJhbGciOiJSU0EtT0FFUC0yNTYi...\"}"
}
```

### Paso 3 — Llamar al Decryptor con el token obtenido

```bash
curl -X POST https://<API_ID>.execute-api.us-east-1.amazonaws.com/prod/decrypt \
  -H "Content-Type: application/json" \
  -d '{"body": {"token": "eyJhbGciOiJSU0EtT0FFUC0yNTYi..."}}'
```

Respuesta esperada:
```json
{
  "statusCode": 200,
  "body": "{\"payload\": {\"userId\": \"u-123\", \"role\": \"admin\", \"iss\": \"secure-token-pipeline\", ...}}"
}
```

### Probar directamente desde AWS Console

1. Ve a **AWS Lambda** → selecciona `secure-token-encryptor`
2. Pestaña **Test** → crea un evento con el contenido de `events/encrypt-event.json`
3. Ejecuta y copia el `token` del resultado
4. Ve a `secure-token-decryptor` → crea un evento con el token en `events/decrypt-event.json`

---

## Eliminar el stack

```bash
sam delete --stack-name secure-token-pipeline --region us-east-1
```

---

## Permisos IAM mínimos requeridos

El usuario/rol que ejecuta el deploy necesita:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    { "Effect": "Allow", "Action": ["cloudformation:*"], "Resource": "*" },
    { "Effect": "Allow", "Action": ["lambda:*"], "Resource": "*" },
    { "Effect": "Allow", "Action": ["apigateway:*"], "Resource": "*" },
    { "Effect": "Allow", "Action": ["iam:CreateRole", "iam:AttachRolePolicy", "iam:PassRole", "iam:GetRole", "iam:DeleteRole", "iam:DetachRolePolicy"], "Resource": "*" },
    { "Effect": "Allow", "Action": ["s3:CreateBucket", "s3:PutObject", "s3:GetObject"], "Resource": "*" }
  ]
}
```

---

## Evidencia de funcionamiento en AWS

Las siguientes capturas muestran el pipeline funcionando en AWS Lambda (cuenta `839248985194`, región `us-east-1`).

### Encryptor Lambda — Prueba exitosa

Payload de entrada enviado a `secure-token-encryptor`:
```json
{ "body": "{\"userId\": \"u-123\", \"role\": \"admin\"}" }
```

Respuesta: HTTP 200 con JWE compacto de 5 segmentos.

![Encryptor Lambda prueba exitosa](capturas/Captura%20de%20pantalla%202026-06-01%20190559.png)

---

### Decryptor Lambda — Prueba exitosa

Token JWE recibido por `secure-token-decryptor` y desencriptado correctamente.

Respuesta: HTTP 200 con el payload original recuperado:
```json
{
  "payload": {
    "userId": "u-123",
    "role": "admin",
    "iss": "secure-token-pipeline",
    "iat": 1777942732,
    "exp": 1777943632,
    "jti": "bae91d63-cbf6-4801-ad0d-4b9f87e7c781"
  }
}
```

![Decryptor Lambda prueba exitosa](capturas/Captura%20de%20pantalla%202026-06-01%20190917.png)
