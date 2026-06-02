# deploy.ps1 — Script de despliegue para AWS SAM
# Uso: .\scripts\deploy.ps1 -Region us-east-1 -StackName secure-token-pipeline
#
# Prerequisitos:
#   1. AWS SAM CLI instalado (ver README-deploy.md)
#   2. AWS CLI configurado con credenciales (aws configure)
#   3. Claves PEM generadas (node scripts/generate-keys.js)

param(
    [string]$Region = "us-east-1",
    [string]$StackName = "secure-token-pipeline"
)

Write-Host "=== Secure Token Pipeline — Despliegue SAM ===" -ForegroundColor Cyan
Write-Host ""

# Verificar que SAM CLI está instalado
if (-not (Get-Command sam -ErrorAction SilentlyContinue)) {
    Write-Host "ERROR: SAM CLI no está instalado." -ForegroundColor Red
    Write-Host "Instálalo desde: https://docs.aws.amazon.com/serverless-application-model/latest/developerguide/install-sam-cli.html"
    exit 1
}

# Verificar credenciales AWS
Write-Host "Verificando credenciales AWS..." -ForegroundColor Yellow
aws sts get-caller-identity
if ($LASTEXITCODE -ne 0) {
    Write-Host "ERROR: No hay credenciales AWS configuradas. Ejecuta 'aws configure'." -ForegroundColor Red
    exit 1
}

# Solicitar las claves PEM
Write-Host ""
Write-Host "Ingresa las claves PEM (generadas con 'node scripts/generate-keys.js'):" -ForegroundColor Yellow
Write-Host "Tip: Las claves multilínea deben tener los saltos de línea reemplazados por \n" -ForegroundColor Gray
Write-Host ""

$PublicKeyPem     = Read-Host "PUBLIC_KEY_PEM (clave pública JWE)"
$PrivateKeyPem    = Read-Host "PRIVATE_KEY_PEM (clave privada JWE)"
$JwtPrivateKeyPem = Read-Host "JWT_PRIVATE_KEY_PEM (clave privada JWT)"
$JwtPublicKeyPem  = Read-Host "JWT_PUBLIC_KEY_PEM (clave pública JWT)"

# Build
Write-Host ""
Write-Host "Construyendo el proyecto..." -ForegroundColor Yellow
sam build
if ($LASTEXITCODE -ne 0) {
    Write-Host "ERROR: sam build falló." -ForegroundColor Red
    exit 1
}

# Deploy
Write-Host ""
Write-Host "Desplegando en AWS (región: $Region, stack: $StackName)..." -ForegroundColor Yellow
sam deploy `
    --stack-name $StackName `
    --region $Region `
    --resolve-s3 `
    --capabilities CAPABILITY_IAM `
    --confirm-changeset `
    --parameter-overrides `
        "PublicKeyPem=$PublicKeyPem" `
        "PrivateKeyPem=$PrivateKeyPem" `
        "JwtPrivateKeyPem=$JwtPrivateKeyPem" `
        "JwtPublicKeyPem=$JwtPublicKeyPem"

if ($LASTEXITCODE -eq 0) {
    Write-Host ""
    Write-Host "=== Despliegue exitoso ===" -ForegroundColor Green
    Write-Host "Outputs del stack:" -ForegroundColor Cyan
    aws cloudformation describe-stacks --stack-name $StackName --region $Region `
        --query "Stacks[0].Outputs" --output table
} else {
    Write-Host "ERROR: sam deploy falló." -ForegroundColor Red
    exit 1
}
