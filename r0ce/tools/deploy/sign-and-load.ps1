# RIPwned - https://t.me/ripwned
# @imwfso
# sign-and-load.ps1 - in-guest deploy for r0ce.sys (slice 1). Run elevated (BA token).
# Signing stays inside the VM per decision: the LabDrv test-signing cert (LocalMachine\My, with
# private key) signs the host-built binary here. No PFX ever crosses to the host.
#
#   copy r0ce.sys + r0ce-smoke.exe to C:\tools, then from an elevated shell:
#   powershell -ExecutionPolicy Bypass -File C:\tools\sign-and-load.ps1 [-NoLoad]
#   -NoLoad : sign + verify only (no service create/start) - the pre-baseline dry run.
param([switch]$NoLoad, [string]$Sys = 'C:\tools\r0ce.sys', [string]$Smoke = 'C:\tools\r0ce-smoke.exe', [string]$Thumb = '<lab-cert-thumbprint>')
#   -Thumb <sha1> : your test-signing cert (LocalMachine\My, private key present)
$ErrorActionPreference = 'Continue'
$thumb = $Thumb
"=== identity ==="
"id=$(whoami) elevated=$(([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))"
"testsigning: $((bcdedit /enum '{current}' 2>$null | Select-String testsigning) -replace '\s+',' ')"
"=== pre-signature ==="
"before: $((Get-AuthenticodeSignature $Sys).Status)  sha256=$((Get-FileHash $Sys -Algorithm SHA256).Hash.ToLower())"
"=== sign (in-guest key) ==="
$cert = Get-ChildItem "Cert:\LocalMachine\My\$thumb" -ErrorAction SilentlyContinue
if (-not $cert) { "SIGN FAIL: test-signing cert $thumb not in LocalMachine\My"; exit 2 }
$cert | ForEach-Object { "cert: $($_.Subject) HasKey=$($_.HasPrivateKey) NotAfter=$($_.NotAfter)" }
Set-AuthenticodeSignature -FilePath $Sys -Certificate $cert -HashAlgorithm SHA256 | Out-Null
$after = Get-AuthenticodeSignature $Sys
"after: $($after.Status) signer=$($after.SignerCertificate.Thumbprint) sha256=$((Get-FileHash $Sys -Algorithm SHA256).Hash.ToLower())"
if ($after.Status -ne 'Valid' -or $after.SignerCertificate.Thumbprint -ne $thumb) { "SIGN FAIL: status $($after.Status)"; exit 3 }
if ($NoLoad) { "SIGN OK (not loaded)"; exit 0 }
"=== service ==="
sc.exe stop r0ce | Out-Null; sc.exe delete r0ce | Out-Null; Start-Sleep -Seconds 1
sc.exe create r0ce type= kernel start= demand binPath= $Sys
$r = sc.exe start r0ce 2>&1; "sc start -> $r"
$state = (Get-Service r0ce -ErrorAction SilentlyContinue).Status
"service state: $state"
if ($state -ne 'Running') { "LOAD FAIL (sc start error above; 577 = signature not accepted, 31 = driver entry returned failure, 1275 = driver blocked by policy)"; sc.exe delete r0ce | Out-Null; exit 4 }
"device present: $(Test-Path '\\.\R0CE')"
"=== smoke (this shell's token) ==="
& $Smoke
"smoke exit=$LASTEXITCODE"
"=== teardown ==="
sc.exe stop r0ce | Out-Null; sc.exe delete r0ce | Out-Null
"done"
