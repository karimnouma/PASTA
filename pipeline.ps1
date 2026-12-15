$shared = 'C:\Labs\PASTA\shared'
$out    = 'C:\Labs\PASTA\pipeline\reports'
New-Item -ItemType Directory -Force $out | Out-Null
Set-Location $out
$results = @()

function Stage($name, [scriptblock]$block) {
    Write-Host "`n=== $name ===" -ForegroundColor Cyan
    $global:LASTEXITCODE = 0
    & $block
    $code = $global:LASTEXITCODE
    $status = if ($code -eq 0) { 'PASS' } else { 'FAIL' }
    $script:results += [pscustomobject]@{ Stage = $name; Status = $status; Code = $code }
}

# 1. SBOM
Stage '1-SBOM (Syft)' {
    docker run --rm -v "${shared}:/shared:ro" -v "${out}:/work" anchore/syft:latest docker-archive:/shared/juice.tar -o cyclonedx-json=/work/sbom.cdx.json
}

# 2. Secrets : bloque si un secret est trouvé
Stage '2-Secrets (Trivy)' {
    docker run --rm -v trivy-cache:/root/.cache/ -v "${shared}:/shared:ro" aquasec/trivy:latest image --input /shared/juice.tar --scanners secret --exit-code 1
}

# 3. SCA Trivy : bloque si CRITICAL avec correctif disponible
Stage '3-SCA (Trivy)' {
    docker run --rm -v trivy-cache:/root/.cache/ -v "${shared}:/shared:ro" -v "${out}:/work" aquasec/trivy:latest image --input /shared/juice.tar --scanners vuln --severity CRITICAL --ignore-unfixed --exit-code 1 --format json --output /work/trivy-report.json
}

# 4. SCA Grype (à partir du SBOM) : bloque si CRITICAL
Stage '4-SCA (Grype)' {
    docker run --rm -v "${out}:/work" anchore/grype:latest sbom:/work/sbom.cdx.json --only-fixed --fail-on critical -o json=/work/grype.json
}

# 5. SAST Semgrep : bloque si règle de sévérité ERROR
Stage '5-SAST (Semgrep)' {
    if (-not (Test-Path "$shared\juice-shop-src")) {
        git clone --depth 1 https://github.com/juice-shop/juice-shop.git "$shared\juice-shop-src"
    }
    docker run --rm -v "${shared}\juice-shop-src:/src" -v "${out}:/work" semgrep/semgrep semgrep scan --config p/owasp-top-ten --metrics=off --severity ERROR --error --json-output=/work/semgrep.json /src/routes /src/lib
}

# 6. DAST ZAP baseline : bloque sur FAIL (code 1), tolère WARN (code 2)
Stage '6-DAST (ZAP)' {
    docker run --rm --network pasta-lab -v "${out}:/zap/wrk:rw" ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t http://juiceshop:3000 -m 2 -j -r zap-baseline.html -J zap-baseline.json
    if ($global:LASTEXITCODE -eq 2) { $global:LASTEXITCODE = 0 }
}

# 7. Nuclei : bloque si une détection high/critical est trouvée
Stage '7-Expositions (Nuclei)' {
    Remove-Item nuclei.txt -ErrorAction SilentlyContinue
    docker run --rm --network pasta-lab -v "${out}:/work" projectdiscovery/nuclei:latest -u http://juiceshop:3000 -tags tech,exposure,misconfig -severity high,critical -rl 50 -o /work/nuclei.txt
    if ((Test-Path nuclei.txt) -and ((Get-Item nuclei.txt).Length -gt 0)) { $global:LASTEXITCODE = 1 } else { $global:LASTEXITCODE = 0 }
}

# Synthèse
Write-Host "`n===== SYNTHÈSE =====" -ForegroundColor Yellow
$results | Format-Table -AutoSize
$results | ConvertTo-Json | Out-File summary.json

if ($results | Where-Object Status -eq 'FAIL') {
    Write-Host 'PIPELINE BLOQUÉE : au moins un quality gate a échoué.' -ForegroundColor Red
    exit 1
}
Write-Host 'PIPELINE OK' -ForegroundColor Green
exit 0