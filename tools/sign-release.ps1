# 簽章並公告新版。在 GitHub Actions 發佈完成後執行：
#   powershell -ExecutionPolicy Bypass -File tools\sign-release.ps1 1.2.0
# 執行後會推送 update\latest.minisig，所有人的「檢查更新」就會看到這個版本。
# 用備用金鑰簽：加上 -Key E:\backup.key
param(
    [Parameter(Mandatory)][ValidatePattern('^\d+\.\d+\.\d+$')][string]$Version,
    [string]$Key = (Join-Path $env:USERPROFILE '.pw-vault-keys\main.key')
)
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot)
$env:Path += ";$env:USERPROFILE\.cargo\bin"
if (-not (Get-Command rsign -ErrorAction SilentlyContinue)) { throw '找不到 rsign，請先執行：cargo install rsign2 --locked' }
if (-not (Test-Path $Key)) { throw "找不到私鑰：$Key" }

# 只簽「GitHub 上的 tag 與本機完全相同」的版本，避免簽到被別人換過原始碼的版本
$tag = "v$Version"
$local = git rev-parse --verify --quiet "refs/tags/$tag"
if (-not $local) { throw "本機沒有 $tag 這個 tag" }
$remote = (git ls-remote origin "refs/tags/$tag") -split '\s+' | Select-Object -First 1
if ($local -ne $remote) { throw "$tag 在 GitHub 與本機不一致，停止簽章。請確認 GitHub 帳號是否正常。" }
if ((git rev-parse --abbrev-ref HEAD) -ne 'main') { throw '請先切換到 main 分支' }
if (git diff --cached --name-only) { throw '有其他已暫存的變更，請先提交' }

$tmp = Join-Path ([IO.Path]::GetTempPath()) "pwv-sign-$PID"
New-Item -ItemType Directory $tmp | Out-Null
try {
    $exe = Join-Path $tmp 'pw-vault.exe'
    $sig = Join-Path $tmp 'latest.minisig'
    Write-Host "下載 $tag 的 exe…"
    # GitHub 下載偶爾會很慢或斷線：停住 20 秒就重連，並從斷掉的地方續傳
    $url = "https://github.com/Enzoka-chang8/pw-vault/releases/download/$tag/pw-vault.exe"
    $done = $false
    for ($i = 1; $i -le 15 -and -not $done; $i++) {
        curl.exe -fL --progress-bar -C - --connect-timeout 15 --speed-time 20 --speed-limit 1000 -o $exe $url
        $done = $LASTEXITCODE -eq 0
        if (-not $done) { Write-Host "連線中斷，重試（$i/15）…"; Start-Sleep 2 }
    }
    if (-not $done) { throw '下載失敗，請稍後再試' }
    $actual = (Get-Item $exe).VersionInfo.FileVersion
    if ($actual -ne $Version) { throw "exe 的版本是 $actual，不是 $Version" }

    Write-Host '請輸入金鑰的密碼（輸入時不會顯示）：' -ForegroundColor Cyan
    rsign sign -s $Key -x $sig -t "pw-vault version=$Version" $exe
    if ($LASTEXITCODE -ne 0) { throw '簽章失敗，密碼可能不正確' }

    # 用程式內建的公鑰驗證一次，確認使用者端真的會接受
    $ok = $false
    foreach ($pub in 'keys\main.pub', 'keys\backup.pub') {
        if ((Get-Item $pub).Length -eq 0) { continue }
        $ErrorActionPreference = 'Continue'
        rsign verify -p $pub -x $sig $exe *> $null
        if ($LASTEXITCODE -eq 0) { $ok = $true }
        $ErrorActionPreference = 'Stop'
    }
    if (-not $ok) { throw '簽章與 keys\ 裡的公鑰不符，沒有公告' }

    New-Item -ItemType Directory -Force update | Out-Null
    Copy-Item $sig update\latest.minisig -Force
    git add update/latest.minisig
    git commit -q -m "公告更新 $tag" -- update/latest.minisig
    if ($LASTEXITCODE -ne 0) { throw '提交失敗' }
    git push -q origin main
    if ($LASTEXITCODE -ne 0) { throw '推送失敗，請稍後手動執行 git push' }
    Write-Host "`n完成，$tag 已公告。約 5 分鐘後「檢查更新」就看得到。" -ForegroundColor Green
} finally {
    Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
