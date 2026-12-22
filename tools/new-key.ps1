# 產生更新簽章用的金鑰。一般只需執行兩次：主金鑰與備用金鑰各一次。
#   powershell -ExecutionPolicy Bypass -File tools\new-key.ps1 main
#   powershell -ExecutionPolicy Bypass -File tools\new-key.ps1 backup
# 私鑰存到 %USERPROFILE%\.pw-vault-keys（不在專案裡），公鑰存到 keys\（要提交）。
param([Parameter(Mandatory)][ValidateSet('main', 'backup')][string]$Name)
$ErrorActionPreference = 'Stop'
$env:Path += ";$env:USERPROFILE\.cargo\bin"
if (-not (Get-Command rsign -ErrorAction SilentlyContinue)) { throw '找不到 rsign，請先執行：cargo install rsign2 --locked' }

$root = Split-Path $PSScriptRoot
$dir = Join-Path $env:USERPROFILE '.pw-vault-keys'
$secret = Join-Path $dir "$Name.key"
$public = Join-Path $root "keys\$Name.pub"
if (Test-Path $secret) { throw "已經有這把私鑰：$secret`n為了避免誤蓋，不會重新產生。" }
if ((Test-Path $public) -and (Get-Item $public).Length -gt 0) { throw "已經有這把公鑰：$public`n換掉它會讓舊版無法驗證用新金鑰簽的更新，確定要換請先手動刪除。" }

New-Item -ItemType Directory -Force $dir | Out-Null
Remove-Item $public -ErrorAction SilentlyContinue
Write-Host '接下來請設定這把金鑰的密碼（輸入時不會顯示），並輸入兩次。' -ForegroundColor Cyan
rsign generate --ed25519 -p $public -s $secret -c "pw-vault $Name"
if ($LASTEXITCODE -ne 0 -or -not (Test-Path $secret) -or -not (Test-Path $public)) {
    Remove-Item $secret, $public -ErrorAction SilentlyContinue
    New-Item -ItemType File $public | Out-Null
    throw '產生失敗'
}
Write-Host "`n完成。" -ForegroundColor Green
Write-Host "私鑰：$secret"
if ($Name -eq 'backup') {
    Write-Host '請把這個私鑰檔「移」到 USB 隨身碟收好，不要留在電腦上。' -ForegroundColor Yellow
} else {
    Write-Host '請另外備份這個私鑰檔，並記住密碼。不要上傳到 GitHub 或任何雲端。' -ForegroundColor Yellow
}
