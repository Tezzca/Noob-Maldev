Set-ExecutionPolicy Bypass -Scope Process -Force

Write-Host "=====================================" -ForegroundColor Cyan
Write-Host "  CorpAgent Challenge Environment" -ForegroundColor Cyan
Write-Host "=====================================" -ForegroundColor Cyan

$dirs = @(
    "C:\CorpAgent",
    "C:\CorpAgent\app",
    "C:\CorpAgent\inbox",
    "C:\CorpAgent\logs",
    "C:\CorpAgent\proof",
    "C:\CorpAgent\hollow"
)

foreach ($d in $dirs) {
    New-Item -ItemType Directory -Path $d -Force | Out-Null
    Write-Host "[+] Created: $d"
}

if (!(Test-Path ".\CorpAgent.exe")) {
    Write-Host "[-] CorpAgent.exe not found. Copy it here first." -ForegroundColor Red
    exit 1
}

Copy-Item ".\CorpAgent.exe" "C:\CorpAgent\app\CorpAgent.exe" -Force
Write-Host "[+] CorpAgent.exe deployed."

"TASK-001: Deploy server patch"    | Out-File "C:\CorpAgent\inbox\task001.txt" -Encoding ascii
"TASK-002: Rotate encryption keys" | Out-File "C:\CorpAgent\inbox\task002.txt" -Encoding ascii
"TASK-003: Audit user accounts"    | Out-File "C:\CorpAgent\inbox\task003.txt" -Encoding ascii
Write-Host "[+] Inbox files created."

$proofAcl = Get-Acl "C:\CorpAgent\proof"
$rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
    "Everyone","FullControl","ContainerInherit,ObjectInherit","None","Allow")
$proofAcl.AddAccessRule($rule)
Set-Acl "C:\CorpAgent\proof" $proofAcl
Write-Host "[+] Proof directory writable by everyone."

Copy-Item "C:\Windows\System32\notepad.exe" "C:\CorpAgent\hollow\target.exe" -Force
Write-Host "[+] Hollow target deployed."

Unregister-ScheduledTask -TaskName "CorpAgent" -Confirm:$false -ErrorAction SilentlyContinue

$action    = New-ScheduledTaskAction -Execute "C:\CorpAgent\app\CorpAgent.exe"
$trigger   = New-ScheduledTaskTrigger -AtStartup
$settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit 0
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest

Register-ScheduledTask `
    -TaskName "CorpAgent" `
    -Action $action `
    -Trigger $trigger `
    -Settings $settings `
    -Principal $principal `
    -Description "CorpSoft Agent Service" | Out-Null

Write-Host "[+] Scheduled task registered."

Start-ScheduledTask -TaskName "CorpAgent"
Start-Sleep -Seconds 2

$proc = Get-Process -Name "CorpAgent" -ErrorAction SilentlyContinue
if ($proc) {
    Write-Host "[+] CorpAgent running. PID: $($proc.Id)" -ForegroundColor Green
} else {
    Write-Host "[~] Not visible yet - check Task Manager." -ForegroundColor Yellow
}

Write-Host ""
Write-Host "=====================================" -ForegroundColor Green
Write-Host "  ENVIRONMENT READY" -ForegroundColor Green
Write-Host "=====================================" -ForegroundColor Green
Write-Host "Monitor : Get-Content C:\CorpAgent\logs\heartbeat.log -Tail 5"
Write-Host "PID     : Get-Process CorpAgent"
Write-Host "Proof   : Get-ChildItem C:\CorpAgent\proof\"
Write-Host "=====================================" -ForegroundColor Green
