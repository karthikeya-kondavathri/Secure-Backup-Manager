# Standalone Launcher for SBDM (Emergency Decryption & Recovery Manager)
$Root = $PSScriptRoot
Set-Location $Root
$Py = if (Test-Path "$Root\.venv\Scripts\python.exe") { "$Root\.venv\Scripts\python.exe" } else { "d:\Project\Backup-manager\SBEM\.venv\Scripts\python.exe" }
Write-Host "Starting SBDM Recovery Backend (http://127.0.0.1:8002)..." -ForegroundColor Red
Start-Process -FilePath $Py -ArgumentList "scripts\start_recovery.py" -WorkingDirectory $Root -NoNewWindow
Write-Host "Starting SBDM Recovery Frontend (http://127.0.0.1:5174)..." -ForegroundColor Red
Set-Location "$Root\frontend"
npm run dev:recovery
