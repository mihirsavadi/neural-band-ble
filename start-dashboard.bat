@echo off
cd /d "%~dp0"
set "PY=%LOCALAPPDATA%\neural-band-ble\venv\Scripts\python.exe"
if not exist "%PY%" set "PY=python"
"%PY%" dashboard.py --open %*
pause
