@echo off
setlocal
cd /d "%~dp0"
rem Sable launcher for Windows. Starts the desktop app without a console window.
rem Needs Python 3.10+ with pywebview (pip install -r requirements-desktop.txt), or use Sable.exe from Releases.
where pyw >nul 2>nul
if %errorlevel%==0 (
  start "" pyw -3 app.py %*
  exit /b 0
)
where pythonw >nul 2>nul
if %errorlevel%==0 (
  start "" pythonw app.py %*
  exit /b 0
)
echo Sable could not find the Python window launcher (pyw or pythonw).
echo Install Python 3.10 or newer from https://www.python.org/downloads/ and tick "Add python.exe to PATH".
echo Then run: pip install -r requirements-desktop.txt
echo Or download Sable.exe from the GitHub Releases page.
pause
endlocal
exit /b 1
