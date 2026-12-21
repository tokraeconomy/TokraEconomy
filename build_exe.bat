@echo off
chcp 65001 >nul
setlocal
where py >nul 2>nul && (set PY=py) || (set PY=python)
echo Using: %PY%
%PY% --version
if errorlevel 1 (
  echo Python was not found. Install it from python.org and tick "Add python.exe to PATH".
  pause
  exit /b 1
)
%PY% -m pip install --upgrade pip
%PY% -m pip install flask cryptography pyinstaller
%PY% -m PyInstaller --noconfirm --onefile --name Furou_Kuliyat_Aleqtisad --add-data "qaat.html;." --add-data "lib;lib" server.py
if errorlevel 1 (
  echo.
  echo BUILD FAILED - copy the red error lines above and send them to the developer.
  pause
  exit /b 1
)
echo.
echo Done. The program is at: dist\Furou_Kuliyat_Aleqtisad.exe
echo You can rename the exe to any name you like (for example in Arabic).
pause
