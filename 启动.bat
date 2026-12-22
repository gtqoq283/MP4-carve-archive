@echo off
chcp 65001 >nul 2>nul
setlocal
cd /d "%~dp0"
set "CARVE_NO_HOME=1"

set "PY=%~dp0python\python.exe"
if not exist "%PY%" (
  echo.
  echo   [ERROR] python\python.exe not found. Keep the folder structure intact.
  echo.
  pause
  exit /b 1
)

rem ---- run launcher (drag a file onto this .bat to analyze it directly) --
if "%~1"=="" (
  "%PY%" -B -X utf8 "%~dp0launcher.py"
) else (
  "%PY%" -B -X utf8 "%~dp0launcher.py" "%~1"
)

if errorlevel 1 (
  echo.
  echo   Something went wrong. Exit code: %errorlevel%
  pause
)
endlocal
