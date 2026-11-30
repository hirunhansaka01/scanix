@echo off
setlocal
set "SCANIX_EXE=%~dp0dist\scanix.exe"
if exist "%SCANIX_EXE%" (
  "%SCANIX_EXE%" %*
  set "SCANIX_EXIT=%ERRORLEVEL%"
) else (
  cd /d "%~dp0"
  python main.py %*
  set "SCANIX_EXIT=%ERRORLEVEL%"
)
if "%~1"=="" pause
exit /b %SCANIX_EXIT%
