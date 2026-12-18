@echo off
setlocal EnableExtensions
set "ROOT=%~dp0.."
if exist "%ROOT%\bin\agent-db.exe" goto :run_bin

set "BASE_TMP=%TEMP%"
if not defined BASE_TMP set "BASE_TMP=%TMP%"
if not defined BASE_TMP set "BASE_TMP=%ROOT%"
set "TRY=0"
:mk_tmp
set /a TRY+=1
set "TMP_DIR=%BASE_TMP%\agent-db-%RANDOM%-%RANDOM%-%TRY%"
mkdir "%TMP_DIR%" 2>nul
if not errorlevel 1 goto :tmp_ready
if %TRY% GEQ 64 (
  echo failed to create temporary build directory 1>&2
  exit /b 1
)
goto :mk_tmp

:tmp_ready
set "TMP_BIN=%TMP_DIR%\agent-db.exe"
go build -C "%ROOT%" -o "%TMP_BIN%" ./cmd/agent-db
if errorlevel 1 goto :build_fail
"%TMP_BIN%" %*
set "RUN_EXIT=%ERRORLEVEL%"
rmdir /s /q "%TMP_DIR%" >nul 2>&1
exit /b %RUN_EXIT%

:build_fail
set "BUILD_EXIT=%ERRORLEVEL%"
rmdir /s /q "%TMP_DIR%" >nul 2>&1
exit /b %BUILD_EXIT%

:run_bin
"%ROOT%\bin\agent-db.exe" %*
exit /b %ERRORLEVEL%
