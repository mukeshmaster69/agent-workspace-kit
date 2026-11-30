@echo off
setlocal
set "HERE=%~dp0"
set "HERE=%HERE:~0,-1%"
cd /d "%HERE%"

echo [abliterated] workspace: %HERE%
echo [abliterated] agent: abliterated   model: opencode-go/deepseek-v4.1-flash

where opencode >nul 2>&1
if errorlevel 1 (
  echo [abliterated] opencode not found on PATH.
  echo [abliterated] install it with:  npm i -g opencode-ai
  echo [abliterated] then run:         opencode auth login
  pause
  exit /b 1
)

REM Optional provider key. Leave unset to use the normal opencode auth store.
if not "%OPENCODE_API_KEY%"=="" echo [abliterated] key: env

REM Keep tool output in this folder, not the user profile.
set "OPENCODE_HOME=%HERE%\.opencode-home"

opencode %*
endlocal
