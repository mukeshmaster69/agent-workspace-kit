@echo off
rem build.bat - plain external cheat build. No third-party libraries.
rem Requires an x64 MSVC environment (cl.exe on PATH).
setlocal
pushd "%~dp0"

where cl >nul 2>nul
if errorlevel 1 (
    echo [build] cl.exe is not on PATH.
    echo [build] Use "x64 Native Tools Command Prompt for VS 2022", or run:
    echo [build]   call "%%ProgramFiles(x86)%%\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
    popd
    exit /b 1
)

echo [build] cl /std:c++20 /O2 /EHsc /MT -^> external-cheat.exe
cl /nologo /std:c++20 /O2 /EHsc /MT /W4 /utf-8 /DNDEBUG /DNOMINMAX /DWIN32_LEAN_AND_MEAN ^
   /Fe:external-cheat.exe main.cpp proc.cpp ^
   /link user32.lib

if errorlevel 1 (
    echo [build] FAILED
    popd
    exit /b 1
)

echo [build] ok: %CD%\external-cheat.exe
popd
endlocal
exit /b 0
