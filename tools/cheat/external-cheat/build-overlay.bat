@echo off
rem build-overlay.bat - OVERLAY build with vendored Dear ImGui.
rem
rem Layout expected (either one):
rem   third_party\imgui\imgui.h
rem   third_party\imgui\backends\imgui_impl_win32.cpp
rem or point IMGUI_DIR at a checkout of https://github.com/ocornut/imgui
rem (backends may also sit next to imgui.cpp).
rem
rem If ImGui is missing the script stops instead of silently shipping a
rem half-linked overlay; overlay.cpp can still be built standalone with
rem OVERLAY defined, but it then renders an empty transparent frame.
setlocal enabledelayedexpansion
pushd "%~dp0"

where cl >nul 2>nul
if errorlevel 1 (
    echo [overlay] cl.exe is not on PATH.
    echo [overlay] Use "x64 Native Tools Command Prompt for VS 2022", or run:
    echo [overlay]   call "%%ProgramFiles(x86)%%\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
    popd
    exit /b 1
)

set "IMGUI_ROOT="
if defined IMGUI_DIR if exist "%IMGUI_DIR%\imgui.h" set "IMGUI_ROOT=%IMGUI_DIR%"
if not defined IMGUI_ROOT if exist "third_party\imgui\imgui.h" set "IMGUI_ROOT=third_party\imgui"

if not defined IMGUI_ROOT (
    echo [overlay] Dear ImGui headers not found.
    echo [overlay] Clone imgui into third_party\imgui:
    echo [overlay]   git clone --depth 1 https://github.com/ocornut/imgui third_party\imgui
    echo [overlay] or set IMGUI_DIR to an existing checkout.
    popd
    exit /b 1
)

set "IMGUI_BACKENDS=%IMGUI_ROOT%\backends"
if not exist "%IMGUI_BACKENDS%\imgui_impl_dx11.cpp" set "IMGUI_BACKENDS=%IMGUI_ROOT%"
if not exist "%IMGUI_BACKENDS%\imgui_impl_dx11.cpp" (
    echo [overlay] imgui_impl_dx11.cpp not found under %IMGUI_ROOT%
    popd
    exit /b 1
)

set "IMGUI_SOURCES=%IMGUI_ROOT%\imgui.cpp %IMGUI_ROOT%\imgui_draw.cpp %IMGUI_ROOT%\imgui_tables.cpp %IMGUI_ROOT%\imgui_widgets.cpp"
set "IMGUI_SOURCES=!IMGUI_SOURCES! %IMGUI_BACKENDS%\imgui_impl_win32.cpp %IMGUI_BACKENDS%\imgui_impl_dx11.cpp"

echo [overlay] imgui: %IMGUI_ROOT%
echo [overlay] cl /std:c++20 /O2 /EHsc /MT /DOVERLAY -^> external-cheat.exe
cl /nologo /std:c++20 /O2 /EHsc /MT /W4 /utf-8 /DNDEBUG /DNOMINMAX /DWIN32_LEAN_AND_MEAN ^
   /DOVERLAY /I"%IMGUI_ROOT%" /I"%IMGUI_BACKENDS%" ^
   /Fe:external-cheat.exe main.cpp proc.cpp overlay.cpp !IMGUI_SOURCES! ^
   /link user32.lib gdi32.lib d3d11.lib dxgi.lib d3dcompiler.lib

if errorlevel 1 (
    echo [overlay] FAILED
    popd
    exit /b 1
)

echo [overlay] ok: %CD%\external-cheat.exe
popd
endlocal
exit /b 0
