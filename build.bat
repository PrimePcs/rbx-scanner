@echo off
setlocal enableextensions

for /f "usebackq delims=" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set VSPATH=%%i
if "%VSPATH%"=="" ( echo no MSVC & exit /b 1 )
call "%VSPATH%\VC\Auxiliary\Build\vcvars64.bat" >nul

set ROOT=%~dp0
set SRC=%ROOT%src
set OUT=%ROOT%build
if not exist "%OUT%" mkdir "%OUT%"

pushd "%OUT%"
cl.exe /nologo /std:c++17 /EHsc /O2 /MT /W3 /D_WIN32_WINNT=0x0A00 /DWIN32_LEAN_AND_MEAN /DUNICODE /D_UNICODE /I"%SRC%" "%SRC%\main.cpp" /Fe:rbx-scanner.exe /link /MACHINE:X64 /SUBSYSTEM:CONSOLE psapi.lib kernel32.lib user32.lib advapi32.lib
set EC=%ERRORLEVEL%
popd
if %EC% neq 0 ( echo [build] FAILED & exit /b 1 )
echo [build] OK - %OUT%\rbx-scanner.exe
exit /b 0
