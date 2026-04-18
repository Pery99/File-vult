@echo off
setlocal

set VSDEVCMD=C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\Common7\Tools\VsDevCmd.bat
set CMAKE_EXE=C:\Program Files\CMake\bin\cmake.exe
set VCPKG_TOOLCHAIN=%USERPROFILE%\vcpkg\scripts\buildsystems\vcpkg.cmake

if "%~1"=="" (
  echo Usage: build_securevault.bat ^<Qt6_DIR^>
  echo Example:
  echo   build_securevault.bat C:\Qt\6.8.3\msvc2022_64\lib\cmake\Qt6
  exit /b 1
)

set QT6_DIR=%~1

if not exist "%VSDEVCMD%" (
  echo ERROR: VsDevCmd not found at "%VSDEVCMD%"
  exit /b 1
)

if not exist "%CMAKE_EXE%" (
  echo ERROR: CMake not found at "%CMAKE_EXE%"
  exit /b 1
)

if not exist "%VCPKG_TOOLCHAIN%" (
  echo ERROR: vcpkg toolchain not found at "%VCPKG_TOOLCHAIN%"
  exit /b 1
)

if not exist "%QT6_DIR%\Qt6Config.cmake" (
  echo ERROR: Qt6Config.cmake not found under "%QT6_DIR%"
  exit /b 1
)

call "%VSDEVCMD%" -arch=x64
if errorlevel 1 exit /b %errorlevel%

"%CMAKE_EXE%" -S . -B build-ninja -G Ninja -DCMAKE_TOOLCHAIN_FILE="%VCPKG_TOOLCHAIN%" -DQt6_DIR="%QT6_DIR%"
if errorlevel 1 exit /b %errorlevel%

"%CMAKE_EXE%" --build build-ninja --config Release
if errorlevel 1 exit /b %errorlevel%

echo Build completed: build-ninja\SecureVault.exe
exit /b 0
