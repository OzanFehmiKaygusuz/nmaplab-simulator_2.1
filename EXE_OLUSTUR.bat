@echo off
cd /d "%~dp0"
chcp 65001 >nul
set "PYCMD="
where py >nul 2>nul && set "PYCMD=py"
if "%PYCMD%"=="" (
    where python >nul 2>nul && set "PYCMD=python"
)
if "%PYCMD%"=="" (
    echo [HATA] Python 3 bulunamadi.
    pause
    exit /b 1
)

%PYCMD% -m pip show pyinstaller >nul 2>nul
if %errorlevel% neq 0 (
    %PYCMD% -m pip install pyinstaller
)

%PYCMD% -m PyInstaller --noconfirm --onefile --console --name "SiberLab" siber_lab_app.py
if exist "dist\SiberLab.exe" (
    echo [OK] dist\SiberLab.exe hazir.
) else (
    echo [HATA] Derleme basarisiz.
)
pause
