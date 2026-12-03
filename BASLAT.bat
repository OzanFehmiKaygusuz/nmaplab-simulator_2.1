@echo off
cd /d "%~dp0"
chcp 65001 >nul
cls
where py >nul 2>nul
if %errorlevel%==0 (
    py siber_lab_app.py
    goto :done
)
where python >nul 2>nul
if %errorlevel%==0 (
    python siber_lab_app.py
    goto :done
)
echo [HATA] Python 3 bulunamadi. Lutfen https://www.python.org adresinden kurun.
pause
:done
if %errorlevel% neq 0 pause
