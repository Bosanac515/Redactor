@echo off
cd /d "%~dp0"
set PYTHONDONTWRITEBYTECODE=1
set "VENV=%LOCALAPPDATA%\Redactor\venv"
if exist "%VENV%\ok4" goto run
set "PY="
for %%v in (3.13 3.12 3.11) do if not defined PY (py -%%v -c "pass" >nul 2>&1 && set "PY=py -%%v")
if not defined PY python -c "import sys; sys.exit(not (3,11) <= sys.version_info[:2] <= (3,13))" >nul 2>&1 && set "PY=python"
if not defined PY goto fail
%PY% -m venv "%VENV%" || goto fail
"%VENV%\Scripts\python" -m pip install -r requirements.txt || goto fail
echo ok> "%VENV%\ok4"
:run
"%VENV%\Scripts\python" app.py
if errorlevel 1 pause
goto :eof
:fail
echo Setup failed. Install Python 3.11, 3.12 or 3.13 from python.org and run this again.
pause
