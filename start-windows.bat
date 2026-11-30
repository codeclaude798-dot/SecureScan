@echo off
setlocal
set "ROOT=%~dp0"
cd /d "%ROOT%"

echo.
echo  SecureScan - local development launcher
echo  ---------------------------------------
echo.

if not exist "backend\.venv\Scripts\python.exe" (
  echo Creating Python virtual environment...
  py -3 -m venv "backend\.venv"
  if errorlevel 1 (
    echo Could not create the Python environment. Install Python 3.11+ first.
    pause
    exit /b 1
  )
)

echo Installing/checking backend dependencies...
"backend\.venv\Scripts\python.exe" -m pip install -r "backend\requirements.txt"
if errorlevel 1 (
  echo Backend dependency installation failed.
  pause
  exit /b 1
)

if not exist "frontend\node_modules" (
  echo Installing frontend dependencies...
  pushd "frontend"
  call npm.cmd ci
  if errorlevel 1 (
    popd
    echo Frontend dependency installation failed. Install Node.js 20+ first.
    pause
    exit /b 1
  )
  popd
)

echo Starting local API and dashboard...
start "SecureScan API" cmd /k "cd /d ""%ROOT%backend"" && ""%ROOT%backend\.venv\Scripts\python.exe"" -m uvicorn app.main:app --host 127.0.0.1 --port 8000"
start "SecureScan Dashboard" cmd /k "cd /d ""%ROOT%frontend"" && npm.cmd run dev"
timeout /t 3 /nobreak >nul
start "" "http://127.0.0.1:5173"

echo.
echo SecureScan is starting.
echo API:       http://127.0.0.1:8000
echo Dashboard: http://127.0.0.1:5173
echo Close the two SecureScan terminal windows to stop the services.
echo.
endlocal
