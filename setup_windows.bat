@echo off
echo ==========================================
echo    Project FOGGY - Windows Setup
echo ==========================================
echo.
python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Python not found. Please install Python 3.10+ and add to PATH.
    pause
    exit /b 1
)

echo [1/1] Running main setup script...
python setup.py

if %errorlevel% neq 0 (
    echo.
    echo [ERROR] Setup failed.
    pause
    exit /b 1
)

echo.
echo [DONE] Setup finished successfully.
echo You can now run start_viewer.bat to launch the UI.
echo.
pause
