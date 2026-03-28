@echo off
echo ==========================================
echo    Project FOGGY - GitHub Release
echo ==========================================
echo.

:: Check for Git
git --version >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Git not found. Please install Git.
    pause
    exit /b 1
)

:: Check for GitHub CLI
gh --version >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] GitHub CLI (gh) not found. 
    echo Please install it from: https://cli.github.com/
    pause
    exit /b 1
)

echo [1/3] Initializing local repository...
git init
git add .
git commit -m "Initial release of Project FOGGY - Local FortiGate Anonymization Suite"

echo.
echo [2/3] Creating repository 'FOGGY' on GitHub...
gh repo create FOGGY --public --description "FortiGate Configuration Anonymization Suite. Local tool with Presidio + Sync Diff Viewer." --source=. --push

if %errorlevel% neq 0 (
    echo.
    echo [ERROR] Failed to create or push repository. 
    echo Make sure you are logged in: gh auth login
    pause
    exit /b 1
)

echo.
echo ==========================================
echo    SUCCESS! Repository is now on GitHub.
echo ==========================================
echo.
pause
