@echo off
REM =========================================================================
REM  Passive Reconnaissance Tool - GUI Launcher
REM  
REM  This batch file launches the GUI interface for the reconnaissance tool.
REM  Simply double-click this file to start the application.
REM =========================================================================

title Passive Reconnaissance Tool - GUI Launcher

echo.
echo ╔══════════════════════════════════════════════════════════════════════════════╗
echo ║                    PASSIVE RECONNAISSANCE TOOL v1.0.0                       ║
echo ║                               GUI LAUNCHER                                   ║
echo ╚══════════════════════════════════════════════════════════════════════════════╝
echo.

REM Check if we're in the correct directory
if not exist "gui.py" (
    echo ❌ Error: gui.py not found in current directory
    echo.
    echo 📁 Make sure this batch file is in the same folder as gui.py
    echo 📂 Current directory: %CD%
    echo.
    pause
    exit /b 1
)

REM Check if Python is installed
python --version >nul 2>&1
if errorlevel 1 (
    echo ❌ Error: Python is not installed or not in PATH
    echo.
    echo 💡 Please install Python from: https://python.org/downloads/
    echo    Make sure to check "Add Python to PATH" during installation
    echo.
    pause
    exit /b 1
)

echo 🐍 Python version:
python --version
echo.

REM Check if required files exist
if not exist "requirements.txt" (
    echo ⚠️  Warning: requirements.txt not found
    echo    Dependencies may not be installed correctly
    echo.
)

if not exist ".env" (
    echo ℹ️  Info: .env file not found
    echo    API keys not configured - basic reconnaissance only
    echo    Copy .env.example to .env and add your API keys for enhanced features
    echo.
)

REM Try to launch the GUI
echo 🚀 Launching GUI...
echo.

REM Launch Python GUI with error handling
python gui.py
set GUI_EXIT_CODE=%errorlevel%

echo.
if %GUI_EXIT_CODE% equ 0 (
    echo ✅ GUI closed normally
) else (
    echo ❌ GUI exited with error code: %GUI_EXIT_CODE%
    echo.
    echo 💡 Common solutions:
    echo    • Install missing dependencies: pip install -r requirements.txt
    echo    • Make sure you're in the correct directory
    echo    • Check that all project files are present
    echo.
    echo 🔍 Try running: python path_setup.py
    echo    This will check your project structure and imports
)

echo.
echo Press any key to close this window...
pause >nul