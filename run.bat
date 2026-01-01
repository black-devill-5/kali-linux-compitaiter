@echo off
REM Auth Security Audit Tool Launcher (Windows)
REM This script sets up the virtual environment and runs the tool

echo Setting up Auth Security Audit Tool...

REM Check if Python is installed
python --version >nul 2>&1
if errorlevel 1 (
    echo Python is not installed. Please install Python 3.
    pause
    exit /b 1
)

REM Create virtual environment if it doesn't exist
if not exist "venv" (
    echo Creating virtual environment...
    python -m venv venv
)

REM Activate virtual environment
call venv\Scripts\activate.bat

REM Install requirements
echo Installing dependencies...
pip install -r requirements.txt

REM Run the tool
echo Launching Auth Security Audit Tool...
python src\main.py

REM Deactivate virtual environment
deactivate