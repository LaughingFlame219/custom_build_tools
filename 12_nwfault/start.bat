@echo off
rem NW fault test tool
cd /d "%~dp0"
python main.py
if errorlevel 1 pause
