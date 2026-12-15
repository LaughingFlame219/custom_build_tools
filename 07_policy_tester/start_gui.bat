@echo off
rem ダブルクリックでブラウザUIを起動します (Python 3.8以上 + Npcap)
cd /d "%~dp0"
where py >nul 2>nul && (py -3 trafficgen.py) || (python trafficgen.py)
if errorlevel 1 pause
