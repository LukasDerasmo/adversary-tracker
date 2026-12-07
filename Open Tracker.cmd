@echo off
cd /d "%~dp0"
py -3 -c "import yaml" 2>nul
if errorlevel 1 (
  py -3 -m pip install --user PyYAML==6.0.4
  if errorlevel 1 exit /b 1
)
py -3 dashboard.py
if errorlevel 1 pause
