@echo off
cd /d "%~dp0"
if exist .venv\Scripts\activate.bat call .venv\Scripts\activate.bat
start "" http://127.0.0.1:5050
python -m stegovault web --port 5050
