@echo off
cd /d C:\Users\Mohmmed Aarif\Downloads\agentiSirProject
python -m uvicorn backend.app.main:app --port 8000 > server_output.log 2>&1