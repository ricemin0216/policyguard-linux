@echo off
chcp 65001 >nul
cd /d "%~dp0\.."
.venv\Scripts\python.exe packaging\build.py %*
if errorlevel 1 exit /b 1
echo.
echo 构建完成，请查看 dist 目录中的 win64 zip
pause
