@echo off
chcp 65001 >nul
cd /d "%~dp0"
python -X utf8 "%~dp0patch_arknights_bili.py" patch %*
echo.
pause
