@echo off
cd /d "%~dp0"
echo Instalando dependencias obligatorias de MiniAntivirus (incluye YARA)...
call _python.bat -m pip install -r requirements.txt
if errorlevel 1 (
  echo ERROR: las dependencias obligatorias no pudieron instalarse.
  echo Sin YARA el analisis falla cerrado: ningun archivo saldra CLEAN.
  exit /b 1
)
echo Instalacion terminada.
