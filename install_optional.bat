@echo off
cd /d "%~dp0"
echo Instalando dependencias opcionales (7z y RAR; YARA ya es obligatorio y va en install.bat)...
call _python.bat -m pip install --upgrade py7zr rarfile
if errorlevel 1 (
  echo ERROR: alguna dependencia opcional no pudo instalarse.
  exit /b 1
)
echo Instalacion terminada.
echo NOTA: rarfile puede requerir ademas un backend RAR compatible instalado en Windows.
