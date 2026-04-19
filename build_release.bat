@echo off
setlocal

echo Cleaning old build artifacts...
if exist build rmdir /s /q build
if exist dist rmdir /s /q dist
if exist hash160_importer.spec del /q hash160_importer.spec

echo Building EXE...
py -3 -m PyInstaller --onefile --name hash160_importer address_to_hash160.py
if errorlevel 1 goto :fail

echo Preparing release folder...
if not exist release mkdir release
if exist release\hash160_importer.exe del /q release\hash160_importer.exe
copy /y dist\hash160_importer.exe release\hash160_importer.exe >nul
if errorlevel 1 goto :fail

echo Cleaning temporary build artifacts...
if exist build rmdir /s /q build
if exist dist rmdir /s /q dist
if exist hash160_importer.spec del /q hash160_importer.spec

echo Done.
echo Release EXE: release\hash160_importer.exe
goto :eof

:fail
echo Build failed.
exit /b 1
