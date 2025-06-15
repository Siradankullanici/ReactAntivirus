@echo off
set DRIVER_NAME=MBRProtect
set DRIVER_SYS=mbr_protect.sys
set DEST=%SystemRoot%\System32\drivers

echo Copying %DRIVER_SYS% to %DEST%...
copy /Y %DRIVER_SYS% %DEST%\%DRIVER_SYS%

echo Creating service...
sc create %DRIVER_NAME% type= kernel start= demand binPath= System32\drivers\%DRIVER_SYS% DisplayName= "ReactAntivirus MBR & Process Protection Driver"

echo.
echo Done. You can start the driver with: sc start %DRIVER_NAME%
pause
