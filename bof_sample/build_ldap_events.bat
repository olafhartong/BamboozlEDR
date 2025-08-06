@echo off
setlocal enabledelayedexpansion

REM Try different Visual Studio paths
set "VCVARS_FOUND="

REM Check for VS 2022 Professional
if exist "C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\vcvars64.bat" (
    set "VCVARS_FOUND=C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\vcvars64.bat"
    goto :found_vcvars
)

REM Check for VS 2022 Community
if exist "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" (
    set "VCVARS_FOUND=C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
    goto :found_vcvars
)

REM Check for VS 2022 Enterprise
if exist "C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC\Auxiliary\Build\vcvars64.bat" (
    set "VCVARS_FOUND=C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC\Auxiliary\Build\vcvars64.bat"
    goto :found_vcvars
)

REM Check for VS 2019 Professional
if exist "C:\Program Files (x86)\Microsoft Visual Studio\2019\Professional\VC\Auxiliary\Build\vcvars64.bat" (
    set "VCVARS_FOUND=C:\Program Files (x86)\Microsoft Visual Studio\2019\Professional\VC\Auxiliary\Build\vcvars64.bat"
    goto :found_vcvars
)

REM Check for VS 2019 Community
if exist "C:\Program Files (x86)\Microsoft Visual Studio\2019\Community\VC\Auxiliary\Build\vcvars64.bat" (
    set "VCVARS_FOUND=C:\Program Files (x86)\Microsoft Visual Studio\2019\Community\VC\Auxiliary\Build\vcvars64.bat"
    goto :found_vcvars
)

:found_vcvars
if "%VCVARS_FOUND%"=="" (
    echo Visual Studio not found! Please install Visual Studio 2019 or 2022
    pause
    exit /b 1
)

echo Using Visual Studio at: %VCVARS_FOUND%
call "%VCVARS_FOUND%"

REM Create output directory
if not exist "output" mkdir output

REM Compile the BOF with minimal optimizations to avoid XMM issues
echo Compiling LDAP Events BOF...
cl.exe /c /TC /GS- /Od /Oi- /Oy- /fp:precise /Gm- /GR- /EHs-c- /kernel /W3 ldap_events.c /Fo:output\ldap_events.obj

if %errorlevel% neq 0 (
    echo Compilation failed! Trying with different flags...
    cl.exe /c /TC /GS- /Od /Gm- /GR- /EHs-c- /kernel ldap_events.c /Fo:output\ldap_events.obj
    
    if %errorlevel% neq 0 (
        echo Compilation failed again! Trying minimal flags...
        cl.exe /c /TC /GS- ldap_events.c /Fo:output\ldap_events.obj
        
        if %errorlevel% neq 0 (
            echo All compilation attempts failed!
            pause
            exit /b 1
        )
    )
)

REM Copy aggressor script
copy ldap_events.cna output\

echo.
echo Build completed successfully!
echo Files created:
echo   - output\ldap_events.obj
echo   - output\ldap_events.cna
echo.
echo To use in Cobalt Strike:
echo 1. Load the aggressor script: script-load output\ldap_events.cna
echo 2. Use the command: ldap_events ^<mode^> [count]
echo    - ldap_events 1 100    (100 random events)
echo    - ldap_events 2        (ADExplorer event)
echo    - ldap_events 3        (SharpHound events)
echo.
pause
