@echo off
setlocal
cd /d "%~dp0"

set "CSC=C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
set "TARGET_EXE=%TEMP%\9SEC_EvidW_review.exe"

if not exist "%CSC%" (
    echo [!] csc.exe not found at %CSC%
    exit /b 1
)

if exist "%TARGET_EXE%" del /q "%TARGET_EXE%" >nul 2>&1
rem LoadedModulesSelfTests.cs is included through build_common.rsp.
echo [+] Compiling temporary review executable with INCLUDE_TESTS...
cd /d "%~dp0"
"%CSC%" /nologo /define:INCLUDE_TESTS /out:"%TARGET_EXE%" @"%~dp0build_common.rsp" "%~dp0src\Tests\SyntheticJournalWriter.cs" "%~dp0src\Tests\JournalSelfTests.cs" "%~dp0src\Tests\IRCollectSelfTests.cs" "%~dp0src\Tests\FixtureCorpus.cs" "%~dp0src\Tests\ParserCli.cs"
if errorlevel 1 (
    echo [!] Build failed.
    exit /b 1
)

if not exist "%TARGET_EXE%" (
    echo [!] Build did not produce %TARGET_EXE%.
    exit /b 1
)

echo [+] Build successful: %TARGET_EXE%
exit /b 0
