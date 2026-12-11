@REM Minimal cross-platform Maven Wrapper bootstrapper (Apache Maven 3.9.9)
@echo off
setlocal enabledelayedexpansion
set "SCRIPT_DIR=%~dp0"
set "MVN_VER=3.9.9"
set "MVN_HOME=%USERPROFILE%\.m2\wrapper\dists\apache-maven-%MVN_VER%-bin\apache-maven-%MVN_VER%"
set "MVN_ZIP=%USERPROFILE%\.m2\wrapper\dists\apache-maven-%MVN_VER%-bin.zip"
set "MVN_URL=https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/%MVN_VER%/apache-maven-%MVN_VER%-bin.zip"

if exist "%MVN_HOME%\bin\mvn.cmd" goto run_mvn

echo [mvnw] Bootstrapping Apache Maven %MVN_VER% into %MVN_HOME% ...
if not exist "%USERPROFILE%\.m2\wrapper\dists" mkdir "%USERPROFILE%\.m2\wrapper\dists"
powershell -NoProfile -ExecutionPolicy Bypass -Command "Invoke-WebRequest -Uri '%MVN_URL%' -OutFile '%MVN_ZIP%'; Expand-Archive -Path '%MVN_ZIP%' -DestinationPath '%USERPROFILE%\.m2\wrapper\dists\apache-maven-%MVN_VER%-bin' -Force"
if errorlevel 1 (
    echo [mvnw] ERROR: Failed to download Apache Maven %MVN_VER%.
    exit /b 1
)

:run_mvn
if not defined JAVA_HOME (
    for /f "delims=" %%I in ('where java 2^>nul') do (
        if not defined JAVA_HOME (
            for %%J in ("%%~dpI..") do set "JAVA_HOME=%%~fJ"
        )
    )
)
if not exist "%JAVA_HOME%\bin\java.exe" (
    for /f "delims=" %%I in ('where java 2^>nul') do (
        for %%J in ("%%~dpI..") do set "JAVA_HOME=%%~fJ"
    )
)
call "%MVN_HOME%\bin\mvn.cmd" %*
exit /b %ERRORLEVEL%
