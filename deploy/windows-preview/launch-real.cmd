@echo off
rem Starts the Sinete agent on the real device flow: the person types the
rem address of their Sinete in the app. What the app learns is kept in
rem %APPDATA%\Sinete.
rem Extra arguments go to the app, for example: --data-dir C:\path\to\folder
rem The app is a window program: "start /wait" keeps this script until it
rem closes so that its exit code is known.
start "" /wait "%~dp0sinete-agent-ui.exe" %*
set "code=%errorlevel%"
if not "%code%"=="0" (
    echo.
    echo Sinete did not start or stopped with an error.
    echo Its log is %LOCALAPPDATA%\Sinete\agent-ui.log
    pause
)
exit /b %code%
