@echo off
setlocal
rem =====================================================================
rem  run_burp.cmd - the single source of truth for launching Burp Pro.
rem
rem  ORDER IS LOAD-BEARING:
rem    JVM flags (-Xms, -Xmx, --add-opens, any -javaagent) go BEFORE -jar.
rem    Burp flags (--user-config-file, --temporary-project) go AFTER -jar.
rem  A flag on the wrong side gives either a JVM error or, worse, a clean
rem  start with the settings file ignored and no licence applied.
rem
rem  Nothing should launch Burp by any other path. Scheduled task:
rem    BurpRun -> this file, -RunLevel Highest, trigger AtLogOn.
rem =====================================================================

rem ---- placeholders: edit these two for the host ----------------------
if not defined BURP_HOME        set "BURP_HOME=C:\Program Files\BurpSuitePro"
if not defined BURP_USER_CONFIG set "BURP_USER_CONFIG=%USERPROFILE%\Documents\for agent.json"

rem Java: prefer the JRE shipped with the Burp install, else PATH.
if not defined BURP_JAVA set "BURP_JAVA=%BURP_HOME%\jre\bin\java.exe"
if not exist "%BURP_JAVA%" set "BURP_JAVA=java"

rem Optional loader/patch agent. Uncomment and point it at the jar only if
rem this host uses one; it MUST stay on the JVM side of -jar.
rem if not defined BURP_AGENT set "BURP_AGENT=C:\path\to\agent.jar"

rem ---- sanity checks --------------------------------------------------
if not exist "%BURP_HOME%\burpsuite_pro.jar" (
  echo [burp] ERROR: burpsuite_pro.jar not found under "%BURP_HOME%"
  exit /b 1
)
if not exist "%BURP_USER_CONFIG%" (
  echo [burp] WARNING: user config not found: "%BURP_USER_CONFIG%"
  echo [burp] Burp will start without licence/REST/extension settings.
)

cd /d "%BURP_HOME%"

rem ---- launch: JVM flags ... -jar ... Burp flags ----------------------
"%BURP_JAVA%" -Xms512m -Xmx3G ^
  --add-opens=java.base/java.lang=ALL-UNNAMED ^
  -jar "%BURP_HOME%\burpsuite_pro.jar" ^
  "--user-config-file=%BURP_USER_CONFIG%" ^
  --temporary-project

exit /b %ERRORLEVEL%
