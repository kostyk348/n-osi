@echo off
rem nosi.cmd — запуск узла N-OSI на Windows одной командой.
rem   nosi.cmd                 поднять узел (UDP, без TUN) + панель на 127.0.0.1:8099
rem   nosi.cmd --doctor        проверить окружение
rem   nosi.cmd --serve .\site --ui 127.0.0.1:8099
rem   nosi.cmd --peer 1.2.3.4:40817 --tofu
setlocal enabledelayedexpansion
set "ROOT=%~dp0"
set "EXE=%ROOT%target\release\nosi-tund.exe"
if not exist "%EXE%" set "EXE=%ROOT%target\debug\nosi-tund.exe"
if not exist "%EXE%" (
  echo [!] бинарь не найден. Собери: cargo build --release -p nosi-daemon
  exit /b 1
)

rem свой ключ для второго узла на той же машине: set NOSI_KEY_FILE=nosi-b.key
rem Конфиг важнее ключа: если рядом лежит nosi.toml — работаем из него.
if /i "%~1"=="--init" (
  "%EXE%" --init nosi.toml
  exit /b
)
if exist "%ROOT%nosi.toml" (
  echo [*] конфиг nosi.toml (флаги перекрывают файл)
  "%EXE%" --config "%ROOT%nosi.toml" %*
  exit /b
)

set "KEYFILE=%ROOT%nosi.key"
if defined NOSI_KEY_FILE set "KEYFILE=%NOSI_KEY_FILE%"
if not exist "%KEYFILE%" (
  echo [*] генерирую ключ узла: %KEYFILE%
  for /f "usebackq delims=" %%K in (`powershell -NoProfile -Command "$b=New-Object byte[] 32;[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b);($b|ForEach-Object{$_.ToString('x2')}) -join ''"`) do set "NEWKEY=%%K"
  > "%KEYFILE%" echo !NEWKEY!
)
set /p KEY=<"%KEYFILE%"

rem TUN на Windows недоступен: узел работает по UDP. Сервер и панель — работают.
set "ARGS=%*"
if "%ARGS%"=="" (
  if exist "site-demo" (
    set "ARGS=--serve .\site-demo --ui 127.0.0.1:8099"
  ) else (
    echo   ! папки site-demo нет рядом — отдаю эту папку вместе с ней
    set "ARGS=--serve . --ui 127.0.0.1:8099"
  )
)
echo !ARGS! | findstr /C:"--peer" >nul && echo !ARGS! | findstr /C:"--tofu" >nul
if errorlevel 1 (
  if not errorlevel 2 (
    set "ARGS=!ARGS! --tofu"
    echo [*] TOFU: доверяю ключу пира при первом контакте (--tofu добавлен)
  )
)
echo [*] nosi-tund !ARGS!
"%EXE%" --no-tun --key-hex %KEY% %ARGS%
endlocal
