@echo off
rem N-OSI — вход для человека: открывает панель в браузере.
chcp 65001 >nul
cd /d "%~dp0"

if not exist nosi-control.exe goto OLD

echo   Открываю панель управления N-OSI…
echo   Дальше всё в браузере: порты, папка, друг, запуск.
echo.
echo   Если браузер не открылся сам — зайди вручную:
echo       http://127.0.0.1:8500/
echo.
echo   Это окно должно остаться открытым. Закроешь — панель остановится.
echo.
nosi-control.exe --open
goto END

:OLD
rem панели нет — старый добрый запуск узла с демо-страницей
echo   Панель не найдена рядом — запускаю узел по-старому.
timeout /t 2 >nul
call nosi.cmd
pause

:END
