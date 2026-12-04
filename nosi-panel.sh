#!/bin/sh
# N-OSI: панель управления в браузере (Linux/macOS).
cd "$(dirname "$0")" || exit 1
if [ ! -x ./nosi-control ]; then
  echo "Рядом нет nosi-control — распакуйте архив целиком."
  exit 1
fi
echo "Панель: http://127.0.0.1:8500/"
./nosi-control --open
