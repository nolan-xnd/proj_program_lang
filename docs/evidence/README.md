# Результаты демонстрации

`demo.cast` и `transcript.txt` содержат вывод команд демонстрационного сценария.
Для повторения используйте `make demo` из корня проекта.

`buggy-stats.json` и `fixed-stats.json` — результаты по 200 пар с seed 42.
В этом запуске buggy дал две находки, fixed — ноль. `found.bin` — первый
найденный вход, `min.bin` — проверенный результат минимизации расширенного
репродьюсера. Метрики покрытия и скорости относятся к конкретной сборке,
не являются переносимыми эталонами производительности.

Повтор:

```bash
./build/dfuzz replay --left ./build/base64_ref --right ./build/base64_buggy \
  --input docs/evidence/found.bin
./build/dfuzz replay --left ./build/base64_ref --right ./build/base64_buggy \
  --input docs/evidence/min.bin
```

Обе команды должны вернуть 1: это подтверждение находки.
