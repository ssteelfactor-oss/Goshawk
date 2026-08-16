#  CMakeLists.txt — сборка Goshawk.
#
#  Visual Studio 2026 открывает папку с CMakeLists.txt напрямую
#  (Файл -> Открыть -> Папка), без .vcxproj и без генерации решения.
#  Конфигурации ниже появляются в выпадающем списке IDE, ASan
#  интегрируется с отладчиком, F5 работает как обычно.
#
#  Из командной строки (Developer Command Prompt):
#      cmake --preset msvc-debug
#      cmake --build build/msvc-debug
#      ctest --preset msvc-debug

cmake_minimum_required(VERSION 3.21)
project(goshawk C)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

add_executable(goshawk
    code/main.c
    code/luhn.c
    code/decode.c
)
target_include_directories(goshawk PRIVATE include)

#  Предупреждение = ошибка. Ядро детекции читает недоверенные байты;
#  подавленное предупреждение здесь стоит дороже, чем везде.
if(MSVC)
    target_compile_options(goshawk PRIVATE /W4 /WX /permissive- /utf-8)
else()
    target_compile_options(goshawk PRIVATE
        -Wall -Wextra -Wpedantic -Wconversion -Wshadow
        -Wstrict-prototypes -Wmissing-prototypes -Werror)
endif()

#  ASan: -DGSK_ASAN=ON
option(GSK_ASAN "AddressSanitizer" OFF)
if(GSK_ASAN)
    if(MSVC)
        target_compile_options(goshawk PRIVATE /fsanitize=address)
        #  MSVC ASan несовместим с инкрементальной компоновкой
        target_link_options(goshawk PRIVATE /INCREMENTAL:NO)
    else()
        target_compile_options(goshawk PRIVATE -fsanitize=address,undefined)
        target_link_options(goshawk PRIVATE -fsanitize=address,undefined)
    endif()
endif()

#  Статический анализ MSVC: -DGSK_ANALYZE=ON
option(GSK_ANALYZE "Статический анализ" OFF)
if(GSK_ANALYZE AND MSVC)
    target_compile_options(goshawk PRIVATE /analyze)
endif()

#  Тесты живут в самом бинаре — внешнего фреймворка у проекта нет.
enable_testing()
add_test(NAME luhn   COMMAND goshawk --self-test luhn)
add_test(NAME decode COMMAND goshawk --self-test decode)
