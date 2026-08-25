@echo off
rem  build.bat -- build and test Goshawk with MSVC.
rem
rem  Run from the x64 Native Tools Command Prompt for VS 2026.
rem  The plain Developer Command Prompt targets x86: cl.exe would
rem  produce x86 objects while clang-cl takes its target from the
rem  host (x64), and the link fails with
rem  "machine type x86 conflicts with x64".
rem
rem    build.bat            release build + tests
rem    build.bat asan       AddressSanitizer + tests
rem    build.bat analyze    MSVC static analysis
rem    build.bat clang      clang-cl: ASan + UBSan
rem    build.bat all        release, asan, analyze in sequence
rem    build.bat corpus     build, then run every test\*.recipe
rem    build.bat target     build the test target for --scan-pid
rem    build.bat clean      remove the build directory
rem
rem  Parenthesised if(...) blocks are deliberately avoided: inside
rem  them cmd re-escapes ^| and ^&, and the operators end up in the
rem  compiler command line as ordinary arguments.
rem
rem  chcp is deliberately absent as well: cmd reads a batch file by
rem  byte offset, so changing the code page mid-run shifts parsing
rem  and later lines get read from the middle. The whole file is
rem  ASCII, which keeps that hazard away for good.

setlocal
cd /d "%~dp0"

rem  Absolute paths: pushd descends to different depths (build vs
rem  build\asan), so relative paths would depend on it.
rem  Each file is quoted in case the project path contains spaces.
set SRC="%~dp0code\main.c" "%~dp0code\luhn.c" "%~dp0code\decode.c" "%~dp0code\scan_naive.c" "%~dp0code\bin.c" "%~dp0code\score.c" "%~dp0code\corpus.c" "%~dp0code\tlv.c" "%~dp0code\mem.c" "%~dp0code\redact.c" "%~dp0code\ndjson.c"

rem  No trailing backslash: in "%~dp0include\" the compiler would
rem  read \" as an escaped quote and glue the arguments together.
rem  Sources include the header by relative path, so this is only a
rem  convenience -- the build works without it too.
set INC=/I "%~dp0include"

rem  /std:c17  MSVC has no /std:c99; C17 is the closest strict mode
rem  /W4       the practical maximum; /Wall drowns in system headers
rem  /WX       warning = error
rem  /utf-8    sources are UTF-8 without BOM, otherwise C4819
set CFLAGS=/nologo /std:c17 /W4 /WX /utf-8 %INC%

set MODE=%~1
if "%MODE%"=="" set MODE=release

if /i "%MODE%"=="clean" goto :clean
if /i "%MODE%"=="target" goto :target

rem  Architecture is checked before building: a silent x86 build that
rem  only fails at the clang link stage is the worst outcome, since
rem  the symptom appears far from the cause.
if /i not "%VSCMD_ARG_TGT_ARCH%"=="x64" goto :badarch

if not exist build mkdir build

if /i "%MODE%"=="release" goto :release
if /i "%MODE%"=="asan"    goto :asan
if /i "%MODE%"=="analyze" goto :analyze
if /i "%MODE%"=="clang"   goto :clang
if /i "%MODE%"=="corpus"  goto :corpus
if /i "%MODE%"=="all"     goto :all
goto :badmode

rem ------------------------------------------------------------------
:release
echo [release] /O2
pushd build
cl %CFLAGS% /O2 /Zi /Fe:goshawk.exe %SRC%
if errorlevel 1 goto :failpop
popd
build\goshawk.exe --self-test all
if errorlevel 1 goto :fail
goto :done

rem ------------------------------------------------------------------
:asan
rem  Requires the "C++ AddressSanitizer" component in VS Installer.
rem  /Od and /Zi are needed for readable stacks.
rem  ASan is incompatible with incremental linking.
echo [asan] /fsanitize=address
if not exist build\asan mkdir build\asan
pushd build\asan
cl %CFLAGS% /Od /Zi /fsanitize=address /Fe:goshawk_asan.exe %SRC% /link /INCREMENTAL:NO
if errorlevel 1 goto :failpop
popd
build\asan\goshawk_asan.exe --self-test all
if errorlevel 1 goto :fail
goto :done

rem ------------------------------------------------------------------
:analyze
rem  Catches buffer overruns and reads of uninitialised memory, which
rem  is exactly the class of bug that matters most in decode.c.
echo [analyze] /analyze
if not exist build\anl mkdir build\anl
pushd build\anl
cl %CFLAGS% /analyze /c %SRC%
if errorlevel 1 goto :failpop
popd
echo [analyze] clean
goto :done

rem ------------------------------------------------------------------
:clang
rem  MSVC has no UBSan. clang-cl comes from the "C++ Clang tools for
rem  Windows" component in the same VS Installer.
rem
rem  Flags are spelled out separately from %CFLAGS%, without /WX:
rem  clang warns about a wider set of things, and failing a sanitizer
rem  run on someone else's diagnostics serves no purpose -- the goal
rem  here is undefined behaviour, not style.
rem
rem  /MD is required. Clang's dynamic ASan runtime intercepts
rem  new/delete and expects them in the main module; with the static
rem  CRT (/MT by default) a pure C program has none, and the image
rem  fails to load with "entry point ??3@YAXPEAX_K@Z not found".
rem
rem  If /MD ever becomes a problem, ASan can be dropped here entirely
rem  -- it is already covered by the asan mode through MSVC. Clang is
rem  present for UBSan, which does not touch allocators:
rem      -fsanitize=undefined -fno-sanitize-recover=all
where clang-cl >nul 2>&1
if errorlevel 1 goto :noclang
echo [clang-cl] ASan + UBSan
if not exist build\ubsan mkdir build\ubsan
pushd build\ubsan
clang-cl /nologo /std:c17 /W4 /utf-8 %INC% /MD /Od /Zi -fsanitize=address,undefined -fno-sanitize-recover=all /Fe:goshawk_ubsan.exe %SRC%
if errorlevel 1 goto :failpop
popd
build\ubsan\goshawk_ubsan.exe --self-test all
if errorlevel 1 goto :fail
goto :done

rem ------------------------------------------------------------------
:corpus
rem  Recipes describe a buffer and what must be found in it; the
rem  bytes are assembled in memory at check time. No corpus file is
rem  ever committed, because a file holding a real PAN cannot be
rem  taken back out of git history.
rem
rem  errorlevel is inspected after every recipe rather than once at
rem  the end: a single failure has to fail the whole run, and cmd
rem  would otherwise report only the last one.
call "%~f0" release
if errorlevel 1 goto :fail
echo.
echo [corpus]
set CORPUS_FAIL=0
for %%f in ("%~dp0test\*.recipe") do call :one_recipe "%%f"
if not "%CORPUS_FAIL%"=="0" goto :fail
echo.
echo === corpus clean ===
goto :done

rem  A subroutine, not an inline block: cmd re-escapes operators
rem  inside parenthesised for bodies, which is the same trap the
rem  if(...) blocks were removed for.
:one_recipe
build\goshawk.exe --corpus %1
if errorlevel 1 set CORPUS_FAIL=1
goto :eof

rem ------------------------------------------------------------------
:all
call "%~f0" release
if errorlevel 1 goto :fail
call "%~f0" asan
if errorlevel 1 goto :fail
call "%~f0" analyze
if errorlevel 1 goto :fail
call "%~f0" corpus
if errorlevel 1 goto :fail
echo.
echo === all modes passed ===
goto :done

rem ------------------------------------------------------------------
:target
rem  A target process for --scan-pid. Separate from the main binary
rem  because it is not part of the tool: it exists so the scanner has
rem  something whose right answer is known before the scan runs.
echo [target] test\target.c
if not exist build mkdir build
pushd build
cl /nologo /std:c17 /W4 /utf-8 "%~dp0test\target.c" /Fe:target.exe
if errorlevel 1 goto :failpop
popd
echo.
echo Run build\target.exe, note the pid it prints, then in another
echo window: build\goshawk.exe --scan-pid ^<pid^>
goto :done

rem ------------------------------------------------------------------
:clean
if exist build rmdir /s /q build
echo [clean] build directory removed
goto :done

rem ------------------------------------------------------------------
:badarch
echo.
echo Target architecture is "%VSCMD_ARG_TGT_ARCH%", x64 required.
echo Use "x64 Native Tools Command Prompt for VS 2026".
echo If build was made for x86 - run build.bat clean first.
exit /b 1

:noclang
echo clang-cl not found.
echo VS Installer -^> Individual components -^> "C++ Clang tools for Windows"
exit /b 1

:badmode
echo unknown mode: %MODE%
echo use: release ^| asan ^| analyze ^| clang ^| corpus ^| target ^| all ^| clean
exit /b 64

:failpop
popd
:fail
echo.
echo === FAILED in mode %MODE% ===
exit /b 1

:done
exit /b 0
