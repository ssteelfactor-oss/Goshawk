@echo off
rem  gpush.bat -- stage, commit and push Goshawk.
rem
rem  Mirrors kpush.bat in Kestrel and opush.bat in Osprey, with two
rem  lessons already paid for baked in:
rem
rem    push runs unconditionally, not only when something was just
rem    committed. A commit that exists locally but was never sent
rem    strands silently, and "nothing to commit" reads like success.
rem
rem    pull --rebase runs before push. The remote moves whenever a
rem    file is edited through the GitHub web interface or from
rem    another machine, and push then fails with "fetch first".
rem
rem  And one guard this project needs and the others did not: it
rem  refuses to send local corpora. Those files carry real card
rem  numbers. A PAN pushed to GitHub cannot be removed by git rm --
rem  the object stays reachable by hash, history has to be rewritten,
rem  GitHub support has to purge their caches, and if the repository
rem  was public for even a minute the number must be treated as
rem  compromised. For a tool whose subject is finding cardholder
rem  data, leaking cardholder data ends it as a portfolio piece.
rem
rem  Usage:  gpush.bat            commit with a timestamp message
rem          gpush.bat "message"  commit with your own message

setlocal
cd /d "%~dp0"

set "MSG=%~1"
if "%MSG%"=="" set "MSG=update %date% %time%"

git rev-parse --git-dir >nul 2>&1
if errorlevel 1 goto :norepo

git add -A
if errorlevel 1 goto :addfail

rem  Inspect what is staged before anything leaves the machine.
rem  .gitignore covers these already; the guard exists because a
rem  file added once with git add -f stays tracked and .gitignore
rem  never sees it again.
set GUARD=0
for /f "delims=" %%f in ('git diff --cached --name-only') do call :check_one "%%f"
if not "%GUARD%"=="0" goto :guardfail

rem  And the check that matters more, because the filename guard
rem  cannot see it: a card number written into a source file. That is
rem  how three live cards reached a public repository -- not as a
rem  corpus file, but as digits in a test and as a hex byte array
rem  that no search for digits would ever find.
rem
rem  CI runs the same check, but only after a push. By then the leak
rem  has happened.
if not exist "%~dp0test\check-numbers.ps1" goto :nocheck
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0test\check-numbers.ps1"
if errorlevel 1 goto :numberfail
:nocheck

rem  --quiet returns 0 when nothing is staged, so this skips the
rem  commit but still falls through to the push below.
git diff --cached --quiet && goto :sync

git commit -m "%MSG%"
if errorlevel 1 goto :commitfail

:sync
rem  On the very first push the branch does not exist on the remote,
rem  so there is nothing to rebase onto and pull fails with a message
rem  about a ref that was not fetched. That is not a conflict, and
rem  reporting it as one sends you looking in the wrong place.
git ls-remote --exit-code --heads origin HEAD >nul 2>&1
if errorlevel 1 goto :push

git pull --rebase
if errorlevel 1 goto :rebasefail

:push
git push -u origin HEAD
if errorlevel 1 goto :pushfail

echo.
echo === Synced to GitHub ===
git status -sb
pause
exit /b 0

rem ------------------------------------------------------------------
:check_one
echo %~1 | findstr /i /r "\.dat$ \.bin$ \.dmp$ ^^test/.*\.txt$" >nul
if errorlevel 1 goto :eof
echo [!] refusing to push local corpus file: %~1
set GUARD=1
goto :eof

rem ------------------------------------------------------------------
:numberfail
echo.
echo [!] STOPPED - an unlisted card number is in the sources.
echo.
echo     Nothing was committed and nothing was pushed.
echo     See the numbers listed above and test\allowed-numbers.txt.
pause
exit /b 1

rem ------------------------------------------------------------------
:guardfail
echo.
echo [!] STOPPED - files that may contain real card numbers are staged.
echo.
echo     Nothing was committed and nothing was pushed.
echo     Remove them from the index and try again:
echo.
echo         git rm --cached ^<file^>
echo.
echo     Only test\*.recipe belongs in git. Recipes name published
echo     test numbers; corpora hold real ones.
pause
exit /b 1

:norepo
echo.
echo [!] not a git repository. Run this from the project root, or
echo     initialise one first:
echo.
echo         git init
echo         git add .gitignore
echo         git add .
echo         git status
echo.
echo     Read that status output before the first commit.
pause
exit /b 1

:addfail
echo.
echo [!] git add FAILED - nothing staged, nothing pushed.
echo     If it mentions .git\index.lock: close Visual Studio, delete
echo     .git\index.lock in this folder, then run gpush again.
pause
exit /b 1

:commitfail
echo.
echo [!] git commit FAILED - nothing pushed.
pause
exit /b 1

:rebasefail
echo.
echo [!] git pull --rebase FAILED - nothing pushed.
echo.
echo     Usually a conflict between local work and the remote.
echo     Resolve it, then:
echo.
echo         git rebase --continue
echo.
echo     To abandon the rebase and return to where you were:
echo.
echo         git rebase --abort
pause
exit /b 1

:pushfail
echo.
echo [!] git push FAILED - your commit is LOCAL ONLY, it is NOT on GitHub.
echo     Fix the cause (network, auth, lock) and run gpush again.
pause
exit /b 1
