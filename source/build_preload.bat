@echo off
cd /d "%~dp0"
set NDK=C:\ndk\android-ndk-r27c
set CC=%NDK%\toolchains\llvm\prebuilt\windows-x86_64\bin\aarch64-linux-android35-clang.cmd

if not exist build\bin mkdir build\bin

%CC% -O2 -g0 -Wall -Wextra -Isrc -fPIC ^
  -Wno-unused-parameter -Wno-sign-compare -Wno-unused-function ^
  -DTARGET_CONFIG_H=\"target.h\" ^
  src/main.c src/util.c src/slide.c src/fops.c src/pipe.c src/preload.c src/su_blob.S ^
  -shared -o build/bin/preload.so -pthread

if %ERRORLEVEL% equ 0 (
  echo BUILD SUCCESS
  certutil -hashfile build\bin\preload.so SHA256
) else (
  echo BUILD FAILED
)
