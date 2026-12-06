#!/bin/bash

# Source file
SRC="$1"

# Output name (without extension)
OUTPUT="${SRC%.*}"
OUTPUT="${OUTPUT##*/}"

# Compiler flags
CXXFLAGS="-std=c++17 -O2 -Wall -Wextra -static"

# Linker flags
# -mconsole: Ensure it links as a console app (uses main/wmain)
# -municode: Ensure wmain is the entry point instead of main
# -static: Static linking to avoid runtime DLL dependencies
LDFLAGS="-mconsole -municode -static"

# Output file
OUT="${OUTPUT}.exe"

echo "Compiling ${SRC}..."
x86_64-w64-mingw32-g++ ${CXXFLAGS} -o ${OUT} ${SRC} ${LDFLAGS}

if [ $? -eq 0 ]; then
    echo "Build successful: ${OUT}"
else
    echo "Build failed."
    exit 1
fi
