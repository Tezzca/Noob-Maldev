
#!/bin/bash
# Usage: ./scripts/stage.sh build/debug/classic_inject.exe
cp "$1" www/bins/
echo "[+] Staged → www/bins/$(basename $1)"
