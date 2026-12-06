#include <stdio.h>
#include <windows.h>

int main () {

    LPVOID lpMem = VirtualAlloc(NULL, 100, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE );
    
    if (lpMem == NULL) {
        printf("[-] Failed to allocate memmory!\nError: %lu", GetLastError());
        return 1;
    }

    printf("[+] Asked for : 100 bytes\n");
    printf("[+] Got memmory: %p\n", lpMem);

    VirtualFree(lpMem, 0, MEM_RELEASE);
    return 0;
}