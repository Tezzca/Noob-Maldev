#include <stdio.h>
#include <windows.h>
#include <tlhelp32.h>

DWORD GetPidByName(LPCWSTR wszProcessName) {

    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0 );

    if (hSnap == INVALID_HANDLE_VALUE) {
        printf("[-] Failed to take snapshot!\nError: %lu", GetLastError());
        return 0;
    }

    PROCESSENTRY32W pe32 = { 0 };
    pe32.dwSize = sizeof(PROCESSENTRY32W);

    if (!Process32FirstW(hSnap, &pe32)) {
        printf("[-] Failed to read first process!");
        CloseHandle(hSnap);
        return 0;
    }

    DWORD dwPid = 0;

    do {

        if (_wcsicmp(pe32.szExeFile, wszProcessName) == 0) {
            dwPid = pe32.th32ProcessID;
            break;
        }
    } while (Process32NextW(hSnap, &pe32));

    CloseHandle(hSnap);

    if (dwPid == 0) {
        printf("[-] Process not found: %ls", wszProcessName);
        return 0;
    } else {
        printf("[+] Found process %ls with PID %lu\n", wszProcessName, dwPid);
    }

    return dwPid;
}

int main () {

    DWORD dwPid = GetPidByName(L"notepad.exe");
    printf("[+] PID:- %lu", dwPid);
    return 0;
}