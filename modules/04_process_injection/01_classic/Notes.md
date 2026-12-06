1. Include all libraries
2. define function:
# OpenProcess() -> HANDLE -> (DWORD DesiredAddr, BOOL Inherit, DWORD dwPid )
# CreateToolhelp32Snapshot() -> HANDLE -> (DWORD dwFlags, DWORD th32PID)
# Process32FirstW() -> BOOL -> (HANDLE hSnap, LPPROCESSENTRY32W lppe)
# Process32NextW() -> BOOL -> (HANDLE hSnap, LPPROCESSENTRY32W lppe)

# WriteProcessMemory() -> BOOL -> (HANDLE hProc, LPVOID lpBase, LPCVOID lpBuf, SIZE_T nSize, SIZE_T* lpWritten)
# VirtualProtect() -> BOOL -> (HANDLE hProc, LPVOID lpAddr, SIZE_T dwSize, DWORD flNew, PDWORD lpflOld)
# VirtualAllocEx() -> LPVOID -> (HANDLE hProc, LPVOID lpAddr, SIZE_T dwSize, DWORD flAlloc, DWORD flProt)
# VirtualFree() -> BOOL ( HANDLE hProc, LPVOID lpAddr, SIZE_T dwSize, DWORD dwFreeType)


# CreateRemoteThread
-> HANDLE 
(HANDLE hProcess, LPSECURITY_ATTRIBUTES lpThreadAttributes, SIZE_T dwStackSize, LPTHREAD_START_ROUTINE lpStartAddress, LPVOID lpParameter, DWORD dwCreationFlags, LPDWORD lpThreadId);

#





