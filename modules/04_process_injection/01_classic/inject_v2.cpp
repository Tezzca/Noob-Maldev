#include <stdio.h>
#include <windows.h>
#include <tlhelp32.h>

typedef HANDLE (WINAPI* fn_OpenProcess_t) (DWORD dwDesireAddress, BOOL bInherit,DWORD dwPid);
typedef HANDLE (WINAPI* fn_CreateToolhelp32Snapshot_t) (DWORD dwFlags, DWORD dwProcessId);

typedef BOOL (WINAPI* fn_Process32FirstW_t) (HANDLE hSnap, LPPROCESSENTRY32W lppe);
typedef BOOL (WINAPI* fn_Process32NextW_t) (HANDLE hSnap, LPPROCESSENTRY32W lppe);

typedef BOOL (WINAPI* fn_WriteProcessMemory_t) (HANDLE hProc, LPVOID lpBase, LPCVOID lbBuf, SIZE_T dwSize, SIZE_T* lpWritten);
typedef LPVOID (WINAPI* fn_VirtualAllocEx_t) (HANDLE hProc )