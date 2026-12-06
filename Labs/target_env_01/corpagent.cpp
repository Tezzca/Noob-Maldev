// corpagent.cpp
// The vulnerable target
// Compile: x86_64-w64-mingw32-g++ corpagent.cpp -o CorpAgent.exe -lws2_32

#include <windows.h>
#include <stdio.h>
#include <time.h>

// ── flags hidden in memory — your targets ─────────────
static const char g_szFlag1[] = "FLAG{cl4ss1c_inj3ct10n_w0rks}";
static const char g_szFlag2[] = "FLAG{thr3ad_h1jack_1s_sl1cky}";
static const char g_szFlag3[] = "FLAG{h0ll0w_pr0c3ss_g0_brrrr}";

// ── shared state between threads ──────────────────────
static volatile BOOL  g_bRunning  = TRUE;
static volatile DWORD g_dwCycle   = 0;
static CRITICAL_SECTION g_cs      = { 0 };

// ─────────────────────────────────────────────────────
//  Worker thread 1 — heartbeat
//  Writes a heartbeat to log every 5 seconds
// ─────────────────────────────────────────────────────
DWORD WINAPI HeartbeatThread(LPVOID lpParam) {

    while (g_bRunning) {

        HANDLE hFile = CreateFileW(
            L"C:\\CorpAgent\\logs\\heartbeat.log",
            FILE_APPEND_DATA, FILE_SHARE_READ,
            NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL
        );

        if (hFile != INVALID_HANDLE_VALUE) {
            char szLine[128] = { 0 };
            time_t t = time(NULL);
            char szTime[64] = { 0 };
            ctime_s(szTime, sizeof(szTime), &t);
            szTime[strlen(szTime)-1] = '\0';

            EnterCriticalSection(&g_cs);
            sprintf_s(szLine, "[%s] Heartbeat — cycle %lu — PID %lu\r\n",
                      szTime, g_dwCycle, GetCurrentProcessId());
            LeaveCriticalSection(&g_cs);

            DWORD dwWritten = 0;
            WriteFile(hFile, szLine, (DWORD)strlen(szLine), &dwWritten, NULL);
            CloseHandle(hFile);
        }

        Sleep(5000);
    }

    return 0;
}

// ─────────────────────────────────────────────────────
//  Worker thread 2 — file scanner
//  Scans inbox every 10 seconds
// ─────────────────────────────────────────────────────
DWORD WINAPI ScannerThread(LPVOID lpParam) {

    while (g_bRunning) {

        WIN32_FIND_DATAW fd = { 0 };
        HANDLE hFind = FindFirstFileW(L"C:\\CorpAgent\\inbox\\*.*", &fd);

        if (hFind != INVALID_HANDLE_VALUE) {
            int nFiles = 0;
            do {
                if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
                    nFiles++;
            } while (FindNextFileW(hFind, &fd));
            FindClose(hFind);

            EnterCriticalSection(&g_cs);
            g_dwCycle++;
            LeaveCriticalSection(&g_cs);
        }

        Sleep(10000);
    }

    return 0;
}

// ─────────────────────────────────────────────────────
//  Worker thread 3 — idle waiter
//  This one sleeps most of the time
//  Perfect target for thread hijacking — it's always waiting
// ─────────────────────────────────────────────────────
DWORD WINAPI IdleThread(LPVOID lpParam) {

    while (g_bRunning) {
        // sits here doing almost nothing
        // RSP and RIP are stable — ideal hijack target
        Sleep(30000);
    }

    return 0;
}

// ─────────────────────────────────────────────────────
//  Main
// ─────────────────────────────────────────────────────
int main() {

    printf("====================================\n");
    printf("  CorpSoft Agent Service v2.0\n");
    printf("====================================\n\n");

    printf("[CorpAgent] PID           : %lu\n", GetCurrentProcessId());
    printf("[CorpAgent] Flags loaded  : 3 (hidden in memory)\n");
    printf("[CorpAgent] Starting worker threads...\n\n");

    InitializeCriticalSection(&g_cs);

    // spawn 3 worker threads
    HANDLE hThreads[3];
    hThreads[0] = CreateThread(NULL, 0, HeartbeatThread, NULL, 0, NULL);
    hThreads[1] = CreateThread(NULL, 0, ScannerThread,   NULL, 0, NULL);
    hThreads[2] = CreateThread(NULL, 0, IdleThread,       NULL, 0, NULL);

    printf("[CorpAgent] Thread 1 (Heartbeat) TID: %lu\n",
           GetThreadId(hThreads[0]));
    printf("[CorpAgent] Thread 2 (Scanner)   TID: %lu\n",
           GetThreadId(hThreads[1]));
    printf("[CorpAgent] Thread 3 (Idle)      TID: %lu\n",
           GetThreadId(hThreads[2]));
    printf("\n[CorpAgent] Running. Ctrl+C to stop.\n");

    // main thread just waits
    WaitForMultipleObjects(3, hThreads, TRUE, INFINITE);

    DeleteCriticalSection(&g_cs);
    return 0;
}
