#include <stdio.h>
#include <windows.h>

void ShowComputerName() {

	HMODULE hKernel32 = GetModuleHandleW(L"kernel32.dll");

	if (hKernel32 == NULL) {
		printf("[-] Failed to get handle.");
		return ;
	}

	printf("[+] Kernel32.dll handle at: %p\n", hKernel32);

	typedef BOOL (WINAPI* fn_t) (LPWSTR, LPDWORD);

	fn_t fn = (fn_t)GetProcAddress(hKernel32, "GetComputerNameW");

	if (!fn) {
		printf("[-] Failed to find the function's location");
		return ;
	}

	WCHAR wszName[MAX_COMPUTERNAME_LENGTH + 1] = { 0 };
    	DWORD dwSize = MAX_COMPUTERNAME_LENGTH + 1;

	if(fn(wszName, &dwSize)) 

		printf("[+] Compuer Name: %ls\n\n", wszName);
			
	 else 

		printf("[-] Failed to get computer name.\nError: %lu", GetLastError());

}

void ShowUserName() {

	HMODULE hAdv = LoadLibraryW(L"advapi32.dll");

	if (!hAdv) {
		printf("[-] Faile to load library!");
		return;
	}

	typedef BOOL (WINAPI* fn_t) (LPWSTR, LPDWORD);

	fn_t fn = (fn_t)GetProcAddress(hAdv, "GetUserNameW");

	if (!fn) {
		printf("[-]  Failed to get access to GetUserNameW!");
		return ;
	}

	WCHAR wszUser[256] = { 0 };
    DWORD dwSize = 256;

	if (fn(wszUser, &dwSize)) {

		printf("[+] User Name: %ls\n\n", wszUser);
	} else {
		printf("[-] Failed to get user name!");
	}

	FreeLibrary(hAdv);
}		

void ShowUpTime() {

	HMODULE hKernel32 = GetModuleHandleW(L"kernel32.dll");

	if (!hKernel32) {
		printf("[-] Failed to get handle of kernel32.dll");
		return;
	} 

	typedef ULONGLONG (WINAPI* fn_t) ();

	fn_t fn = (fn_t)GetProcAddress(hKernel32, "GetTickCount64");

	if (!fn) {
		printf("[-] Failed to find GetTickCount64 functions address!");
		return;
	}

	ULONGLONG ullMs      = fn();
    ULONGLONG ullSeconds = ullMs / 1000;
    ULONGLONG ullMinutes = ullSeconds / 60;
    ULONGLONG ullHours   = ullMinutes / 60;

    printf("[+] Uptime    : %llu seconds (%llu hrs %llu min)\n\n",ullSeconds, ullHours, ullMinutes % 60);

}

void CheckDebugger() {

	HMODULE hKernel32 = GetModuleHandleW(L"kernel32.dll");

	if (!hKernel32) {

		printf("[-] Failed to get handle to kernel32!");
		return;
	}

	typedef BOOL (WINAPI* fn_t) ();

	fn_t fn = (fn_t)GetProcAddress(hKernel32, "IsDebuggerPresent");
	
	if (!fn) {
		printf("[-] Failed to get address of IsDebuggerPresent!");
		return;
	}

	BOOL bDebugged = fn();

	if (bDebugged) {
		printf("[-] Debugger present falling back!");
	} else {
		printf("[+] No debugger found.\n\n");
	}

}

int main () {

	ShowComputerName();
	ShowUserName();
	ShowUpTime();
	CheckDebugger();


	return 0;
}