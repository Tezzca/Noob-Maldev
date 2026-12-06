AIM:
-> Suppose a process Notepad (notepad.exe) is running. In windows every process has a PID. So now aim is to find the proces PID. And allocate some memmory inside of it; so we can put the actuall malicious code there.
-> Every process needs some workers; what we call threads. In this situation we have 2 options - (i) Create a thread for your process or (ii) Hire a existing thread for the process.
-> In this thread hijack we will hire the existing thread. And just give it a memory flash. Like magic.

Logic:
-> We create a handle to the process and try o find it via pid.
-> open the process and allocate memory
-> At first it's 
