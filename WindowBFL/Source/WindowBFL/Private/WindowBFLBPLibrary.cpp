// Copyright Epic Games, Inc. All Rights Reserved.

#include "WindowBFLBPLibrary.h"
#include "WindowBFL.h"
#include "Misc/Paths.h"
#include "Misc/FileHelper.h"
#include "HAL/PlatformFileManager.h"

// 1. Unreal Engine Socket Headers
#include "SocketSubsystem.h"
#include "Sockets.h"

// 2. Windows API Headers (Safely wrapped for Unreal)
#if PLATFORM_WINDOWS
#include "Windows/AllowWindowsPlatformTypes.h"
#include <windows.h>
#include <tlhelp32.h>
#include "Windows/HideWindowsPlatformTypes.h"
#endif

UWindowBFLBPLibrary::UWindowBFLBPLibrary(const FObjectInitializer& ObjectInitializer)
: Super(ObjectInitializer)
{

}

float UWindowBFLBPLibrary::WindowBFLSampleFunction(float Param)
{
	return -1;
}

bool UWindowBFLBPLibrary::OpenExternalApp(FString AppPath, FString Arguments)
{
	// 🔧 IMPORTANT: Clean SaveGame path
	AppPath = AppPath.TrimStartAndEnd();
	AppPath.ReplaceInline(TEXT("\r"), TEXT(""));
	AppPath.ReplaceInline(TEXT("\n"), TEXT(""));
	
	// 1. Get just the name of the exe (e.g., "Notepad.exe") from the full path
    FString TargetExeName = FPaths::GetCleanFilename(AppPath);

    // --------------------------------------------------------------------------
    // CHECK GLOBAL WINDOWS PROCESSES
    // --------------------------------------------------------------------------
#if PLATFORM_WINDOWS
    bool bIsAlreadyRunning = false;

    // Create a snapshot of all running processes in the system
    HANDLE hProcessSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    
    if (hProcessSnap != INVALID_HANDLE_VALUE)
    {
        PROCESSENTRY32 pe32;
        pe32.dwSize = sizeof(PROCESSENTRY32);

        // Get the first process
        if (Process32First(hProcessSnap, &pe32))
        {
            do
            {
                // Convert Windows WCHAR string to Unreal FString
                FString ProcessName = FString(pe32.szExeFile);

                // Check if this process name matches our target
                if (ProcessName.Equals(TargetExeName, ESearchCase::IgnoreCase))
                {
                    bIsAlreadyRunning = true;
                    break; // Found it! Stop searching.
                }

            } while (Process32Next(hProcessSnap, &pe32)); // Get the next process
        }
        
        // Always close the handle to prevent memory leaks
        CloseHandle(hProcessSnap);
    }

    if (bIsAlreadyRunning)
    {
        UE_LOG(LogTemp, Warning, TEXT("App %s is already running globally. Skipping launch."), *TargetExeName);
        return true; // Return true indicating "it is open"
    }
#endif
    // --------------------------------------------------------------------------

    // 2. Standard safety check
    if (!FPaths::FileExists(AppPath))
    {
       UE_LOG(LogTemp, Warning, TEXT("Could not find application at path: %s"), *AppPath);
       return false;
    }

    // 3. Launch the App (since we didn't find it running above)
    FProcHandle ProcessHandle = FPlatformProcess::CreateProc(
       *AppPath,       
       *Arguments,     
       true,           
       false,          
       false,          
       nullptr,        
       0,              
       nullptr,        
       nullptr         
    );

    return ProcessHandle.IsValid();
}

bool UWindowBFLBPLibrary::CloseExternalApp(FString AppPath, FString AltAppName)
{
#if PLATFORM_WINDOWS
    
    // --------------------------------------------------------------------------
    // 1. PRIVILEGE ESCALATION (Fixes Access Denied issues)
    // --------------------------------------------------------------------------
    HANDLE hToken;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken))
    {
        TOKEN_PRIVILEGES tp;
        LUID luid;
        // Lookup privilege for Debug (allows killing other processes)
        if (LookupPrivilegeValue(nullptr, SE_DEBUG_NAME, &luid))
        {
            tp.PrivilegeCount = 1;
            tp.Privileges[0].Luid = luid;
            tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            // Note: Using 'false' and 'nullptr' to avoid macro conflicts
            AdjustTokenPrivileges(hToken, false, &tp, sizeof(TOKEN_PRIVILEGES), nullptr, nullptr);
        }
        CloseHandle(hToken);
    }

    // --------------------------------------------------------------------------
    // 2. PREPARE TARGETS
    // --------------------------------------------------------------------------
    AppPath = AppPath.TrimStartAndEnd();
    AltAppName = AltAppName.TrimStartAndEnd();

    FString TargetExeName = FPaths::GetCleanFilename(AppPath); // e.g. "MyProject.exe"
    FString BaseName = FPaths::GetBaseFilename(TargetExeName); // e.g. "MyProject"

    UE_LOG(LogTemp, Warning, TEXT("[DEBUG_CLOSE] Scanning for BaseName: %s OR 'UnrealGame'"), *BaseName);

    bool bClosedAnyProcess = false;
    HANDLE hProcessSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    
    if (hProcessSnap == INVALID_HANDLE_VALUE) return false;

    PROCESSENTRY32 pe32;
    pe32.dwSize = sizeof(PROCESSENTRY32);

    if (Process32First(hProcessSnap, &pe32))
    {
       do
       {
          FString ProcessName = FString(pe32.szExeFile);
          DWORD ProcessID = pe32.th32ProcessID;

          // Don't kill yourself!
          if (ProcessID == GetCurrentProcessId()) continue;

          // -------------------------------------------------------------
          // MATCHING LOGIC
          // -------------------------------------------------------------
          
          // 1. Exact match (Launcher) -> "MyProject.exe"
          bool bMatchExact = ProcessName.Equals(TargetExeName, ESearchCase::IgnoreCase);

          // 2. Fuzzy Project Match (Game) -> "MyProject-Win64-Shipping.exe"
          bool bMatchFuzzyProject = (BaseName.Len() > 3) && ProcessName.Contains(BaseName);

          // 3. Generic Unreal Match (The Fix for your Screenshot) -> "UnrealGame-Win64..."
          bool bMatchUnreal = ProcessName.Contains(TEXT("UnrealGame"));

          // 4. Manual Override
          bool bMatchAlt = !AltAppName.IsEmpty() && ProcessName.Equals(AltAppName, ESearchCase::IgnoreCase);

          // -------------------------------------------------------------
          // EXECUTION
          // -------------------------------------------------------------
          if (bMatchExact || bMatchFuzzyProject || bMatchUnreal || bMatchAlt)
          {
             UE_LOG(LogTemp, Warning, TEXT("[DEBUG_CLOSE] FOUND MATCH: %s. Terminating..."), *ProcessName);

             HANDLE hProcess = OpenProcess(PROCESS_TERMINATE, false, ProcessID);
             if (hProcess)
             {
                if(TerminateProcess(hProcess, 0))
                {
                    UE_LOG(LogTemp, Warning, TEXT("[DEBUG_CLOSE] SUCCESS: Killed %s"), *ProcessName);
                    bClosedAnyProcess = true;
                }
                else
                {
                    UE_LOG(LogTemp, Error, TEXT("[DEBUG_CLOSE] FAILED to terminate %s. Error: %d"), *ProcessName, GetLastError());
                }
                CloseHandle(hProcess);
             }
             else
             {
                 UE_LOG(LogTemp, Error, TEXT("[DEBUG_CLOSE] FAILED to OpenProcess %s (Access Denied?). Error: %d"), *ProcessName, GetLastError());
             }
          }

       } while (Process32Next(hProcessSnap, &pe32));
    }

    CloseHandle(hProcessSnap);
    return bClosedAnyProcess;

#else
    return false;
#endif
}

FString UWindowBFLBPLibrary::LoadFileToString(FString filename)
{
    FString directory = FPaths::ProjectSavedDir();
    FString result;
    IPlatformFile& file = FPlatformFileManager::Get().GetPlatformFile();

    if (file.CreateDirectory(*directory))
    {
        FString myfile = directory + "/" + filename;
        FFileHelper::LoadFileToString(result, *myfile);
    }
    return result;
}

TArray<FString> UWindowBFLBPLibrary::LoadFileToStringArray(FString filename)
{
    FString directory = FPaths::ProjectSavedDir();
    TArray<FString> result;
    IPlatformFile& file = FPlatformFileManager::Get().GetPlatformFile();

    if (file.CreateDirectory(*directory))
    {
        FString myfile = directory + "/" + filename;
        FFileHelper::LoadFileToStringArray(result, *myfile);
    }
    return result;
}

bool UWindowBFLBPLibrary::IsAppRunning(FString AppPathOrName)
{
#if PLATFORM_WINDOWS

    // Clean input (in case it came from file/save data)
    AppPathOrName = AppPathOrName.TrimStartAndEnd();
    AppPathOrName.ReplaceInline(TEXT("\r"), TEXT(""));
    AppPathOrName.ReplaceInline(TEXT("\n"), TEXT(""));

    // Extract just the exe name if full path was provided
    FString TargetExeName = FPaths::GetCleanFilename(AppPathOrName);
    FString BaseName = FPaths::GetBaseFilename(TargetExeName);

    bool bIsRunning = false;

    HANDLE hProcessSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hProcessSnap == INVALID_HANDLE_VALUE)
    {
        return false;
    }

    PROCESSENTRY32 pe32;
    pe32.dwSize = sizeof(PROCESSENTRY32);

    if (Process32First(hProcessSnap, &pe32))
    {
        do
        {
            FString ProcessName = FString(pe32.szExeFile);

            // 1. Exact match (Notepad.exe)
            bool bMatchExact = ProcessName.Equals(TargetExeName, ESearchCase::IgnoreCase);

            // 2. Fuzzy match for packaged Unreal games (MyProject-Win64-Shipping.exe)
            bool bMatchFuzzyProject = (BaseName.Len() > 3) && ProcessName.Contains(BaseName);

            // 3. Generic Unreal packaged name fallback
            bool bMatchUnreal = ProcessName.Contains(TEXT("UnrealGame"));

            if (bMatchExact || bMatchFuzzyProject || bMatchUnreal)
            {
                bIsRunning = true;
                break;
            }

        } while (Process32Next(hProcessSnap, &pe32));
    }

    CloseHandle(hProcessSnap);
    return bIsRunning;

#else
    // Not supported on other platforms yet
    return false;
#endif
}

bool UWindowBFLBPLibrary::IsInternetAvailable()
{
    ISocketSubsystem* SocketSubsystem = ISocketSubsystem::Get();
    if (!SocketSubsystem)
    {
        return false;
    }

    TSharedRef<FInternetAddr> InternetAddr = SocketSubsystem->CreateInternetAddr();
    bool bIsValid = false;

    InternetAddr->SetIp(TEXT("8.8.8.8"), bIsValid);
    InternetAddr->SetPort(53);

    if (!bIsValid)
    {
        return false;
    }

    FSocket* Socket = SocketSubsystem->CreateSocket(NAME_Stream, TEXT("InternetCheck"), false);
    if (!Socket)
    {
        return false;
    }

    bool bConnected = Socket->Connect(*InternetAddr);
    Socket->Close();
    SocketSubsystem->DestroySocket(Socket);

    return bConnected;
}

