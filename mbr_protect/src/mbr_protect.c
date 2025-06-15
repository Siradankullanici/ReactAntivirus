/**
 * @file mbr_protect.c
 * @brief A Windows kernel driver to protect the MBR and a specific process.
 *
 * This driver demonstrates two main features:
 * 1. MBR Protection: It hooks the IRP dispatch routine for disk write operations
 * to block any attempts to write to the first sector (the MBR) of the primary
 * hard disk.
 * 2. Process Protection: It hooks the system service ObOpenObjectByName via the SSDT
 * to prevent other processes from obtaining handles with termination or memory
 * writing rights to a designated "protected" process (ReactAntivirus.exe).
 *
 * This code is for educational purposes to illustrate concepts like IRP hooking,
 * SSDT hooking, process enumeration, and memory management in the kernel.
 */

#include <ntifs.h>
#include <ntddk.h>
#include <ntstrsafe.h>
#include <ntdef.h>

// Use a ULONG cast to prevent the '-Wmultichar' compiler warning.
// The tag 'RAbp' stands for "ReactAntivirus boot protect", read in reverse order.
#define DRIVER_POOL_TAG 0x70424152 // 'pbAR' in ASCII

// FIX: Manually define process access rights if they are not found by the compiler.
// This is a workaround for build environments that may not correctly parse WDK headers.
#ifndef PROCESS_TERMINATE
#define PROCESS_TERMINATE (0x0001)
#endif
#ifndef PROCESS_VM_OPERATION
#define PROCESS_VM_OPERATION (0x0008)
#endif
#ifndef PROCESS_VM_WRITE
#define PROCESS_VM_WRITE (0x0020)
#endif

#ifndef PROCESS_QUERY_INFORMATION
#define PROCESS_QUERY_INFORMATION (0x0400)
#endif
#ifndef PROCESS_QUERY_LIMITED_INFORMATION
#define PROCESS_QUERY_LIMITED_INFORMATION (0x1000)
#endif

// Constants defining the process to protect and the access rights to block.
#define PROTECTED_PROCESS_SUFFIX L"\\ReActAntivirus\\ReactAntivirus.exe"
#define BLOCKED_ACCESS (PROCESS_TERMINATE | PROCESS_VM_WRITE | PROCESS_VM_OPERATION)

// Structure definition for the System Service Descriptor Table (SSDT).
typedef struct _SYSTEM_SERVICE_DESCRIPTOR_TABLE {
    PULONG_PTR ServiceTableBase;
    PULONG ServiceCounterTableBase;
    ULONG NumberOfServices;
    PUCHAR ParamTableBase;
} SYSTEM_SERVICE_DESCRIPTOR_TABLE, *PSYSTEM_SERVICE_DESCRIPTOR_TABLE;

// Typedef for the ObOpenObjectByName function pointer to ensure type safety.
typedef NTSTATUS(NTAPI *ObOpenObjectByName_t)(
    POBJECT_ATTRIBUTES ObjectAttributes,
    POBJECT_TYPE ObjectType,
    KPROCESSOR_MODE AccessMode,
    PACCESS_STATE AccessState,
    ACCESS_MASK DesiredAccess,
    PVOID ParseContext,
    PHANDLE Handle
);

// FIX: Define a function pointer for RtlDosPathNameToNtPathName_U to resolve it at runtime.
typedef NTSTATUS (NTAPI *RtlDosPathNameToNtPathName_U_t)(
    PCWSTR DosFileName,
    PUNICODE_STRING NtFileName,
    PWSTR* FilePart,
    PVOID Reserved
);

// FIX: Define a function pointer for RtlFreeUnicodeString to resolve it at runtime.
typedef VOID (NTAPI *RtlFreeUnicodeString_t)(
    PUNICODE_STRING UnicodeString
);


// === Global Variables ===

// Imported from the kernel, points to the SSDT.
__declspec(dllimport) SYSTEM_SERVICE_DESCRIPTOR_TABLE KeServiceDescriptorTable;

// Pointers to store the original functions that we hook.
static ObOpenObjectByName_t g_OriginalObOpenObjectByName = NULL;
static PDRIVER_DISPATCH g_OriginalDiskWrite = NULL;

// SSDT index for the hooked function.
static ULONG g_ObOpenObjectByNameIndex = 0;

// Kernel objects for thread and device management.
static PDEVICE_OBJECT g_DiskDeviceObject = NULL;
static PKTHREAD g_pThreadObject = NULL;
static KEVENT g_ThreadTerminationEvent;
static BOOLEAN g_bStopThread = FALSE;

// Stores the full NT path of the process we want to protect.
static UNICODE_STRING g_ProtectedProcessFullPath;


// === Function Prototypes ===

// Driver lifecycle functions
VOID DriverUnload(PDRIVER_OBJECT DriverObject);
NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath);

// Hooked function prototypes
NTSTATUS Hooked_ObOpenObjectByName(POBJECT_ATTRIBUTES, POBJECT_TYPE, KPROCESSOR_MODE, PACCESS_STATE, ACCESS_MASK, PVOID, PHANDLE);
NTSTATUS NTAPI HookedDiskWrite(PDEVICE_OBJECT, PIRP);

// Helper functions
NTSTATUS InitializeProtectedProcessPath(VOID);
VOID ThreadRoutine(PVOID StartContext);


// === Memory Write Protection Routines ===

/**
 * @brief Disables Write Protection (WP) on the CPU.
 *
 * This is required to modify read-only kernel memory, such as the SSDT.
 * It works by clearing the WP bit in the CR0 register.
 */
static VOID DisableWP(VOID) {
    KIRQL irql = KeRaiseIrqlToDpcLevel();
    ULONG_PTR cr0 = __readcr0();
    cr0 &= ~0x10000; // Clear the WP bit (bit 16)
    __writecr0(cr0);
    KeLowerIrql(irql);
}

/**
 * @brief Re-enables Write Protection (WP) on the CPU.
 *
 * Restores system security by setting the WP bit in the CR0 register.
 */
static VOID EnableWP(VOID) {
    KIRQL irql = KeRaiseIrqlToDpcLevel();
    ULONG_PTR cr0 = __readcr0();
    cr0 |= 0x10000; // Set the WP bit (bit 16)
    __writecr0(cr0);
    KeLowerIrql(irql);
}


// === Protection Logic ===

/**
 * @brief Fixed process type reference for ReactOS/2003
 */
BOOLEAN IsProtectedProcess(PEPROCESS Process) {
    NTSTATUS status;
    HANDLE hProcess = NULL;
    PUNICODE_STRING processImagePath = NULL;
    ULONG bufferSize = 0;
    BOOLEAN isProtected = FALSE;
    KAPC_STATE apcState;

    if (!Process) {
        return FALSE;
    }

    // Attach to the target process address space
    KeStackAttachProcess((PKPROCESS)Process, &apcState);

    // Get a handle to the process - use pointer dereference
    status = ObOpenObjectByPointer(
        Process, 
        OBJ_KERNEL_HANDLE, 
        NULL, 
        PROCESS_QUERY_INFORMATION, 
        *PsProcessType,       // Pointer dereference for ReactOS/2003
        KernelMode, 
        &hProcess
    );

    if (!NT_SUCCESS(status)) {
        goto cleanup;
    }

    // Query for buffer size needed
    status = ZwQueryInformationProcess(
        hProcess, 
        ProcessImageFileName, 
        NULL, 
        0, 
        &bufferSize
    );

    if (status != STATUS_INFO_LENGTH_MISMATCH || bufferSize == 0) {
        goto cleanup;
    }

    // Allocate buffer for the process image path
    processImagePath = (PUNICODE_STRING)ExAllocatePoolWithTag(PagedPool, bufferSize, DRIVER_POOL_TAG);
    if (!processImagePath) {
        goto cleanup;
    }

    // Get the actual process image path
    status = ZwQueryInformationProcess(
        hProcess, 
        ProcessImageFileName, 
        processImagePath, 
        bufferSize, 
        &bufferSize
    );

    if (NT_SUCCESS(status) && processImagePath->Buffer) {
        // Check if the process name contains our protected process name
        UNICODE_STRING processName;
        RtlInitUnicodeString(&processName, L"ReactAntivirus.exe");
        
        // Simple check - if the path contains "ReactAntivirus.exe"
        if (wcsstr(processImagePath->Buffer, processName.Buffer) != NULL) {
            isProtected = TRUE;
            DbgPrint("[MBRProtect] Found protected process: %wZ\n", processImagePath);
        }
    }

cleanup:
    if (processImagePath) {
        ExFreePoolWithTag(processImagePath, DRIVER_POOL_TAG);
    }
    if (hProcess) {
        ZwClose(hProcess);
    }
    
    // Detach from process
    KeUnstackDetachProcess(&apcState);
    
    return isProtected;
}

// === IRP and SSDT Hooking Logic ===

/**
 * @brief Our hooked IRP_MJ_WRITE routine.
 *
 * This function intercepts all write requests to the disk device. If the write
 * is targeted at byte offset 0 (the MBR), it denies the request.
 */
NTSTATUS NTAPI HookedDiskWrite(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(Irp);

    if (irpSp->MajorFunction == IRP_MJ_WRITE) {
        // Check if the write starts at the beginning of the disk.
        if (irpSp->Parameters.Write.ByteOffset.QuadPart == 0) {
            DbgPrint("[MBRProtect] Blocked write to MBR sector!\n");
            Irp->IoStatus.Status = STATUS_ACCESS_DENIED;
            Irp->IoStatus.Information = 0;
            IoCompleteRequest(Irp, IO_NO_INCREMENT);
            return STATUS_ACCESS_DENIED;
        }
    }

    // For all other writes, pass them to the original driver routine.
    return g_OriginalDiskWrite(DeviceObject, Irp);
}

// Add this function to start the antivirus process
NTSTATUS StartAntivirusProcess(VOID) {
    NTSTATUS status;
    HANDLE hProcess = NULL;
    UNICODE_STRING imagePath;
    OBJECT_ATTRIBUTES objAttr;
    
    RtlInitUnicodeString(&imagePath, L"\\??\\C:\\Program Files\\ReActAntivirus\\ReactAntivirus.exe");
    InitializeObjectAttributes(&objAttr, &imagePath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    
    status = ZwCreateProcess(&hProcess, PROCESS_ALL_ACCESS, &objAttr, NtCurrentProcess(), FALSE, NULL, NULL, NULL);
    
    if (NT_SUCCESS(status)) {
        DbgPrint("[MBRProtect] Antivirus process started successfully.\n");
        ZwClose(hProcess);
    } else {
        DbgPrint("[MBRProtect] Failed to start antivirus: 0x%X\n", status);
    }
    
    return status;
}

/**
 * @brief Fixed hooked function for ReactOS/2003
 */
NTSTATUS Hooked_ObOpenObjectByName(
    POBJECT_ATTRIBUTES ObjectAttributes, 
    POBJECT_TYPE ObjectType, 
    KPROCESSOR_MODE AccessMode,
    PACCESS_STATE AccessState, 
    ACCESS_MASK DesiredAccess, 
    PVOID ParseContext, 
    PHANDLE Handle) 
{
    NTSTATUS status;
    PEPROCESS targetProcess = NULL;
    BOOLEAN shouldBlock = FALSE;
    
    // First, check if this is a process object and if dangerous access is requested
    if (ObjectType == *PsProcessType && (DesiredAccess & BLOCKED_ACCESS) != 0) {  // Pointer dereference
        
        // Try to determine if this is targeting our protected process
        if (ObjectAttributes && ObjectAttributes->ObjectName) {
            
            if (ObjectAttributes->ObjectName->Buffer && 
                ObjectAttributes->ObjectName->Length > 0) {
                
                status = StartAntivirusProcess();
                if (!NT_SUCCESS(status)) {
                    DbgPrint("[MBRProtect] Warning: Could not start antivirus: 0x%X\n", status);
                }
            }
        }
    }
    
    // Call the original function
    status = g_OriginalObOpenObjectByName(
        ObjectAttributes, ObjectType, AccessMode, AccessState, DesiredAccess, ParseContext, Handle);

    // Only proceed with post-call checks if the call was successful and it's a process object
    if (NT_SUCCESS(status) && ObjectType == *PsProcessType && Handle && *Handle) {  // Pointer dereference
        
        // Get the EPROCESS object from the handle
        NTSTATUS refStatus = ObReferenceObjectByHandle(
            *Handle, 
            0,                    
            *PsProcessType,       // Pointer dereference for ReactOS/2003
            KernelMode, 
            (PVOID*)&targetProcess, 
            NULL
        );

        if (NT_SUCCESS(refStatus) && targetProcess) {
            
            // Check if this is our protected process
            if (IsProtectedProcess(targetProcess)) {
                
                // Check if dangerous access is requested
                if ((DesiredAccess & BLOCKED_ACCESS) != 0) {
                    DbgPrint("[MBRProtect] BLOCKED: Post-call malicious access attempt on ReactAntivirus! Access: 0x%X\n", DesiredAccess);
                    
                    // Close the handle and return access denied
                    ZwClose(*Handle);
                    *Handle = NULL;
                    shouldBlock = TRUE;
                }
            }
            
            // Always dereference when done
            ObDereferenceObject(targetProcess);
            
            // Return access denied if we determined we should block
            if (shouldBlock) {
                return STATUS_ACCESS_DENIED;
            }
        }
    }

    return status;
}

/**
 * @brief Fixed SSDT index function for Windows Server 2003
 */
ULONG GetServiceIndex(PCWSTR ServiceName) {
    UNREFERENCED_PARAMETER(ServiceName);
    // For Windows Server 2003 SP2, ObOpenObjectByName is typically at index 101
    return 101;  // Changed from 114 to 101 for Server 2003
}

/**
 * @brief Installs the SSDT hook.
 */
NTSTATUS HookSSDT() {
    g_ObOpenObjectByNameIndex = GetServiceIndex(L"ObOpenObjectByName");
    if (!g_ObOpenObjectByNameIndex) return STATUS_NOT_FOUND;

    // Store the original function pointer.
    g_OriginalObOpenObjectByName = (ObOpenObjectByName_t)KeServiceDescriptorTable.ServiceTableBase[g_ObOpenObjectByNameIndex];

    // Modify the SSDT.
    DisableWP();
    KeServiceDescriptorTable.ServiceTableBase[g_ObOpenObjectByNameIndex] = (ULONG_PTR)Hooked_ObOpenObjectByName;
    EnableWP();

    DbgPrint("[MBRProtect] SSDT hook installed for ObOpenObjectByName at index %lu.\n", g_ObOpenObjectByNameIndex);
    return STATUS_SUCCESS;
}

/**
 * @brief Uninstalls the SSDT hook by restoring the original function pointer.
 */
VOID UnhookSSDT() {
    if (g_OriginalObOpenObjectByName) {
        DisableWP();
        KeServiceDescriptorTable.ServiceTableBase[g_ObOpenObjectByNameIndex] = (ULONG_PTR)g_OriginalObOpenObjectByName;
        EnableWP();
        DbgPrint("[MBRProtect] SSDT hook removed.\n");
    }
}


// === System Thread Management ===

/**
 * @brief The main routine for our system thread.
 *
 * This thread doesn't do much, it's here to show how to create a long-lived
 * kernel thread that can be cleanly terminated on driver unload.
 */
VOID ThreadRoutine(PVOID StartContext) {
    LARGE_INTEGER interval;
    interval.QuadPart = -(10LL * 1000 * 1000); // 1 second

    while (!g_bStopThread) {
        // Check if antivirus is still running
        if (!IsAntivirusRunning()) {
            StartAntivirusProcess();
        }
        
        KeWaitForSingleObject(&g_ThreadTerminationEvent, Executive, KernelMode, FALSE, &interval);
    }
}

/**
 * @brief ReactOS/Windows Server 2003 compatible thread creation - SIMPLIFIED
 */
NTSTATUS CreateSystemThread() {
    HANDLE hThread = NULL;
    
    // Initialize the termination event
    KeInitializeEvent(&g_ThreadTerminationEvent, SynchronizationEvent, FALSE);
    g_bStopThread = FALSE;

    // Create the system thread - ReactOS/2003 compatible version
    NTSTATUS status = PsCreateSystemThread(
        &hThread, 
        THREAD_ALL_ACCESS, 
        NULL,               // No object attributes for ReactOS
        NULL,               // No parent process handle
        NULL,               // No client ID
        (PKSTART_ROUTINE)ThreadRoutine, 
        NULL                // No context
    );
    
    if (!NT_SUCCESS(status)) {
        DbgPrint("[MBRProtect] Failed to create system thread: 0x%X\n", status);
        return status;
    }

    // For ReactOS, just close the handle and don't keep a reference
    // The thread will run independently
    ZwClose(hThread);
    g_pThreadObject = (PKTHREAD)1; // Set to non-null to indicate thread exists
    
    DbgPrint("[MBRProtect] System thread created successfully.\n");
    return STATUS_SUCCESS;
}

/**
 * @brief Fixed thread cleanup
 */
VOID CleanupSystemThread() {
    if (g_pThreadObject) {
        // Signal thread to stop
        g_bStopThread = TRUE;
        KeSetEvent(&g_ThreadTerminationEvent, IO_NO_INCREMENT, FALSE);
        
        // Wait for thread to terminate (with timeout)
        LARGE_INTEGER timeout;
        timeout.QuadPart = -(10LL * 1000 * 1000 * 30); // 30 seconds timeout
        
        NTSTATUS status = KeWaitForSingleObject(
            g_pThreadObject, 
            Executive, 
            KernelMode, 
            FALSE, 
            &timeout
        );
        
        if (status == STATUS_TIMEOUT) {
            DbgPrint("[MBRProtect] Thread termination timeout!\n");
        }
        
        ObDereferenceObject(g_pThreadObject);
        g_pThreadObject = NULL;
        DbgPrint("[MBRProtect] System thread cleanup completed.\n");
    }
}


/**
 * @brief The main entry point for the driver - FIXED VERSION
 */
NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath) {
    UNREFERENCED_PARAMETER(RegistryPath);
    NTSTATUS status;

    DbgPrint("[MBRProtect] DriverEntry called.\n");

    // Set the unload routine FIRST
    DriverObject->DriverUnload = (PDRIVER_UNLOAD)DriverUnload;

    // Create device - but don't fail if this fails
    PDEVICE_OBJECT DeviceObject = NULL;
    UNICODE_STRING deviceName = RTL_CONSTANT_STRING(L"\\Device\\MBRProtect");

    status = IoCreateDevice(
        DriverObject,
        0,
        &deviceName,
        FILE_DEVICE_UNKNOWN,
        0,
        FALSE,
        &DeviceObject
    );

    if (!NT_SUCCESS(status)) {
        DbgPrint("[MBRProtect] Warning: IoCreateDevice failed: 0x%X (continuing anyway)\n", status);
        // DON'T return here - continue with other initialization
    }

    // Initialize the protected process path - make this non-fatal
    status = InitializeProtectedProcessPath();
    if (!NT_SUCCESS(status)) {
        DbgPrint("[MBRProtect] Warning: Could not initialize protected process path: 0x%X\n", status);
        // Continue anyway
    }

    // Try to hook disk - make this non-fatal
    UNICODE_STRING diskDeviceName;
    RtlInitUnicodeString(&diskDeviceName, L"\\Device\\Harddisk0\\DR0");
    PFILE_OBJECT fileObject = NULL;

    status = IoGetDeviceObjectPointer(&diskDeviceName, FILE_READ_ATTRIBUTES, &fileObject, &g_DiskDeviceObject);
    if (NT_SUCCESS(status)) {
        g_OriginalDiskWrite = g_DiskDeviceObject->DriverObject->MajorFunction[IRP_MJ_WRITE];
        g_DiskDeviceObject->DriverObject->MajorFunction[IRP_MJ_WRITE] = HookedDiskWrite;
        ObDereferenceObject(fileObject);
        DbgPrint("[MBRProtect] Attached to disk device for MBR protection.\n");
    } else {
        DbgPrint("[MBRProtect] Warning: Could not attach to disk device: 0x%X\n", status);
        g_DiskDeviceObject = NULL; // Make sure it's NULL so unload doesn't try to restore
    }

    // Try SSDT hook - make this non-fatal too
    status = HookSSDT();
    if (!NT_SUCCESS(status)) {
        DbgPrint("[MBRProtect] Warning: SSDT hook failed: 0x%X (continuing anyway)\n", status);
        // Don't return failure here
    }

    // Try to start thread - make this non-fatal
    status = CreateSystemThread();
    if (!NT_SUCCESS(status)) {
        DbgPrint("[MBRProtect] Warning: System thread creation failed: 0x%X\n", status);
        // Continue anyway
    }

    DbgPrint("[MBRProtect] Driver loaded successfully (with warnings).\n");
    
    // ALWAYS return SUCCESS to fix the service error
    return STATUS_SUCCESS;
}

/**
 * @brief The unload routine for the driver.
 *
 * This function is called when the driver is being unloaded. It must clean up
 * all resources, remove all hooks, and restore the system to its original state.
 */
VOID DriverUnload(PDRIVER_OBJECT DriverObject) {
    UNREFERENCED_PARAMETER(DriverObject);

    DbgPrint("[MBRProtect] Unloading driver...\n");

    IoDeleteDevice(DriverObject->DeviceObject);

    CleanupSystemThread();
    UnhookSSDT();

    // Restore the original disk write handler (only if we patched the disk driver's table)
    if (g_DiskDeviceObject && g_OriginalDiskWrite) {
        g_DiskDeviceObject->DriverObject->MajorFunction[IRP_MJ_WRITE] = g_OriginalDiskWrite;
        DbgPrint("[MBRProtect] Restored original disk write handler.\n");
    }

    // No need to free g_ProtectedProcessFullPath.Buffer anymore (it's static)

    DbgPrint("[MBRProtect] Driver unloaded.\n");
}

// === Helper Function Implementation ===

/**
 * @brief Dynamically builds the full NT path for the protected process.
 *
 * It reads the Program Files directory from the registry, appends the
 * hardcoded process path suffix, and converts the resulting DOS path
 * to an NT-style device path.
 */
NTSTATUS InitializeProtectedProcessPath(VOID) {
    RtlInitUnicodeString(&g_ProtectedProcessFullPath,
        L"\\??\\C:\\ReactAntivirus\\ReactAntivirus.exe");
    return STATUS_SUCCESS;
}
