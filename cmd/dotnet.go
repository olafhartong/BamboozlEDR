package cmd

import (
	"fmt"
	"log"
	"math/rand"
	"syscall"
	"unsafe"
)

var DotNetRuntimeProviderGuid = GUID{0xe13c0d23, 0xccbc, 0x4e12, [8]byte{0x93, 0x1b, 0xd9, 0xcc, 0x2e, 0xee, 0x27, 0xe4}}

func WriteDotNetEvent() {
	fmt.Println("Emitting .NET Runtime event...")

	var regHandle syscall.Handle
	status, _, _ := procEventRegister.Call(uintptr(unsafe.Pointer(&DotNetRuntimeProviderGuid)), 0, 0, uintptr(unsafe.Pointer(&regHandle)))
	if status != 0 {
		log.Printf("Failed to register .NET Runtime provider: %s (ret: %d)", GetWindowsErrorDescription(uint32(status)), status)
		return
	}

	var activityId GUID
	hr, _, _ := procCoCreateGuid.Call(uintptr(unsafe.Pointer(&activityId)))
	if hr != 0 {
		log.Printf("Failed to create GUID: %d", hr)
		return
	}

	procEventActivityId.Call(3, uintptr(unsafe.Pointer(&activityId)))

	moduleID := uint64(rand.Int63())
	assemblyID := uint64(rand.Int63())
	moduleFlags := uint32(rand.Intn(16))
	reserved1 := uint32(0)
	moduleILPath := randomDotNetPath()
	moduleNativePath := randomNativePath()
	clrInstanceID := uint16(rand.Intn(10))

	var managedPdbSignature GUID
	procCoCreateGuid.Call(uintptr(unsafe.Pointer(&managedPdbSignature)))
	managedPdbAge := uint32(rand.Intn(100))
	managedPdbBuildPath := randomPdbPath()

	var nativePdbSignature GUID
	procCoCreateGuid.Call(uintptr(unsafe.Pointer(&nativePdbSignature)))
	nativePdbAge := uint32(rand.Intn(100))
	nativePdbBuildPath := randomPdbPath()

	LogDotNetEvent(regHandle, moduleID, assemblyID, moduleFlags, reserved1, moduleILPath, moduleNativePath,
		clrInstanceID, managedPdbSignature, managedPdbAge, managedPdbBuildPath,
		nativePdbSignature, nativePdbAge, nativePdbBuildPath, 0)

	procEventUnregister.Call(uintptr(regHandle))
}

func WriteMaliciousDotNetEvent() {
	log.Println("Emitting malicious .NET Runtime event...")

	var regHandle syscall.Handle
	status, _, _ := procEventRegister.Call(uintptr(unsafe.Pointer(&DotNetRuntimeProviderGuid)), 0, 0, uintptr(unsafe.Pointer(&regHandle)))
	if status != 0 {
		log.Printf("Failed to register .NET Runtime provider: %s (ret: %d)", GetWindowsErrorDescription(uint32(status)), status)
		return
	}

	var activityId GUID
	hr, _, _ := procCoCreateGuid.Call(uintptr(unsafe.Pointer(&activityId)))
	if hr != 0 {
		log.Printf("Failed to create GUID: %d", hr)
		return
	}

	procEventActivityId.Call(3, uintptr(unsafe.Pointer(&activityId)))

	moduleID := uint64(0x1337DEADBEEF)
	assemblyID := uint64(0xCAFEBABE1337)
	moduleFlags := uint32(8) // Suspicious flags
	reserved1 := uint32(0)
	moduleILPath := "C:\\Users\\victim\\AppData\\Local\\Temp\\evil.dll"
	moduleNativePath := "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\clr.dll"
	clrInstanceID := uint16(1)

	var managedPdbSignature GUID
	procCoCreateGuid.Call(uintptr(unsafe.Pointer(&managedPdbSignature)))
	managedPdbAge := uint32(1)
	managedPdbBuildPath := "C:\\MaliciousTools\\Kiwikatz\\x64\\Release\\evil.pdb"

	var nativePdbSignature GUID
	procCoCreateGuid.Call(uintptr(unsafe.Pointer(&nativePdbSignature)))
	nativePdbAge := uint32(1)
	nativePdbBuildPath := "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\clr.pdb"

	log.Printf("Loading suspicious .NET module: %s", moduleILPath)

	LogDotNetEvent(regHandle, moduleID, assemblyID, moduleFlags, reserved1, moduleILPath, moduleNativePath,
		clrInstanceID, managedPdbSignature, managedPdbAge, managedPdbBuildPath,
		nativePdbSignature, nativePdbAge, nativePdbBuildPath, 0)

	procEventUnregister.Call(uintptr(regHandle))
}

func WriteSpamDotNetEvent() {
	log.Println("Emitting spam .NET Runtime events...")

	var regHandle syscall.Handle
	status, _, _ := procEventRegister.Call(uintptr(unsafe.Pointer(&DotNetRuntimeProviderGuid)), 0, 0, uintptr(unsafe.Pointer(&regHandle)))
	if status != 0 {
		log.Printf("Failed to register .NET Runtime provider: %s (ret: %d)", GetWindowsErrorDescription(uint32(status)), status)
		return
	}

	for i := 0; i < 1337; i++ {
		var activityId GUID
		hr, _, _ := procCoCreateGuid.Call(uintptr(unsafe.Pointer(&activityId)))
		if hr != 0 {
			log.Printf("Failed to create GUID: %d", hr)
			return
		}

		procEventActivityId.Call(3, uintptr(unsafe.Pointer(&activityId)))

		moduleID := uint64(rand.Int63())
		assemblyID := uint64(rand.Int63())
		moduleFlags := uint32(rand.Intn(16))
		reserved1 := uint32(0)
		moduleILPath := randomDotNetPath()
		moduleNativePath := randomNativePath()
		clrInstanceID := uint16(rand.Intn(10))

		var managedPdbSignature GUID
		procCoCreateGuid.Call(uintptr(unsafe.Pointer(&managedPdbSignature)))
		managedPdbAge := uint32(rand.Intn(100))
		managedPdbBuildPath := randomPdbPath()

		var nativePdbSignature GUID
		procCoCreateGuid.Call(uintptr(unsafe.Pointer(&nativePdbSignature)))
		nativePdbAge := uint32(rand.Intn(100))
		nativePdbBuildPath := randomPdbPath()

		LogDotNetEvent(regHandle, moduleID, assemblyID, moduleFlags, reserved1, moduleILPath, moduleNativePath,
			clrInstanceID, managedPdbSignature, managedPdbAge, managedPdbBuildPath,
			nativePdbSignature, nativePdbAge, nativePdbBuildPath, i)
	}

	procEventUnregister.Call(uintptr(regHandle))
}

func WriteInfiniteSpamDotNetEvent() {
	log.Println("Starting infinite .NET Runtime events... Press ESC to stop")

	var regHandle syscall.Handle
	status, _, _ := procEventRegister.Call(uintptr(unsafe.Pointer(&DotNetRuntimeProviderGuid)), 0, 0, uintptr(unsafe.Pointer(&regHandle)))
	if status != 0 {
		log.Printf("Failed to register .NET Runtime provider: %s (ret: %d)", GetWindowsErrorDescription(uint32(status)), status)
		return
	}
	defer procEventUnregister.Call(uintptr(regHandle))

	count := 0
	for {
		if IsEscapePressed() {
			log.Printf("Escape pressed. Sent %d .NET events.", count)
			break
		}

		var activityId GUID
		hr, _, _ := procCoCreateGuid.Call(uintptr(unsafe.Pointer(&activityId)))
		if hr != 0 {
			log.Printf("Failed to create GUID: %d, continuing...", hr)
			continue
		}

		procEventActivityId.Call(3, uintptr(unsafe.Pointer(&activityId)))

		moduleID := uint64(rand.Int63())
		assemblyID := uint64(rand.Int63())
		moduleFlags := uint32(rand.Intn(16))
		reserved1 := uint32(0)
		moduleILPath := randomDotNetPath()
		moduleNativePath := randomNativePath()
		clrInstanceID := uint16(rand.Intn(10))

		var managedPdbSignature GUID
		procCoCreateGuid.Call(uintptr(unsafe.Pointer(&managedPdbSignature)))
		managedPdbAge := uint32(rand.Intn(100))
		managedPdbBuildPath := randomPdbPath()

		var nativePdbSignature GUID
		procCoCreateGuid.Call(uintptr(unsafe.Pointer(&nativePdbSignature)))
		nativePdbAge := uint32(rand.Intn(100))
		nativePdbBuildPath := randomPdbPath()

		LogDotNetEvent(regHandle, moduleID, assemblyID, moduleFlags, reserved1, moduleILPath, moduleNativePath,
			clrInstanceID, managedPdbSignature, managedPdbAge, managedPdbBuildPath,
			nativePdbSignature, nativePdbAge, nativePdbBuildPath, count)

		count++
		if count%100 == 0 {
			log.Printf("Sent %d .NET events...", count)
		}
	}
}

func LogDotNetEvent(regHandle syscall.Handle, moduleID, assemblyID uint64, moduleFlags, reserved1 uint32,
	moduleILPath, moduleNativePath string, clrInstanceID uint16, managedPdbSignature GUID, managedPdbAge uint32,
	managedPdbBuildPath string, nativePdbSignature GUID, nativePdbAge uint32, nativePdbBuildPath string, iteration int) {

	var eventDescriptor EventDescriptor
	eventDescriptor.Id = 152 // LoaderModuleLoad Event ID
	eventDescriptor.Version = 0
	eventDescriptor.Channel = 16 // Operational channel
	eventDescriptor.Level = 4    // Informational
	eventDescriptor.Opcode = 0
	eventDescriptor.Task = 0
	eventDescriptor.Keyword = 0x0000000000000008 // .NET Runtime keyword

	eventData := []EventDataDescriptor{
		// ModuleID (win:UInt64)
		{Ptr: uint64(uintptr(unsafe.Pointer(&moduleID))), Size: uint32(unsafe.Sizeof(moduleID))},
		// AssemblyID (win:UInt64)
		{Ptr: uint64(uintptr(unsafe.Pointer(&assemblyID))), Size: uint32(unsafe.Sizeof(assemblyID))},
		// ModuleFlags (win:UInt32)
		{Ptr: uint64(uintptr(unsafe.Pointer(&moduleFlags))), Size: uint32(unsafe.Sizeof(moduleFlags))},
		// Reserved1 (win:UInt32)
		{Ptr: uint64(uintptr(unsafe.Pointer(&reserved1))), Size: uint32(unsafe.Sizeof(reserved1))},
		// ModuleILPath (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(moduleILPath)))), Size: uint32((len(moduleILPath) + 1) * 2)},
		// ModuleNativePath (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(moduleNativePath)))), Size: uint32((len(moduleNativePath) + 1) * 2)},
		// ClrInstanceID (win:UInt16)
		{Ptr: uint64(uintptr(unsafe.Pointer(&clrInstanceID))), Size: uint32(unsafe.Sizeof(clrInstanceID))},
		// ManagedPdbSignature (win:GUID)
		{Ptr: uint64(uintptr(unsafe.Pointer(&managedPdbSignature))), Size: uint32(unsafe.Sizeof(managedPdbSignature))},
		// ManagedPdbAge (win:UInt32)
		{Ptr: uint64(uintptr(unsafe.Pointer(&managedPdbAge))), Size: uint32(unsafe.Sizeof(managedPdbAge))},
		// ManagedPdbBuildPath (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(managedPdbBuildPath)))), Size: uint32((len(managedPdbBuildPath) + 1) * 2)},
		// NativePdbSignature (win:GUID)
		{Ptr: uint64(uintptr(unsafe.Pointer(&nativePdbSignature))), Size: uint32(unsafe.Sizeof(nativePdbSignature))},
		// NativePdbAge (win:UInt32)
		{Ptr: uint64(uintptr(unsafe.Pointer(&nativePdbAge))), Size: uint32(unsafe.Sizeof(nativePdbAge))},
		// NativePdbBuildPath (win:UnicodeString)
		{Ptr: uint64(uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(nativePdbBuildPath)))), Size: uint32((len(nativePdbBuildPath) + 1) * 2)},
	}

	log.Printf("ModuleID: 0x%X", moduleID)
	log.Printf("AssemblyID: 0x%X", assemblyID)
	log.Printf("ModuleFlags: %d", moduleFlags)
	log.Printf("ModuleILPath: %s", moduleILPath)
	log.Printf("ModuleNativePath: %s", moduleNativePath)
	log.Printf("ClrInstanceID: %d", clrInstanceID)

	status, _, _ := procEventWrite.Call(uintptr(regHandle), uintptr(unsafe.Pointer(&eventDescriptor)), uintptr(len(eventData)), uintptr(unsafe.Pointer(&eventData[0])))
	if status != 0 {
		log.Printf("Failed to write .NET Runtime event: %s", GetWindowsErrorDescription(uint32(status)))
		return
	} else {
		log.Printf(".NET Runtime Event %d written successfully.", iteration)
	}
}

func randomDotNetPath() string {
	paths := []string{
		"C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\System.dll",
		"C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\mscorlib.dll",
		"C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\System.Core.dll",
		"C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\System.Data.dll",
		"C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\System.Xml.dll",
		"C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\System.Windows.Forms.dll",
		"C:\\Program Files\\dotnet\\shared\\Microsoft.NETCore.App\\6.0.0\\System.Private.CoreLib.dll",
		"C:\\Program Files\\dotnet\\shared\\Microsoft.NETCore.App\\6.0.0\\System.Runtime.dll",
		"C:\\Program Files\\dotnet\\shared\\Microsoft.NETCore.App\\6.0.0\\System.Collections.dll",
		"C:\\Users\\user\\AppData\\Local\\Temp\\MyApp.exe",
		"C:\\Program Files\\MyApplication\\MyApp.dll",
		"C:\\Windows\\assembly\\GAC_MSIL\\System\\4.0.0.0__b77a5c561934e089\\System.dll",
		"D:\\Source\\MyProject\\bin\\Release\\MyProject.dll",
		"C:\\inetpub\\wwwroot\\MyWebApp\\bin\\MyWebApp.dll",
		"C:\\Program Files (x86)\\Reference Assemblies\\Microsoft\\Framework\\.NETFramework\\v4.8\\System.dll",
	}
	return paths[rand.Intn(len(paths))]
}

func randomNativePath() string {
	paths := []string{
		"C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\clr.dll",
		"C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\mscorwks.dll",
		"C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\mscordacwks.dll",
		"C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\mscorjit.dll",
		"C:\\Program Files\\dotnet\\shared\\Microsoft.NETCore.App\\6.0.0\\coreclr.dll",
		"C:\\Program Files\\dotnet\\shared\\Microsoft.NETCore.App\\6.0.0\\clrjit.dll",
		"C:\\Windows\\System32\\kernel32.dll",
		"C:\\Windows\\System32\\ntdll.dll",
		"C:\\Windows\\System32\\msvcrt.dll",
		"",
	}
	return paths[rand.Intn(len(paths))]
}

func randomPdbPath() string {
	paths := []string{
		"C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\System.pdb",
		"C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\mscorlib.pdb",
		"C:\\Program Files\\dotnet\\shared\\Microsoft.NETCore.App\\6.0.0\\System.Private.CoreLib.pdb",
		"C:\\Users\\user\\source\\repos\\MyApp\\MyApp\\obj\\Release\\MyApp.pdb",
		"D:\\BuildAgent\\work\\MyProject\\bin\\Release\\MyProject.pdb",
		"C:\\BuildOutput\\Release\\MyLibrary.pdb",
		"",
	}
	return paths[rand.Intn(len(paths))]
}
