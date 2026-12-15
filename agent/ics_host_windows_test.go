//go:build windows

package agent

import "testing"

// PowerShell emits PascalCase property names (ProcessId, LocalPort, ...). A
// snake_case json tag silently zeroes every field, which once made the resolver
// and the guarded process tools see empty inventories. Keep the field tags in
// sync with the actual PowerShell output.
func TestHostJSONFieldTags(t *testing.T) {
	var procs []hostProcess
	if err := psArray([]byte(`[{"ProcessId":123,"Name":"icslabd.exe","ExecutablePath":"C:\\ICSLab\\icslabd.exe","CommandLine":"--console","ParentProcessId":4}]`), &procs); err != nil {
		t.Fatal(err)
	}
	if len(procs) != 1 || procs[0].ProcessID != 123 || procs[0].Name != "icslabd.exe" || procs[0].ExecutablePath == "" {
		t.Fatalf("process decode: %+v", procs)
	}

	var listeners []hostListener
	if err := psArray([]byte(`[{"Proto":"tcp","LocalAddress":"127.0.0.1","LocalPort":9555,"OwningProcess":123}]`), &listeners); err != nil {
		t.Fatal(err)
	}
	if len(listeners) != 1 || listeners[0].LocalPort != 9555 || listeners[0].OwningProcess != 123 || listeners[0].Proto != "tcp" {
		t.Fatalf("listener decode: %+v", listeners)
	}

	var services []hostService
	if err := psArray([]byte(`[{"Name":"ICSLab","DisplayName":"ICSLab Simulator","State":"Running","PathName":"C:\\ICSLab\\icslabd.exe --service","StartName":"LocalSystem","ProcessId":123}]`), &services); err != nil {
		t.Fatal(err)
	}
	if len(services) != 1 || services[0].Name != "ICSLab" || services[0].PathName == "" || services[0].ProcessID != 123 {
		t.Fatalf("service decode: %+v", services)
	}

	var software []hostSoftware
	if err := psArray([]byte(`[{"DisplayName":"ICSLab","DisplayVersion":"1.0","Publisher":"lab","InstallLocation":"C:\\ICSLab"}]`), &software); err != nil {
		t.Fatal(err)
	}
	if len(software) != 1 || software[0].DisplayName != "ICSLab" || software[0].InstallLocation == "" {
		t.Fatalf("software decode: %+v", software)
	}
}
