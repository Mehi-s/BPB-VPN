//go:build windows

package main

import (
	"sort"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// listProcesses returns the running processes, one entry per executable name,
// sorted for the picker. Paths need PROCESS_QUERY_LIMITED_INFORMATION, so
// protected system processes come back without one.
func listProcesses() ([]processInfo, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)

	entry := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	seen := make(map[string]struct{})
	out := make([]processInfo, 0, 128)
	for err = windows.Process32First(snap, &entry); err == nil; err = windows.Process32Next(snap, &entry) {
		name := windows.UTF16ToString(entry.ExeFile[:])
		if name == "" {
			continue
		}
		key := strings.ToLower(name)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		path := processImagePath(entry.ProcessID)
		out = append(out, processInfo{Name: name, Path: path, System: isSystemImage(path)})
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out, nil
}

func processImagePath(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_PATH)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:size])
}

func isSystemImage(path string) bool {
	if path == "" {
		return false
	}
	lower := strings.ToLower(path)
	return strings.HasPrefix(lower, `c:\windows\`) ||
		strings.Contains(lower, `\windows\system32\`) ||
		strings.Contains(lower, `\windows\syswow64\`)
}
