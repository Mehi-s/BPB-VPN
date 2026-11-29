package main

// processInfo is one running process, as the per-app page lists it.
type processInfo struct {
	Name   string `json:"name"`
	Path   string `json:"path"`
	System bool   `json:"system"`
}
