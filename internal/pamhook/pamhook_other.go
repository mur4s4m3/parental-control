//go:build !linux

package pamhook

// DefaultDir is empty: non-Linux platforms have no PAM configuration to scan.
const DefaultDir = ""
