// Package autologin reports whether a display manager is configured to log a
// user in without a password prompt.
//
// This matters because that login runs the PAM account stack automatically at
// boot, with no human to retry it. If the account is managed and the current
// time is outside its schedule, pam_parentalcontrol refuses the login, and the
// display manager is left without a session — which looks like a broken boot
// rather than a policy decision.
package autologin

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Config describes a configured automatic login.
type Config struct {
	// User is the account the display manager logs in.
	User string
	// Kind is the display manager family: gdm, lightdm, sddm, lxdm or mdm.
	Kind string
	// Source is the file the setting came from.
	Source string
}

func (c Config) String() string {
	return c.User + " (" + c.Kind + ": " + c.Source + ")"
}

// Source is one configuration file (or drop-in directory) to inspect.
type Source struct {
	Path string
	Kind string
}

// defaultSources covers the display managers seen on Debian/Ubuntu/Zorin and
// their usual drop-in directories. Directories are read in name order, so a
// drop-in overrides the file it belongs to.
var defaultSources = []Source{
	{"/etc/gdm3/custom.conf", "gdm"},
	{"/etc/gdm/custom.conf", "gdm"},
	{"/etc/lightdm/lightdm.conf", "lightdm"},
	{"/etc/lightdm/lightdm.conf.d", "lightdm"},
	{"/etc/sddm.conf", "sddm"},
	{"/etc/sddm.conf.d", "sddm"},
	{"/etc/lxdm/lxdm.conf", "lxdm"},
	{"/etc/mdm/mdm.conf", "mdm"},
}

// Detect inspects the display-manager configuration on this system.
func Detect() (Config, bool) {
	return detect(defaultSources)
}

func detect(sources []Source) (Config, bool) {
	order := make([]string, 0, len(sources))
	byKind := make(map[string][]Source, len(sources))
	for _, src := range sources {
		if _, seen := byKind[src.Kind]; !seen {
			order = append(order, src.Kind)
		}
		byKind[src.Kind] = append(byKind[src.Kind], src)
	}
	for _, kind := range order {
		values, origin := load(byKind[kind])
		if user, source, ok := extract(kind, values, origin); ok {
			return Config{User: user, Kind: kind, Source: source}, true
		}
	}
	return Config{}, false
}

// load merges every file of one display manager. Keys are lowercased so the
// same lookup works for GDM's CamelCase and the others' lowercase keys.
func load(sources []Source) (map[string]string, map[string]string) {
	values := map[string]string{}
	origin := map[string]string{}
	for _, src := range sources {
		for _, path := range expand(src.Path) {
			parseFile(path, values, origin)
		}
	}
	return values, origin
}

func expand(path string) []string {
	fi, err := os.Stat(path)
	if err != nil {
		return nil
	}
	if !fi.IsDir() {
		return []string{path}
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil
	}
	var out []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".conf") {
			continue
		}
		out = append(out, filepath.Join(path, entry.Name()))
	}
	sort.Strings(out)
	return out
}

func parseFile(path string, values, origin map[string]string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	section := ""
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:eq]))
		value := strings.TrimSpace(line[eq+1:])
		value = strings.Trim(value, `"'`)
		full := section + "/" + key
		values[full] = value
		origin[full] = path
	}
}

func extract(kind string, values, origin map[string]string) (string, string, bool) {
	switch kind {
	case "gdm", "mdm":
		if enabled(values, "daemon/automaticloginenable") {
			if user := strings.TrimSpace(values["daemon/automaticlogin"]); user != "" {
				return user, origin["daemon/automaticlogin"], true
			}
		}
		if enabled(values, "daemon/timedloginenable") {
			if user := strings.TrimSpace(values["daemon/timedlogin"]); user != "" {
				return user, origin["daemon/timedlogin"], true
			}
		}
	case "sddm":
		if user := strings.TrimSpace(values["autologin/user"]); user != "" {
			return user, origin["autologin/user"], true
		}
	case "lxdm":
		if user := strings.TrimSpace(values["base/autologin"]); user != "" {
			return user, origin["base/autologin"], true
		}
	case "lightdm":
		// The section name varies ([Seat:*], [SeatDefaults], [Seat:seat0]),
		// so look for the key in any seat section.
		for _, section := range []string{"seat:*", "seatdefaults", "seat:seat0"} {
			key := section + "/autologin-user"
			if user := strings.TrimSpace(values[key]); user != "" {
				return user, origin[key], true
			}
		}
	}
	return "", "", false
}

// enabled treats an explicitly false-like value as disabled and anything else
// (including a missing key, since some tools write only the user) as enabled.
func enabled(values map[string]string, key string) bool {
	value, ok := values[key]
	if !ok {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "false", "no", "0", "off", "disabled":
		return false
	}
	return true
}
