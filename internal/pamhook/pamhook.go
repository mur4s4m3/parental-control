// Package pamhook reports whether the PAM account check that calls
// pam_parentalcontrol.so is reachable from the PAM services on this system.
//
// pcd uses it at startup (and through `pcd -check-pam`) to explain why an
// off-hours login might be allowed: the fragment exists as soon as the package
// is installed, but a login is only denied when a service the session manager
// actually uses includes it. Autologin services (gdm-autologin,
// lightdm-autologin, sddm-autologin) do not include /etc/pam.d/common-account,
// so they bypass the check unless they are wired separately.
package pamhook

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// fragmentName is the file installed by the package. It references the module
// itself; it is excluded from the list of services because owning the fragment
// does not mean any login goes through it.
const fragmentName = "parental-control"

// autologinServices are the PAM services used by display managers when they log
// a user in without a password prompt.
var autologinServices = []string{
	"gdm-autologin",
	"lightdm-autologin",
	"sddm-autologin",
	"lxdm-autologin",
	"mdm-autologin",
}

// Report is the result of scanning a PAM configuration directory.
type Report struct {
	// Dir is the scanned directory.
	Dir string
	// Services lists the PAM service names whose account stack reaches
	// pam_parentalcontrol.so, either directly or through @include.
	Services []string
	// Autologin lists autologin service files that exist but do not reach the
	// module. Logins through these services are not denied.
	Autologin []string
	// CommonAccountStale is set when /etc/pam.d/common-account exists but does
	// not reach the module. Debian, Ubuntu and Zorin include that file from
	// almost every login service, so a stale copy means a manual
	// "@include parental-control" line was lost, typically because
	// pam-auth-update regenerated the file.
	CommonAccountStale bool
	// Err is set when Dir could not be read. A missing directory is not an
	// error on platforms without PAM.
	Err error
}

// Active reports whether at least one non-fragment service reaches the module.
func (r Report) Active() bool { return len(r.Services) > 0 }

type parsedFile struct {
	direct   bool
	includes []string
}

// Scan reads every file in dir and resolves @include chains.
func Scan(dir string) Report {
	report := Report{Dir: dir}
	if dir == "" {
		report.Err = fmt.Errorf("pamhook: no PAM configuration directory on this platform")
		return report
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		report.Err = err
		return report
	}

	files := make(map[string]parsedFile, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || ignoreFile(entry.Name()) {
			continue
		}
		parsed, err := parseFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			continue
		}
		files[entry.Name()] = parsed
	}

	memo := make(map[string]bool, len(files))
	for name := range files {
		if name == fragmentName {
			continue
		}
		if reaches(files, name, memo, nil) {
			report.Services = append(report.Services, name)
		}
	}
	sort.Strings(report.Services)

	if _, ok := files["common-account"]; ok && !reaches(files, "common-account", memo, nil) {
		report.CommonAccountStale = true
	}

	for _, name := range autologinServices {
		if _, ok := files[name]; ok && !reaches(files, name, memo, nil) {
			report.Autologin = append(report.Autologin, name)
		}
	}
	return report
}

func parseFile(path string) (parsedFile, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return parsedFile{}, err
	}
	return parse(string(raw)), nil
}

// ignoreFile skips backups and editor leftovers. The installer keeps
// <service>.parental-control.bak.<timestamp> next to every file it changes;
// those copies are not PAM services and would otherwise show up in the report.
func ignoreFile(name string) bool {
	if strings.Contains(name, ".parental-control.bak") {
		return true
	}
	for _, suffix := range []string{
		"~", ".bak", ".orig", ".old", ".save", ".swp",
		".dpkg-old", ".dpkg-dist", ".dpkg-new",
		".rpmnew", ".rpmsave", ".rpmorig",
		".ucf-old", ".ucf-dist", ".ucf-new",
	} {
		if strings.HasSuffix(name, suffix) {
			return true
		}
	}
	return false
}

func parse(content string) parsedFile {
	var out parsedFile
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		for i := 0; i < len(fields); i++ {
			token := fields[i]
			if strings.HasPrefix(token, "#") {
				break
			}
			switch {
			case token == "pam_parentalcontrol.so":
				out.direct = true
			case token == "@include" && i+1 < len(fields):
				out.includes = append(out.includes, fields[i+1])
			}
		}
	}
	return out
}

// reaches reports whether service name (directly or through includes) loads the
// module. visiting breaks include cycles such as a file including common-account
// which includes the file back.
func reaches(files map[string]parsedFile, name string, memo map[string]bool, visiting map[string]bool) bool {
	if value, ok := memo[name]; ok {
		return value
	}
	file, ok := files[name]
	if !ok {
		return false
	}
	if file.direct {
		memo[name] = true
		return true
	}
	if visiting[name] {
		return false
	}
	if visiting == nil {
		visiting = make(map[string]bool, 4)
	}
	visiting[name] = true
	defer delete(visiting, name)
	for _, include := range file.includes {
		if reaches(files, include, memo, visiting) {
			memo[name] = true
			return true
		}
	}
	memo[name] = false
	return false
}
