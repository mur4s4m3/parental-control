package pamhook

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

const fragment = `# installed by parental-control
account required pam_parentalcontrol.so socket=/run/parental-control/pam.sock fail_open=0 exempt_services=cron,crond,atd
`

func TestScanFindsReachableServices(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"parental-control": fragment,
		"common-account": `account [success=1 new_authtok_reqd=done default=ignore] pam_unix.so
account requisite pam_deny.so
account required pam_permit.so

@include parental-control
`,
		"common-auth":  "auth required pam_unix.so\n",
		"login":        "auth required pam_unix.so\n@include common-account\n",
		"gdm-password": "@include common-auth\n@include common-account\n",
		"gdm-autologin": `auth required pam_permit.so
auth optional pam_gnome_keyring.so
@include common-auth
`,
		"cron": "@include common-auth\n@include common-account\n",
	})

	report := Scan(dir)
	if report.Err != nil {
		t.Fatal(report.Err)
	}
	if !report.Active() {
		t.Fatal("login checks must be reported active")
	}
	want := []string{"common-account", "cron", "gdm-password", "login"}
	if strings.Join(report.Services, ",") != strings.Join(want, ",") {
		t.Fatalf("services = %v, want %v", report.Services, want)
	}
	if len(report.Autologin) != 1 || report.Autologin[0] != "gdm-autologin" {
		t.Fatalf("autologin = %v, want [gdm-autologin]", report.Autologin)
	}
}

func TestScanFragmentOnlyIsNotActive(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"parental-control": fragment,
		"common-account":   "account required pam_unix.so\n",
		"gdm-autologin":    "auth required pam_permit.so\n",
	})
	report := Scan(dir)
	if report.Err != nil {
		t.Fatal(report.Err)
	}
	if report.Active() {
		t.Fatalf("fragment alone must not count as active: %v", report.Services)
	}
	if !report.CommonAccountStale {
		t.Fatal("common-account without the hook must be reported as stale")
	}
	if len(report.Autologin) != 1 || report.Autologin[0] != "gdm-autologin" {
		t.Fatalf("autologin = %v, want [gdm-autologin]", report.Autologin)
	}
}

func TestScanCommonAccountHookedIsNotStale(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"parental-control": fragment,
		"common-account":   "account required pam_unix.so\n@include parental-control\n",
	})
	report := Scan(dir)
	if report.CommonAccountStale {
		t.Fatal("hooked common-account must not be reported as stale")
	}
}

func TestScanOnlyAutologinWiredMarksCommonAccountStale(t *testing.T) {
	// This is the state that made an off-hours login possible: only the
	// autologin service still had the include.
	dir := writeFiles(t, map[string]string{
		"parental-control": fragment,
		"common-account":   "account required pam_unix.so\n",
		"gdm-autologin":    "auth required pam_permit.so\n@include parental-control\n",
		"gdm-password":     "@include common-account\n",
	})
	report := Scan(dir)
	if len(report.Services) != 1 || report.Services[0] != "gdm-autologin" {
		t.Fatalf("services = %v, want [gdm-autologin]", report.Services)
	}
	if !report.CommonAccountStale {
		t.Fatal("common-account must be reported as stale")
	}
}

func TestScanIgnoresCommentedInclude(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"parental-control": fragment,
		"common-account":   "account required pam_unix.so\n#@include parental-control\n",
		"login":            "@include common-account\n",
	})
	report := Scan(dir)
	if report.Active() {
		t.Fatalf("commented include must not count: %v", report.Services)
	}
	if len(report.Autologin) != 0 {
		t.Fatalf("unexpected autologin entries: %v", report.Autologin)
	}
}

func TestScanDirectModuleReference(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"sshd": "account required pam_parentalcontrol.so socket=/run/parental-control/pam.sock\n",
	})
	report := Scan(dir)
	if len(report.Services) != 1 || report.Services[0] != "sshd" {
		t.Fatalf("services = %v, want [sshd]", report.Services)
	}
}

func TestScanHandlesIncludeCycles(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"common-account": "@include a\n",
		"a":              "@include common-account\n",
	})
	report := Scan(dir)
	if report.Active() {
		t.Fatalf("cycle without the module must not be active: %v", report.Services)
	}
}

func TestScanEmptyDirName(t *testing.T) {
	report := Scan("")
	if report.Err == nil {
		t.Fatal("expected an error for an empty directory name")
	}
}

func TestScanMissingDir(t *testing.T) {
	report := Scan(filepath.Join(t.TempDir(), "missing"))
	if report.Err == nil {
		t.Fatal("expected an error for a missing directory")
	}
}

func TestScanIgnoresInstallerBackups(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"parental-control": fragment,
		"common-account":   "account required pam_unix.so\n",
		"gdm-autologin.parental-control.bak.20261111172232": "account required pam_unix.so\n\n@include parental-control\n",
		"common-account.dpkg-old":                           "@include parental-control\n",
		"common-account.orig":                               "@include parental-control\n",
		"login~":                                            "@include parental-control\n",
	})
	report := Scan(dir)
	if report.Err != nil {
		t.Fatal(report.Err)
	}
	if report.Active() {
		t.Fatalf("backup files must not count as services: %v", report.Services)
	}
	if len(report.Autologin) != 0 {
		t.Fatalf("unexpected autologin entries: %v", report.Autologin)
	}
}
