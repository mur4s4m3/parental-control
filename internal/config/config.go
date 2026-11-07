// Package config loads the root daemon and unprivileged web UI configuration.
package config

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
)

const (
	DefaultPAMSocket   = "/run/parental-control/pam.sock"
	DefaultAdminSocket = "/run/parental-control/admin.sock"
	DefaultDatabase    = "/var/lib/parental-control/state.db"
	DefaultWebUser     = "parental-control-web"
)

// Config is the root daemon configuration (/etc/parental-control/config.toml).
type Config struct {
	Daemon Daemon `toml:"daemon"`
	Admin  Admin  `toml:"admin"`
	Logind Logind `toml:"logind"`
}

type Daemon struct {
	PAMSocket    string `toml:"pam_socket"`
	AdminSocket  string `toml:"admin_socket"`
	Database     string `toml:"database"`
	WebUser      string `toml:"web_user"`
	TickSeconds  int    `toml:"tick_seconds"`
	GraceSeconds int    `toml:"grace_seconds"`
	// OnExpiry is "terminate" (default) or "lock".
	OnExpiry string `toml:"on_expiry"`
}

type Admin struct {
	Username          string `toml:"username"`
	PasswordHash      string `toml:"password_hash"`
	SessionTTLMinutes int    `toml:"session_ttl_minutes"`
}

type Logind struct {
	Enabled bool `toml:"enabled"`
}

// Web is the unprivileged admin UI configuration (/etc/parental-control/web.toml).
type Web struct {
	Listen      string `toml:"listen"`
	AdminSocket string `toml:"admin_socket"`
	TLSCert     string `toml:"tls_cert"`
	TLSKey      string `toml:"tls_key"`
}

func Defaults() *Config {
	return &Config{
		Daemon: Daemon{
			PAMSocket:    DefaultPAMSocket,
			AdminSocket:  DefaultAdminSocket,
			Database:     DefaultDatabase,
			WebUser:      DefaultWebUser,
			TickSeconds:  10,
			GraceSeconds: 60,
			OnExpiry:     "terminate",
		},
		Admin:  Admin{SessionTTLMinutes: 60},
		Logind: Logind{Enabled: true},
	}
}

func Load(path string) (*Config, error) {
	cfg := Defaults()
	if _, err := toml.DecodeFile(path, cfg); err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid config %s: %w", path, err)
	}
	return cfg, nil
}

func (c *Config) Validate() error {
	if c.Daemon.PAMSocket == "" || c.Daemon.AdminSocket == "" || c.Daemon.Database == "" {
		return errors.New("daemon.pam_socket, daemon.admin_socket and daemon.database are required")
	}
	if c.Daemon.PAMSocket == c.Daemon.AdminSocket {
		return errors.New("daemon.pam_socket and daemon.admin_socket must differ")
	}
	if c.Daemon.WebUser == "" {
		return errors.New("daemon.web_user is required (used to authorize the admin socket peer)")
	}
	if c.Daemon.TickSeconds < 1 || c.Daemon.TickSeconds > 300 {
		return errors.New("daemon.tick_seconds must be between 1 and 300")
	}
	if c.Daemon.GraceSeconds < 0 || c.Daemon.GraceSeconds > 3600 {
		return errors.New("daemon.grace_seconds must be between 0 and 3600")
	}
	switch c.Daemon.OnExpiry {
	case "", "terminate", "lock":
	default:
		return errors.New(`daemon.on_expiry must be "terminate" or "lock"`)
	}
	if c.Admin.Username == "" {
		return errors.New("admin.username is required")
	}
	if !strings.HasPrefix(c.Admin.PasswordHash, "$2") {
		return errors.New("admin.password_hash must be a bcrypt hash (run: pcd -hash-password)")
	}
	if strings.Contains(c.Admin.PasswordHash, "REPLACE_WITH") {
		return errors.New("admin.password_hash is still the example placeholder; generate one with pcd -hash-password")
	}
	if c.Admin.SessionTTLMinutes < 1 || c.Admin.SessionTTLMinutes > 24*60 {
		return errors.New("admin.session_ttl_minutes must be between 1 and 1440")
	}
	return nil
}

func (c *Config) SessionTTL() time.Duration {
	return time.Duration(c.Admin.SessionTTLMinutes) * time.Minute
}

func (c *Config) Tick() time.Duration {
	return time.Duration(c.Daemon.TickSeconds) * time.Second
}

func (c *Config) Grace() time.Duration {
	return time.Duration(c.Daemon.GraceSeconds) * time.Second
}

func LoadWeb(path string) (*Web, error) {
	file := struct {
		Web Web `toml:"web"`
	}{Web: Web{
		Listen:      "127.0.0.1:8090",
		AdminSocket: DefaultAdminSocket,
	}}
	if _, err := toml.DecodeFile(path, &file); err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	w := &file.Web
	if err := w.Validate(); err != nil {
		return nil, fmt.Errorf("invalid config %s: %w", path, err)
	}
	return w, nil
}

func (w *Web) Validate() error {
	if w.Listen == "" {
		return errors.New("web.listen is required")
	}
	if w.AdminSocket == "" {
		return errors.New("web.admin_socket is required")
	}
	if (w.TLSCert == "") != (w.TLSKey == "") {
		return errors.New("web.tls_cert and web.tls_key must be set together")
	}
	return nil
}
