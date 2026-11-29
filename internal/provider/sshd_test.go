package provider

import (
	"strings"
	"testing"
)

func hardenedSSHD() SSHDConfig {
	return SSHDConfig{Enabled: true, PermitRootLogin: "prohibit-password", MaxAuthTries: 3}
}

func TestRenderSSHDConf(t *testing.T) {
	want := "# Managed by terraform-provider-k3s-vps-wg.\n" +
		"PasswordAuthentication no\nKbdInteractiveAuthentication no\n" +
		"PermitRootLogin prohibit-password\nMaxAuthTries 3\nX11Forwarding no\n"
	if got := renderSSHDConf(hardenedSSHD()); got != want {
		t.Fatalf("renderSSHDConf() = %q, want %q", got, want)
	}
	if got := renderSSHDConf(SSHDConfig{}); got != "" {
		t.Fatalf("sshd without the block must remove the drop-in, got %q", got)
	}
}

func TestCompareSSHDValues(t *testing.T) {
	expected := expectedSSHDValues(hardenedSSHD())
	// Real `sshd -T` output prints prohibit-password as without-password.
	applied := "port 22\npasswordauthentication no\nkbdinteractiveauthentication no\npermitrootlogin without-password\nmaxauthtries 3\nx11forwarding no\n"
	if err := compareSSHDValues(applied, expected); err != nil {
		t.Fatalf("applied drop-in reported as ignored: %v", err)
	}
	// An earlier file such as 00-image.conf sets PasswordAuthentication first and wins.
	shadowed := strings.Replace(applied, "passwordauthentication no", "passwordauthentication yes", 1)
	err := compareSSHDValues(shadowed, expected)
	if err == nil || !strings.Contains(err.Error(), "passwordauthentication") {
		t.Fatalf("shadowed PasswordAuthentication must be reported, got %v", err)
	}
}

func TestValidateSSHDAccess(t *testing.T) {
	keyRoot := SSHConfig{User: "root", PrivateKeyPath: "~/.ssh/id"}
	passwordRoot := SSHConfig{User: "root", Password: "secret"}
	cases := []struct {
		name    string
		ssh     SSHConfig
		sshd    SSHDConfig
		wantErr bool
	}{
		{"key login as root", keyRoot, hardenedSSHD(), false},
		{"block unset", passwordRoot, SSHDConfig{}, false},
		{"password login with passwords off", passwordRoot, hardenedSSHD(), true},
		{"root login disabled for root user", keyRoot, SSHDConfig{Enabled: true, PermitRootLogin: "no", MaxAuthTries: 3}, true},
		{"password root with passwords on but prohibit-password", passwordRoot, SSHDConfig{Enabled: true, PasswordAuthentication: true, PermitRootLogin: "prohibit-password", MaxAuthTries: 3}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := validateSSHDAccess(tc.sshd, []NodeConfig{{Name: "n1", SSH: tc.ssh}}).HasError(); got != tc.wantErr {
				t.Fatalf("validateSSHDAccess() error = %v, want %v", got, tc.wantErr)
			}
		})
	}
}

func TestRenderFail2banJail(t *testing.T) {
	cfg := ClusterConfig{
		Nodes: map[string]NodeConfig{
			"a": {Key: "a", PublicIP: "192.0.2.1"},
			"b": {Key: "b", PublicIP: "192.0.2.2"},
		},
		NodeNames: []string{"a", "b"},
		WireGuard: WireGuardConfig{Enabled: true, Subnet: "10.20.0.0/24"},
		Firewall:  FirewallConfig{AdminCIDRs: []string{"198.51.100.0/24"}},
		Fail2ban:  Fail2banConfig{Enabled: true, MaxRetry: 5, FindTime: "10m", BanTime: "1h", BanTimeIncrement: true, BanTimeMax: "1w", IgnoreCIDRs: []string{"192.0.2.1", "203.0.113.7"}},
	}
	got := renderFail2banJail(cfg, []string{"22", "2222"})
	for _, line := range []string{
		"ignoreip = 127.0.0.1/8 ::1 10.20.0.0/24 192.0.2.1 192.0.2.2 198.51.100.0/24 203.0.113.7\n",
		"banaction = iptables-multiport\n",
		"bantime.maxtime = 1w\n",
		"journalmatch = _SYSTEMD_UNIT=ssh.service + _COMM=sshd + _COMM=sshd-session\n",
		"port = 22,2222\n",
	} {
		if !strings.Contains(got, line) {
			t.Fatalf("jail is missing %q:\n%s", line, got)
		}
	}
	cfg.Fail2ban.Enabled = false
	if got := renderFail2banJail(cfg, nil); got != "" {
		t.Fatalf("disabled fail2ban must remove the jail, got %q", got)
	}
}

func TestValidateFail2ban(t *testing.T) {
	valid := Fail2banConfig{Enabled: true, MaxRetry: 5, FindTime: "10m", BanTime: "3600", BanTimeMax: "1w", IgnoreCIDRs: []string{"203.0.113.7", "2001:db8::/32"}}
	if d := validateFail2ban(valid); d.HasError() {
		t.Fatalf("valid config rejected: %v", d)
	}
	for name, mutate := range map[string]func(*Fail2banConfig){
		"duration with space": func(f *Fail2banConfig) { f.BanTime = "1 h" },
		"zero maxretry":       func(f *Fail2banConfig) { f.MaxRetry = 0 },
		"hostname in ignore":  func(f *Fail2banConfig) { f.IgnoreCIDRs = []string{"admin.example.com"} },
	} {
		f := valid
		mutate(&f)
		if !validateFail2ban(f).HasError() {
			t.Fatalf("%s: expected a validation error", name)
		}
	}
}
