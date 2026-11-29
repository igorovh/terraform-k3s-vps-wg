package provider

import (
	"fmt"
	"strings"
	"time"
)

const sshdConfPath = "/etc/ssh/sshd_config.d/10-vpsk3s.conf"

func configureSSHAccess(client *SSHClient, cfg ClusterConfig, node NodeConfig) error {
	if err := configureSSHD(client, cfg, node); err != nil {
		return err
	}
	return configureFail2ban(client, cfg, node)
}

// configureSSHD writes the sshd drop-in, reloads sshd and proves a new login still works.
func configureSSHD(client *SSHClient, cfg ClusterConfig, node NodeConfig) error {
	content := renderSSHDConf(cfg.SSHD)
	previous, prevErr := client.Download(sshdConfPath)
	existed := prevErr == nil
	if (!existed && content == "") || (existed && string(previous) == content) {
		return nil
	}
	restore := func() {
		if existed {
			_ = client.Upload(sshdConfPath, previous, 0644)
		} else {
			_, _ = client.Run("rm -f " + shellQuote(sshdConfPath))
		}
	}
	if _, err := syncManagedFile(client, sshdConfPath, content); err != nil {
		return err
	}
	if err := checkSSHDConfig(client, cfg.SSHD); err != nil {
		restore()
		return err
	}
	if err := reloadSSHD(client); err != nil {
		restore()
		return err
	}
	if err := probeSSHLogin(cfg, node); err != nil {
		restore()
		_ = reloadSSHD(client)
		return fmt.Errorf("new SSH login to %s failed after the sshd change, reverted: %w", node.Name, err)
	}
	return nil
}

func renderSSHDConf(s SSHDConfig) string {
	if !s.Enabled {
		return ""
	}
	var b strings.Builder
	b.WriteString("# Managed by terraform-provider-k3s-vps-wg.\n")
	fmt.Fprintf(&b, "PasswordAuthentication %s\n", yesNo(s.PasswordAuthentication))
	if !s.PasswordAuthentication {
		b.WriteString("KbdInteractiveAuthentication no\n")
	}
	fmt.Fprintf(&b, "PermitRootLogin %s\n", s.PermitRootLogin)
	fmt.Fprintf(&b, "MaxAuthTries %d\n", s.MaxAuthTries)
	fmt.Fprintf(&b, "X11Forwarding %s\n", yesNo(s.X11Forwarding))
	return b.String()
}

// expectedSSHDValues lists `sshd -T` output lines the drop-in must produce.
func expectedSSHDValues(s SSHDConfig) map[string][]string {
	if !s.Enabled {
		return nil
	}
	rootLogin := []string{s.PermitRootLogin}
	if s.PermitRootLogin == "prohibit-password" {
		// sshd -T still prints the old alias.
		rootLogin = append(rootLogin, "without-password")
	}
	out := map[string][]string{
		"passwordauthentication": {yesNo(s.PasswordAuthentication)},
		"permitrootlogin":        rootLogin,
		"maxauthtries":           {fmt.Sprintf("%d", s.MaxAuthTries)},
		"x11forwarding":          {yesNo(s.X11Forwarding)},
	}
	if !s.PasswordAuthentication {
		out["kbdinteractiveauthentication"] = []string{"no"}
	}
	return out
}

func checkSSHDConfig(client *SSHClient, s SSHDConfig) error {
	if _, err := client.Run("/usr/sbin/sshd -t"); err != nil {
		return fmt.Errorf("sshd rejected the configuration: %w", err)
	}
	effective, err := client.Run("/usr/sbin/sshd -T")
	if err != nil {
		return err
	}
	return compareSSHDValues(effective, expectedSSHDValues(s))
}

// compareSSHDValues catches an earlier Include or directive that wins over the drop-in.
func compareSSHDValues(effective string, expected map[string][]string) error {
	got := map[string]string{}
	for _, line := range strings.Split(effective, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			got[strings.ToLower(fields[0])] = fields[1]
		}
	}
	var mismatches []string
	for key, values := range expected {
		ok := false
		for _, v := range values {
			if got[key] == v {
				ok = true
			}
		}
		if !ok {
			mismatches = append(mismatches, fmt.Sprintf("%s is %q, want %q", key, got[key], values[0]))
		}
	}
	if len(mismatches) > 0 {
		return fmt.Errorf("sshd ignores %s; another sshd_config file sets these first: %s", sshdConfPath, strings.Join(mismatches, ", "))
	}
	return nil
}

func reloadSSHD(client *SSHClient) error {
	_, err := client.Run("systemctl try-reload-or-restart ssh.service 2>/dev/null || systemctl try-reload-or-restart sshd.service")
	return err
}

func probeSSHLogin(cfg ClusterConfig, node NodeConfig) error {
	var err error
	for attempt := 0; attempt < 5; attempt++ {
		if attempt > 0 {
			time.Sleep(2 * time.Second)
		}
		var probe *SSHClient
		probe, err = dialNode(cfg, node)
		if err != nil {
			continue
		}
		_, err = probe.Run("true")
		probe.Close()
		if err == nil {
			return nil
		}
	}
	return err
}

func yesNo(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}
