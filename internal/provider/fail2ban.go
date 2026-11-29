package provider

import (
	"fmt"
	"strings"
)

const fail2banJailPath = "/etc/fail2ban/jail.d/90-vpsk3s.local"

// configureFail2ban writes the jail before installing, so the first start already uses it.
func configureFail2ban(client *SSHClient, cfg ClusterConfig, node NodeConfig) error {
	var ports []string
	if cfg.Fail2ban.Enabled {
		// ssh_port can be a forwarded port, so ban the ports sshd really listens on.
		out, err := client.Run("/usr/sbin/sshd -T | awk '$1 == \"port\" {print $2}' | sort -un")
		if err != nil {
			return err
		}
		ports = strings.Fields(out)
		if len(ports) == 0 {
			return fmt.Errorf("could not read the sshd port on %s", node.Name)
		}
	}
	changed, err := syncManagedFile(client, fail2banJailPath, renderFail2banJail(cfg, ports))
	if err != nil {
		return err
	}
	if !cfg.Fail2ban.Enabled {
		if changed {
			_, err = client.Run("systemctl disable --now fail2ban.service 2>/dev/null || true")
		}
		return err
	}
	install := "if ! dpkg -s fail2ban python3-systemd iptables >/dev/null 2>&1; then " +
		"apt-get update -y && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends fail2ban python3-systemd iptables; fi"
	if _, err := client.Run(install); err != nil {
		return err
	}
	start := "systemctl enable --now fail2ban.service"
	if changed {
		start = "systemctl enable fail2ban.service && systemctl restart fail2ban.service"
	}
	if _, err := client.Run(start); err != nil {
		return err
	}
	_, err = client.Run("for i in $(seq 1 15); do if fail2ban-client status sshd >/dev/null 2>&1; then break; fi; sleep 1; done; fail2ban-client status sshd >/dev/null")
	if err != nil {
		return fmt.Errorf("fail2ban sshd jail did not start on %s: %w", node.Name, err)
	}
	return nil
}

func renderFail2banJail(cfg ClusterConfig, sshdPorts []string) string {
	f := cfg.Fail2ban
	if !f.Enabled {
		return ""
	}
	var b strings.Builder
	b.WriteString("# Managed by terraform-provider-k3s-vps-wg.\n[DEFAULT]\n")
	// Debian defaults to nftables actions, but the nft binary is often missing; iptables-nft is not.
	b.WriteString("banaction = iptables-multiport\nbanaction_allports = iptables-allports\n")
	fmt.Fprintf(&b, "ignoreip = %s\n", strings.Join(fail2banIgnoreIPs(cfg), " "))
	fmt.Fprintf(&b, "maxretry = %d\nfindtime = %s\nbantime = %s\n", f.MaxRetry, f.FindTime, f.BanTime)
	if f.BanTimeIncrement {
		fmt.Fprintf(&b, "bantime.increment = true\nbantime.maxtime = %s\n", f.BanTimeMax)
	}
	b.WriteString("\n[sshd]\nenabled = true\nbackend = systemd\n")
	// Debian's defaults-debian.conf matches only _COMM=sshd and misses OpenSSH 9.8+ sshd-session.
	b.WriteString("journalmatch = _SYSTEMD_UNIT=ssh.service + _COMM=sshd + _COMM=sshd-session\n")
	fmt.Fprintf(&b, "port = %s\n", strings.Join(sshdPorts, ","))
	return b.String()
}

// fail2banIgnoreIPs never bans localhost, the WireGuard mesh, cluster nodes or admin CIDRs.
func fail2banIgnoreIPs(cfg ClusterConfig) []string {
	seen := map[string]bool{}
	var out []string
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	add("127.0.0.1/8")
	add("::1")
	if cfg.WireGuard.Enabled {
		add(cfg.WireGuard.Subnet)
	}
	for _, key := range cfg.NodeNames {
		add(cfg.Nodes[key].PublicIP)
	}
	for _, cidr := range cfg.Firewall.AdminCIDRs {
		add(cidr)
	}
	for _, cidr := range cfg.Fail2ban.IgnoreCIDRs {
		add(cidr)
	}
	return out
}
