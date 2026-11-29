package provider

import (
	"fmt"
	"time"
)

const wireGuardDialTimeout = 15 * time.Second

// dialNode prefers the WireGuard address and falls back to public_ip for nodes not yet in the mesh.
func dialNode(cfg ClusterConfig, n NodeConfig) (*SSHClient, error) {
	if !cfg.SSHOverWireGuard.Enabled || n.PrivateIP == "" {
		return DialSSH(n.PublicIP, n.SSH)
	}
	client, wgErr := dialWireGuard(cfg, n)
	if wgErr == nil {
		return client, nil
	}
	client, err := DialSSH(n.PublicIP, n.SSH)
	if err != nil {
		return nil, fmt.Errorf("%v; public_ip: %w", wgErr, err)
	}
	return client, nil
}

func dialWireGuard(cfg ClusterConfig, n NodeConfig) (*SSHClient, error) {
	ssh := n.SSH
	ssh.Port = cfg.SSHOverWireGuard.Port
	if ssh.Timeout <= 0 || ssh.Timeout > wireGuardDialTimeout {
		ssh.Timeout = wireGuardDialTimeout
	}
	return DialSSH(n.PrivateIP, ssh)
}

// dialForFirewall refuses the public fallback when the firewall is about to close public SSH.
func dialForFirewall(cfg ClusterConfig, n NodeConfig) (*SSHClient, error) {
	if !closesPublicSSH(cfg) {
		return dialNode(cfg, n)
	}
	client, err := dialWireGuard(cfg, n)
	if err != nil {
		return nil, fmt.Errorf("refusing to close public SSH on %s: it is not reachable over WireGuard at %s:%d; "+
			"the machine running Terraform must be a WireGuard peer of every node: %w", n.Name, n.PrivateIP, cfg.SSHOverWireGuard.Port, err)
	}
	return client, nil
}

func closesPublicSSH(cfg ClusterConfig) bool {
	return cfg.Firewall.Enabled && cfg.SSHOverWireGuard.Enabled && len(cfg.Firewall.SSHAllowedCIDRs) == 0
}
