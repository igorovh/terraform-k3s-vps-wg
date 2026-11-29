package provider

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

func firewallObject(t *testing.T, cidrs types.List) types.Object {
	t.Helper()
	attrTypes := map[string]attr.Type{
		"enabled": types.BoolType, "backend": types.StringType,
		"ssh_allowed_cidrs": types.ListType{ElemType: types.StringType}, "admin_cidrs": types.ListType{ElemType: types.StringType},
		"allow_http": types.BoolType, "allow_https": types.BoolType, "allow_kube_api": types.BoolType,
		"extra_tcp_ports": types.ListType{ElemType: types.Int64Type}, "extra_udp_ports": types.ListType{ElemType: types.Int64Type},
	}
	obj, diags := types.ObjectValue(attrTypes, map[string]attr.Value{
		"enabled": types.BoolValue(true), "backend": types.StringNull(),
		"ssh_allowed_cidrs": cidrs, "admin_cidrs": types.ListNull(types.StringType),
		"allow_http": types.BoolNull(), "allow_https": types.BoolNull(), "allow_kube_api": types.BoolNull(),
		"extra_tcp_ports": types.ListNull(types.Int64Type), "extra_udp_ports": types.ListNull(types.Int64Type),
	})
	if diags.HasError() {
		t.Fatal(diags)
	}
	return obj
}

func TestEmptySSHAllowedCIDRsClosesPublicSSH(t *testing.T) {
	ctx := context.Background()
	empty := expandFirewall(ctx, firewallObject(t, types.ListValueMust(types.StringType, []attr.Value{})))
	if len(empty.SSHAllowedCIDRs) != 0 {
		t.Fatalf("ssh_allowed_cidrs = [] must not fall back to the default, got %v", empty.SSHAllowedCIDRs)
	}
	unset := expandFirewall(ctx, firewallObject(t, types.ListNull(types.StringType)))
	if len(unset.SSHAllowedCIDRs) != 1 || unset.SSHAllowedCIDRs[0] != "0.0.0.0/0" {
		t.Fatalf("unset ssh_allowed_cidrs must keep 0.0.0.0/0, got %v", unset.SSHAllowedCIDRs)
	}

	cfg := ClusterConfig{Firewall: empty, SSHOverWireGuard: SSHOverWireGuardConfig{Enabled: true, Port: 22}}
	if !closesPublicSSH(cfg) {
		t.Fatal("empty ssh_allowed_cidrs with ssh_over_wireguard must close public SSH")
	}
	cfg.Firewall = unset
	if closesPublicSSH(cfg) {
		t.Fatal("public SSH CIDRs must keep public SSH open")
	}
}

func TestValidateSSHOverWireGuard(t *testing.T) {
	wg := WireGuardConfig{Enabled: true}
	closed := FirewallConfig{Enabled: true}
	on := SSHOverWireGuardConfig{Enabled: true, Port: 22}
	if d := validateSSHOverWireGuard(on, wg, closed); d.HasError() {
		t.Fatalf("valid config rejected: %v", d)
	}
	if !validateSSHOverWireGuard(SSHOverWireGuardConfig{}, wg, closed).HasError() {
		t.Fatal("closing public SSH without ssh_over_wireguard must fail")
	}
	if !validateSSHOverWireGuard(on, WireGuardConfig{}, closed).HasError() {
		t.Fatal("ssh_over_wireguard without WireGuard must fail")
	}
}
