use async_trait::async_trait;
use std::process::Stdio;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use crate::error::AppError;
use crate::firewall::{FirewallAclPolicy, FirewallDriver};

#[derive(Debug, Default)]
pub struct NftablesFirewall {
    ifname: String,
}

fn render_pair_set(name: &str, pairs: &[(String, String)], always_include: bool) -> String {
    if pairs.is_empty() && !always_include {
        return String::new();
    }
    let elements_line = if pairs.is_empty() {
        String::new()
    } else {
        let joined = pairs
            .iter()
            .map(|(src, dst)| format!("{src} . {dst}"))
            .collect::<Vec<_>>()
            .join(", ");
        format!("\t\telements = {{ {joined} }}\n")
    };
    format!(
        "\tset {name} {{\n\
         \t\ttype ipv4_addr . ipv4_addr\n\
         {elements_line}\
         \t}}\n"
    )
}

fn render_port_set(name: &str, rules: &[(String, String, u16)]) -> String {
    if rules.is_empty() {
        return String::new();
    }
    let joined = rules
        .iter()
        .map(|(src, dst, port)| format!("{src} . {dst} . {port}"))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "\tset {name} {{\n\
         \t\ttype ipv4_addr . ipv4_addr . inet_service\n\
         \t\telements = {{ {joined} }}\n\
         \t}}\n"
    )
}

impl NftablesFirewall {
    pub fn new(ifname: impl Into<String>) -> Self {
        Self {
            ifname: ifname.into(),
        }
    }

    pub fn build_policy_script(ifname: &str, policy: &FirewallAclPolicy) -> String {
        let mut sets = String::new();
        sets.push_str(&render_pair_set("allowed_peer_pairs", &policy.any_pairs, true));
        sets.push_str(&render_pair_set("allowed_icmp_pairs", &policy.icmp_pairs, false));
        sets.push_str(&render_pair_set(
            "allowed_tcp_all",
            &policy.tcp_all_ports_pairs,
            false,
        ));
        sets.push_str(&render_pair_set(
            "allowed_udp_all",
            &policy.udp_all_ports_pairs,
            false,
        ));
        sets.push_str(&render_port_set("allowed_tcp_ports", &policy.tcp_port_rules));
        sets.push_str(&render_port_set("allowed_udp_ports", &policy.udp_port_rules));

        let mut rules = String::new();
        rules.push_str(&format!(
            "\t\tiifname \"{ifname}\" oifname \"{ifname}\" ct state established,related accept\n"
        ));
        rules.push_str(&format!(
            "\t\tiifname \"{ifname}\" oifname \"{ifname}\" ip saddr . ip daddr @allowed_peer_pairs accept\n"
        ));
        if !policy.icmp_pairs.is_empty() {
            rules.push_str(&format!(
                "\t\tiifname \"{ifname}\" oifname \"{ifname}\" ip protocol icmp ip saddr . ip daddr @allowed_icmp_pairs accept\n"
            ));
        }
        if !policy.tcp_all_ports_pairs.is_empty() {
            rules.push_str(&format!(
                "\t\tiifname \"{ifname}\" oifname \"{ifname}\" ip protocol tcp ip saddr . ip daddr @allowed_tcp_all accept\n"
            ));
        }
        if !policy.udp_all_ports_pairs.is_empty() {
            rules.push_str(&format!(
                "\t\tiifname \"{ifname}\" oifname \"{ifname}\" ip protocol udp ip saddr . ip daddr @allowed_udp_all accept\n"
            ));
        }
        if !policy.tcp_port_rules.is_empty() {
            rules.push_str(&format!(
                "\t\tiifname \"{ifname}\" oifname \"{ifname}\" ip protocol tcp ip saddr . ip daddr . tcp dport @allowed_tcp_ports accept\n"
            ));
        }
        if !policy.udp_port_rules.is_empty() {
            rules.push_str(&format!(
                "\t\tiifname \"{ifname}\" oifname \"{ifname}\" ip protocol udp ip saddr . ip daddr . udp dport @allowed_udp_ports accept\n"
            ));
        }
        rules.push_str(&format!(
            "\t\tiifname \"{ifname}\" oifname \"{ifname}\" drop\n"
        ));

        format!(
            "table inet wgscope\n\
             delete table inet wgscope\n\
             table inet wgscope {{\n\
             {sets}\
             \tchain forward {{\n\
             \t\ttype filter hook forward priority -10; policy accept;\n\
             {rules}\
             \t}}\n\
             }}\n"
        )
    }

    async fn run_nft_script(&self, script: &str) -> Result<(), AppError> {
        let mut child = Command::new("nft")
            .arg("-f")
            .arg("-")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| AppError::internal(format!("Failed to spawn nft: {e}")))?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(script.as_bytes())
                .await
                .map_err(|e| AppError::internal(format!("Failed to write to nft stdin: {e}")))?;
        }

        let output = child
            .wait_with_output()
            .await
            .map_err(|e| AppError::internal(format!("Failed waiting for nft: {e}")))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(AppError::internal(format!(
                "nftables command failed: {}",
                stderr.trim()
            )));
        }
        Ok(())
    }
}

#[async_trait]
impl FirewallDriver for NftablesFirewall {
    async fn sync_policy(
        &self,
        isolate_clients: bool,
        policy: &FirewallAclPolicy,
    ) -> Result<(), AppError> {
        if isolate_clients {
            let script = Self::build_policy_script(&self.ifname, policy);
            self.run_nft_script(&script).await
        } else {
            // Delete table if it exists; ignore error if table doesn't exist
            let output = Command::new("nft")
                .args(["delete", "table", "inet", "wgscope"])
                .output()
                .await
                .map_err(|e| AppError::internal(format!("Failed to run nft: {e}")))?;
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                if !stderr.contains("No such file or directory")
                    && !stderr.contains("does not exist")
                {
                    return Err(AppError::internal(format!(
                        "Failed to delete nftables wgscope table: {}",
                        stderr.trim()
                    )));
                }
            }
            Ok(())
        }
    }

    async fn is_isolation_active(&self) -> Result<bool, AppError> {
        let output = Command::new("nft")
            .args(["list", "table", "inet", "wgscope"])
            .output()
            .await
            .map_err(|e| AppError::internal(format!("Failed to inspect nftables: {e}")))?;
        if !output.status.success() {
            return Ok(false);
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        Ok(stdout.contains("drop") && stdout.contains(&self.ifname))
    }

    async fn is_ip_forward_enabled(&self) -> Result<bool, AppError> {
        match tokio::fs::read_to_string("/proc/sys/net/ipv4/ip_forward").await {
            Ok(content) => Ok(content.trim() == "1"),
            Err(err) => {
                tracing::warn!(error = %err, "Failed to read /proc/sys/net/ipv4/ip_forward");
                Ok(false)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_policy_script_without_elements_when_empty() {
        let script = NftablesFirewall::build_policy_script("wg0", &FirewallAclPolicy::default());
        assert!(script.contains("table inet wgscope"));
        assert!(script.contains("delete table inet wgscope"));
        assert!(script.contains("set allowed_peer_pairs"));
        assert!(script.contains("type ipv4_addr . ipv4_addr"));
        assert!(!script.contains("elements ="));
        assert!(!script.contains("allowed_icmp_pairs"));
        assert!(!script.contains("allowed_tcp_all"));
        assert!(!script.contains("allowed_udp_all"));
        assert!(!script.contains("allowed_tcp_ports"));
        assert!(!script.contains("allowed_udp_ports"));
        assert!(script.contains("iifname \"wg0\" oifname \"wg0\" ct state established,related accept"));
        assert!(script.contains("iifname \"wg0\" oifname \"wg0\" ip saddr . ip daddr @allowed_peer_pairs accept"));
        assert!(script.contains("iifname \"wg0\" oifname \"wg0\" drop"));
    }

    #[test]
    fn renders_policy_script_with_any_pairs() {
        let policy = FirewallAclPolicy {
            any_pairs: vec![
                ("10.88.0.2".to_string(), "10.88.0.3".to_string()),
                ("10.88.0.3".to_string(), "10.88.0.2".to_string()),
            ],
            ..Default::default()
        };
        let script = NftablesFirewall::build_policy_script("wg0", &policy);
        assert!(script.contains("elements = { 10.88.0.2 . 10.88.0.3, 10.88.0.3 . 10.88.0.2 }"));
        assert!(!script.contains("allowed_tcp_ports"));
    }

    #[test]
    fn renders_policy_script_with_icmp_tcp_and_udp_l4_rules() {
        let policy = FirewallAclPolicy {
            any_pairs: vec![],
            icmp_pairs: vec![("10.88.0.2".to_string(), "10.88.0.3".to_string())],
            tcp_all_ports_pairs: vec![("10.88.0.4".to_string(), "10.88.0.5".to_string())],
            udp_all_ports_pairs: vec![("10.88.0.5".to_string(), "10.88.0.4".to_string())],
            tcp_port_rules: vec![("10.88.0.2".to_string(), "10.88.0.3".to_string(), 22)],
            udp_port_rules: vec![("10.88.0.2".to_string(), "10.88.0.4".to_string(), 53)],
        };
        let script = NftablesFirewall::build_policy_script("wg0", &policy);
        assert!(script.contains("set allowed_icmp_pairs"));
        assert!(script.contains("elements = { 10.88.0.2 . 10.88.0.3 }"));
        assert!(script.contains("ip protocol icmp ip saddr . ip daddr @allowed_icmp_pairs accept"));

        assert!(script.contains("set allowed_tcp_all"));
        assert!(script.contains("elements = { 10.88.0.4 . 10.88.0.5 }"));
        assert!(script.contains("ip protocol tcp ip saddr . ip daddr @allowed_tcp_all accept"));

        assert!(script.contains("set allowed_udp_all"));
        assert!(script.contains("elements = { 10.88.0.5 . 10.88.0.4 }"));
        assert!(script.contains("ip protocol udp ip saddr . ip daddr @allowed_udp_all accept"));

        assert!(script.contains("set allowed_tcp_ports"));
        assert!(script.contains("type ipv4_addr . ipv4_addr . inet_service"));
        assert!(script.contains("elements = { 10.88.0.2 . 10.88.0.3 . 22 }"));
        assert!(script.contains("ip protocol tcp ip saddr . ip daddr . tcp dport @allowed_tcp_ports accept"));

        assert!(script.contains("set allowed_udp_ports"));
        assert!(script.contains("elements = { 10.88.0.2 . 10.88.0.4 . 53 }"));
        assert!(script.contains("ip protocol udp ip saddr . ip daddr . udp dport @allowed_udp_ports accept"));
    }
}
