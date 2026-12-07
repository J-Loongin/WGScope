use async_trait::async_trait;
use std::process::Stdio;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use crate::error::AppError;
use crate::firewall::FirewallDriver;

#[derive(Debug, Default)]
pub struct NftablesFirewall {
    ifname: String,
}

impl NftablesFirewall {
    pub fn new(ifname: impl Into<String>) -> Self {
        Self {
            ifname: ifname.into(),
        }
    }

    pub fn build_policy_script(ifname: &str, allowed_pairs: &[(String, String)]) -> String {
        let elements_line = if allowed_pairs.is_empty() {
            String::new()
        } else {
            let pairs = allowed_pairs
                .iter()
                .map(|(src, dst)| format!("{src} . {dst}"))
                .collect::<Vec<_>>()
                .join(", ");
            format!("\t\telements = {{ {pairs} }}\n")
        };

        format!(
            "table inet wgscope\n\
             delete table inet wgscope\n\
             table inet wgscope {{\n\
             \tset allowed_peer_pairs {{\n\
             \t\ttype ipv4_addr . ipv4_addr\n\
             {elements_line}\
             \t}}\n\
             \tchain forward {{\n\
             \t\ttype filter hook forward priority -10; policy accept;\n\
             \t\tiifname \"{ifname}\" oifname \"{ifname}\" ct state established,related accept\n\
             \t\tiifname \"{ifname}\" oifname \"{ifname}\" ip saddr . ip daddr @allowed_peer_pairs accept\n\
             \t\tiifname \"{ifname}\" oifname \"{ifname}\" drop\n\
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
        allowed_pairs: &[(String, String)],
    ) -> Result<(), AppError> {
        if isolate_clients {
            let script = Self::build_policy_script(&self.ifname, allowed_pairs);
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
        let script = NftablesFirewall::build_policy_script("wg0", &[]);
        assert!(script.contains("table inet wgscope"));
        assert!(script.contains("delete table inet wgscope"));
        assert!(script.contains("type ipv4_addr . ipv4_addr"));
        assert!(!script.contains("elements ="));
        assert!(script.contains("iifname \"wg0\" oifname \"wg0\" ct state established,related accept"));
        assert!(script.contains("iifname \"wg0\" oifname \"wg0\" ip saddr . ip daddr @allowed_peer_pairs accept"));
        assert!(script.contains("iifname \"wg0\" oifname \"wg0\" drop"));
    }

    #[test]
    fn renders_policy_script_with_pairs() {
        let pairs = vec![
            ("10.88.0.2".to_string(), "10.88.0.3".to_string()),
            ("10.88.0.3".to_string(), "10.88.0.2".to_string()),
        ];
        let script = NftablesFirewall::build_policy_script("wg0", &pairs);
        assert!(script.contains("elements = { 10.88.0.2 . 10.88.0.3, 10.88.0.3 . 10.88.0.2 }"));
    }
}
