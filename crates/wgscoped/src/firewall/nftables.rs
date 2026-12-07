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

    fn build_enable_script(&self) -> String {
        let iface = &self.ifname;
        format!(
            "table inet wgscope\n\
             delete table inet wgscope\n\
             table inet wgscope {{\n\
             \tchain forward {{\n\
             \t\ttype filter hook forward priority -10; policy accept;\n\
             \t\tiifname \"{iface}\" oifname \"{iface}\" ct state established,related accept\n\
             \t\tiifname \"{iface}\" oifname \"{iface}\" drop\n\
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
    async fn apply_client_isolation(&self, enabled: bool) -> Result<(), AppError> {
        if enabled {
            let script = self.build_enable_script();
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
                if !stderr.contains("No such file or directory") && !stderr.contains("does not exist") {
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
}
