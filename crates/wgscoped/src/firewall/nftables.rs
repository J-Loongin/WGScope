use async_trait::async_trait;
use chrono::DateTime;
use serde_json::Value;
use std::collections::BTreeSet;
use std::process::Stdio;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use crate::db;
use crate::error::AppError;
use crate::firewall::{
    FirewallAclPolicy, FirewallDriver, FirewallDropCounter, FirewallNatConfig, RawFirewallDropEvent,
};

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
         \t\tflags interval\n\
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
         \t\tflags interval\n\
         \t\telements = {{ {joined} }}\n\
         \t}}\n"
    )
}

pub fn parse_nft_counter_output(stdout: &str) -> FirewallDropCounter {
    let tokens: Vec<&str> = stdout.split_whitespace().collect();
    let mut packets = 0u64;
    let mut bytes = 0u64;
    let mut i = 0;
    while i + 1 < tokens.len() {
        match tokens[i] {
            "packets" => {
                if let Ok(v) = tokens[i + 1].parse::<u64>() {
                    packets = v;
                }
            }
            "bytes" => {
                if let Ok(v) = tokens[i + 1].parse::<u64>() {
                    bytes = v;
                }
            }
            _ => {}
        }
        i += 1;
    }
    FirewallDropCounter { packets, bytes }
}

pub fn parse_nft_drop_log_message(
    message: &str,
    occurred_at: String,
    cursor: Option<String>,
) -> Option<RawFirewallDropEvent> {
    if !message.contains("WGSCOPE_DROP ") {
        return None;
    }

    let mut src_ip = None;
    let mut dst_ip = None;
    let mut proto = None;
    let mut src_port = 0u16;
    let mut dst_port = 0u16;
    let mut packet_len = 0u32;
    let mut in_iface = "wg0".to_string();
    let mut out_iface = "wg0".to_string();

    for token in message.split_whitespace() {
        if let Some((key, val)) = token.split_once('=') {
            match key {
                "SRC" if !val.is_empty() => src_ip = Some(val.to_string()),
                "DST" if !val.is_empty() => dst_ip = Some(val.to_string()),
                "PROTO" if !val.is_empty() => {
                    proto = Some(match val {
                        "6" => "TCP".to_string(),
                        "17" => "UDP".to_string(),
                        "1" => "ICMP".to_string(),
                        other => other.to_ascii_uppercase(),
                    });
                }
                "SPT" => {
                    src_port = val.parse::<u16>().unwrap_or(0);
                }
                "DPT" => {
                    dst_port = val.parse::<u16>().unwrap_or(0);
                }
                "LEN" => {
                    packet_len = val.parse::<u32>().unwrap_or(0);
                }
                "IN" if !val.is_empty() => {
                    in_iface = val.to_string();
                }
                "OUT" if !val.is_empty() => {
                    out_iface = val.to_string();
                }
                _ => {}
            }
        }
    }

    Some(RawFirewallDropEvent {
        occurred_at,
        src_ip: src_ip?,
        src_port,
        dst_ip: dst_ip?,
        dst_port,
        proto: proto.unwrap_or_else(|| "OTHER".to_string()),
        packet_len,
        in_iface,
        out_iface,
        journal_cursor: cursor,
    })
}

impl NftablesFirewall {
    pub fn new(ifname: impl Into<String>) -> Self {
        Self {
            ifname: ifname.into(),
        }
    }

    pub fn build_policy_script(
        ifname: &str,
        isolate_clients: bool,
        policy: &FirewallAclPolicy,
        nat: &FirewallNatConfig,
    ) -> String {
        let mut body = String::new();

        if isolate_clients {
            body.push_str("\tcounter acl_drops {\n\t}\n");
            body.push_str(&render_pair_set("allowed_peer_pairs", &policy.any_pairs, true));
            body.push_str(&render_pair_set("allowed_icmp_pairs", &policy.icmp_pairs, false));
            body.push_str(&render_pair_set(
                "allowed_tcp_all",
                &policy.tcp_all_ports_pairs,
                false,
            ));
            body.push_str(&render_pair_set(
                "allowed_udp_all",
                &policy.udp_all_ports_pairs,
                false,
            ));
            body.push_str(&render_port_set("allowed_tcp_ports", &policy.tcp_port_rules));
            body.push_str(&render_port_set("allowed_udp_ports", &policy.udp_port_rules));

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
                "\t\tiifname \"{ifname}\" oifname \"{ifname}\" limit rate 10/second burst 20 packets log prefix \"WGSCOPE_DROP \" level warn\n"
            ));
            rules.push_str(&format!(
                "\t\tiifname \"{ifname}\" oifname \"{ifname}\" counter name \"acl_drops\" drop\n"
            ));

            body.push_str(&format!(
                "\tchain forward {{\n\
                 \t\ttype filter hook forward priority -10; policy accept;\n\
                 {rules}\
                 \t}}\n"
            ));
        }

        if nat.enabled && !nat.wg_subnet_cidr.trim().is_empty() {
            let egress_match = match nat.egress_interface.as_deref().map(str::trim) {
                Some(egress) if !egress.is_empty() => format!("oifname \"{egress}\""),
                _ => format!("oifname != \"{ifname}\""),
            };
            body.push_str(&format!(
                "\tchain postrouting {{\n\
                 \t\ttype nat hook postrouting priority srcnat; policy accept;\n\
                 \t\t{egress_match} ip saddr {} masquerade\n\
                 \t}}\n",
                nat.wg_subnet_cidr.trim()
            ));
        }

        format!(
            "table inet wgscope\n\
             delete table inet wgscope\n\
             table inet wgscope {{\n\
             {body}\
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
        nat: &FirewallNatConfig,
    ) -> Result<(), AppError> {
        if isolate_clients || nat.enabled {
            let script = Self::build_policy_script(&self.ifname, isolate_clients, policy, nat);
            self.run_nft_script(&script).await
        } else {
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

    async fn is_nat_active(&self) -> Result<bool, AppError> {
        let output = Command::new("nft")
            .args(["list", "table", "inet", "wgscope"])
            .output()
            .await
            .map_err(|e| AppError::internal(format!("Failed to inspect nftables NAT: {e}")))?;
        if !output.status.success() {
            return Ok(false);
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        Ok(stdout.contains("masquerade"))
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

    async fn set_ip_forward(&self, enabled: bool) -> Result<(), AppError> {
        let val = if enabled { "1\n" } else { "0\n" };
        tokio::fs::write("/proc/sys/net/ipv4/ip_forward", val.as_bytes())
            .await
            .map_err(|e| {
                AppError::internal(format!("Failed to update /proc/sys/net/ipv4/ip_forward: {e}"))
            })
    }

    async fn detect_egress_interfaces(&self) -> Result<(Option<String>, Vec<String>), AppError> {
        let default_out = Command::new("ip")
            .args(["-4", "route", "show", "default"])
            .output()
            .await
            .map_err(|e| AppError::internal(format!("Failed to run ip route: {e}")))?;

        let mut default_if = None;
        if default_out.status.success() {
            let stdout = String::from_utf8_lossy(&default_out.stdout);
            for line in stdout.lines() {
                let tokens: Vec<&str> = line.split_whitespace().collect();
                if let Some(pos) = tokens.iter().position(|&t| t == "dev") {
                    if let Some(dev) = tokens.get(pos + 1) {
                        let name = dev.trim();
                        if !name.is_empty() && name != self.ifname && name != "lo" {
                            default_if = Some(name.to_string());
                            break;
                        }
                    }
                }
            }
        }

        let links_out = Command::new("ip")
            .args(["-o", "link", "show"])
            .output()
            .await
            .map_err(|e| AppError::internal(format!("Failed to run ip link show: {e}")))?;

        let mut interfaces = BTreeSet::new();
        if let Some(ref def) = default_if {
            interfaces.insert(def.clone());
        }
        if links_out.status.success() {
            let stdout = String::from_utf8_lossy(&links_out.stdout);
            for line in stdout.lines() {
                if let Some(after_idx) = line.split_once(": ") {
                    let raw_name = after_idx.1.split(':').next().unwrap_or("").trim();
                    let clean_name = raw_name.split('@').next().unwrap_or(raw_name).trim();
                    if !clean_name.is_empty() && clean_name != self.ifname && clean_name != "lo" {
                        interfaces.insert(clean_name.to_string());
                    }
                }
            }
        }

        Ok((default_if, interfaces.into_iter().collect()))
    }

    async fn drop_counter(&self) -> Result<FirewallDropCounter, AppError> {
        let output = Command::new("nft")
            .args(["list", "counter", "inet", "wgscope", "acl_drops"])
            .output()
            .await
            .map_err(|e| AppError::internal(format!("Failed to read nftables counter: {e}")))?;
        if !output.status.success() {
            return Ok(FirewallDropCounter::default());
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        Ok(parse_nft_counter_output(&stdout))
    }

    async fn poll_drop_events(
        &self,
        after_cursor: Option<&str>,
    ) -> Result<(Vec<RawFirewallDropEvent>, Option<String>), AppError> {
        let mut cmd = Command::new("journalctl");
        cmd.args(["-k", "-o", "json", "--no-pager"]);
        if let Some(cursor) = after_cursor {
            cmd.args(["--after-cursor", cursor]);
        } else {
            cmd.args(["-n", "120"]);
        }

        let mut output = cmd
            .output()
            .await
            .map_err(|e| AppError::internal(format!("Failed to run journalctl: {e}")))?;

        if !output.status.success() && after_cursor.is_some() {
            // Cursor may have been rotated out; fall back to recent kernel entries
            output = Command::new("journalctl")
                .args(["-k", "-n", "120", "-o", "json", "--no-pager"])
                .output()
                .await
                .map_err(|e| AppError::internal(format!("Failed to run journalctl: {e}")))?;
        }

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(AppError::internal(format!(
                "journalctl failed: {}",
                stderr.trim()
            )));
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        let mut events = Vec::new();
        let mut latest_cursor = after_cursor.map(ToString::to_string);

        for line in stdout.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(obj) = serde_json::from_str::<Value>(trimmed) else {
                continue;
            };
            let cursor = obj
                .get("__CURSOR")
                .and_then(|v| v.as_str())
                .map(ToString::to_string);
            if let Some(ref c) = cursor {
                latest_cursor = Some(c.clone());
            }

            let Some(msg) = obj.get("MESSAGE").and_then(|v| v.as_str()) else {
                continue;
            };
            if !msg.contains("WGSCOPE_DROP ") {
                continue;
            }

            let occurred_at = obj
                .get("__REALTIME_TIMESTAMP")
                .and_then(|v| v.as_str())
                .and_then(|s| s.parse::<i64>().ok())
                .and_then(DateTime::from_timestamp_micros)
                .map(db::format_utc)
                .unwrap_or_else(db::now_utc_iso);

            if let Some(ev) = parse_nft_drop_log_message(msg, occurred_at, cursor) {
                events.push(ev);
            }
        }

        Ok((events, latest_cursor))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_policy_script_with_intervals_logging_and_nat() {
        let policy = FirewallAclPolicy {
            any_pairs: vec![
                ("10.88.0.2".to_string(), "192.168.10.0/24".to_string()),
                ("192.168.10.0/24".to_string(), "10.88.0.2".to_string()),
            ],
            icmp_pairs: vec![("10.88.0.2".to_string(), "10.88.0.3".to_string())],
            tcp_all_ports_pairs: vec![("10.88.0.4".to_string(), "10.88.0.5".to_string())],
            udp_all_ports_pairs: vec![],
            tcp_port_rules: vec![("10.88.0.2".to_string(), "10.88.0.3".to_string(), 22)],
            udp_port_rules: vec![("10.88.0.2".to_string(), "10.20.0.0/16".to_string(), 53)],
        };
        let nat = FirewallNatConfig {
            enabled: true,
            wg_subnet_cidr: "10.88.0.0/24".to_string(),
            egress_interface: Some("eth0".to_string()),
        };

        let script = NftablesFirewall::build_policy_script("wg0", true, &policy, &nat);
        assert!(script.contains("counter acl_drops"));
        assert!(script.contains("flags interval"));
        assert!(script.contains("10.88.0.2 . 192.168.10.0/24"));
        assert!(script.contains("10.88.0.2 . 10.20.0.0/16 . 53"));
        assert!(script.contains("log prefix \"WGSCOPE_DROP \" level warn"));
        assert!(script.contains("counter name \"acl_drops\" drop"));
        assert!(script.contains("chain postrouting"));
        assert!(script.contains("oifname \"eth0\" ip saddr 10.88.0.0/24 masquerade"));
    }

    #[test]
    fn renders_nat_only_when_isolation_disabled() {
        let nat = FirewallNatConfig {
            enabled: true,
            wg_subnet_cidr: "10.88.0.0/24".to_string(),
            egress_interface: None,
        };
        let script = NftablesFirewall::build_policy_script(
            "wg0",
            false,
            &FirewallAclPolicy::default(),
            &nat,
        );
        assert!(!script.contains("chain forward"));
        assert!(script.contains("chain postrouting"));
        assert!(script.contains("oifname != \"wg0\" ip saddr 10.88.0.0/24 masquerade"));
    }

    #[test]
    fn parses_nft_counter_output() {
        let raw = "table inet wgscope {\n\tcounter acl_drops {\n\t\tpackets 42 bytes 3528\n\t}\n}\n";
        let c = parse_nft_counter_output(raw);
        assert_eq!(c.packets, 42);
        assert_eq!(c.bytes, 3528);
    }

    #[test]
    fn parses_kernel_drop_log_tcp_and_icmp() {
        let tcp_line = "WGSCOPE_DROP IN=wg0 OUT=wg0 MAC= SRC=10.88.0.2 DST=10.88.0.3 LEN=60 TOS=0x00 PREC=0x00 TTL=64 ID=1 DF PROTO=TCP SPT=51234 DPT=5432 WINDOW=64240 RES=0x00 SYN URGP=0 ";
        let ev = parse_nft_drop_log_message(
            tcp_line,
            "2026-12-07T08:00:00Z".into(),
            Some("cursor-1".into()),
        )
        .unwrap();
        assert_eq!(ev.src_ip, "10.88.0.2");
        assert_eq!(ev.dst_ip, "10.88.0.3");
        assert_eq!(ev.proto, "TCP");
        assert_eq!(ev.src_port, 51234);
        assert_eq!(ev.dst_port, 5432);
        assert_eq!(ev.packet_len, 60);
        assert_eq!(ev.journal_cursor.as_deref(), Some("cursor-1"));

        let icmp_line = "WGSCOPE_DROP IN=wg0 OUT=wg0 MAC= SRC=10.88.0.2 DST=192.168.10.5 LEN=84 PROTO=ICMP TYPE=8 CODE=0 ";
        let ev2 = parse_nft_drop_log_message(icmp_line, "2026-12-07T08:00:01Z".into(), None).unwrap();
        assert_eq!(ev2.proto, "ICMP");
        assert_eq!(ev2.src_port, 0);
        assert_eq!(ev2.dst_port, 0);
        assert_eq!(ev2.dst_ip, "192.168.10.5");
    }
}
