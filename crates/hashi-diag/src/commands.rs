//! Commandes proposées pour autoriser Hashi, et pour retirer cette autorisation.
//! Jamais de désactivation du pare-feu ; autorisation limitée au sous-réseau local réel.

use hashi_core::control::{FirewallCommands, FirewallManager};

use crate::MDNS_PORT;

#[derive(Debug, Clone, Default)]
pub struct CommandContext {
    pub port: u16,
    /// Interface réseau principale (ex. `wlp2s0`).
    pub interface: Option<String>,
    /// Zone firewalld de cette interface.
    pub zone: Option<String>,
    /// Réseaux IPv4 locaux (« 192.168.1.0/24 »).
    pub v4: Vec<String>,
    /// Réseaux IPv6 hors lien local (« 2a01:…::/64 », « fd00::/64 »).
    pub v6: Vec<String>,
}

const MDNS_V6_SOURCE: &str = "fe80::/10";

pub fn commands(manager: FirewallManager, c: &CommandContext) -> Option<FirewallCommands> {
    if c.v4.is_empty() && c.v6.is_empty() {
        return None;
    }
    let p = c.port;
    match manager {
        FirewallManager::Firewalld => {
            let zone = c.zone.as_deref().map(|z| format!(" --zone={z}")).unwrap_or_default();
            let rule = |family: &str, net: &str| {
                format!(r#"'rule family="{family}" source address="{net}" port port="{p}" protocol="tcp" accept'"#)
            };
            let mut add = Vec::new();
            let mut remove = Vec::new();
            for (fam, nets) in [("ipv4", &c.v4), ("ipv6", &c.v6)] {
                for n in nets {
                    add.push(format!(
                        "sudo firewall-cmd --permanent{zone} --add-rich-rule={}",
                        rule(fam, n)
                    ));
                    remove.push(format!(
                        "sudo firewall-cmd --permanent{zone} --remove-rich-rule={}",
                        rule(fam, n)
                    ));
                }
            }
            add.push(format!("sudo firewall-cmd --permanent{zone} --add-service=mdns"));
            add.push("sudo firewall-cmd --reload".into());
            remove.push(format!("sudo firewall-cmd --permanent{zone} --remove-service=mdns"));
            remove.push("sudo firewall-cmd --reload".into());
            let zone_txt = c.zone.as_deref().unwrap_or("par défaut");
            Some(FirewallCommands {
                add,
                remove,
                note: format!(
                    "Autorise le port {p}/tcp depuis le réseau local seulement, et la découverte mDNS, dans la zone {zone_txt}. \
                     Ne retirez le service mdns que s'il n'était pas déjà autorisé avant Hashi."
                ),
            })
        }
        FirewallManager::Ufw => {
            let on = c
                .interface
                .as_deref()
                .map(|i| format!(" in on {i}"))
                .unwrap_or_else(|| " in".into());
            let mut rules = Vec::new();
            for n in &c.v4 {
                rules.push(format!("allow{on} from {n} to any port {p} proto tcp"));
                rules.push(format!("allow{on} from {n} to any port {MDNS_PORT} proto udp"));
            }
            for n in &c.v6 {
                rules.push(format!("allow{on} from {n} to any port {p} proto tcp"));
            }
            rules.push(format!(
                "allow{on} from {MDNS_V6_SOURCE} to any port {MDNS_PORT} proto udp"
            ));
            Some(FirewallCommands {
                add: rules.iter().map(|r| format!("sudo ufw {r} comment 'Hashi'")).collect(),
                remove: rules.iter().map(|r| format!("sudo ufw delete {r}")).collect(),
                note: format!("Autorise le port {p}/tcp et mDNS (5353/udp) depuis le réseau local seulement."),
            })
        }
        FirewallManager::Iptables => {
            let i = c.interface.as_deref().map(|i| format!(" -i {i}")).unwrap_or_default();
            let mut rules = Vec::new();
            for n in &c.v4 {
                rules.push(format!(
                    "iptables CHAIN INPUT{i} -s {n} -p tcp --dport {p} -m comment --comment hashi -j ACCEPT"
                ));
                rules.push(format!(
                    "iptables CHAIN INPUT{i} -s {n} -p udp --dport {MDNS_PORT} -m comment --comment hashi -j ACCEPT"
                ));
            }
            for n in &c.v6 {
                rules.push(format!(
                    "ip6tables CHAIN INPUT{i} -s {n} -p tcp --dport {p} -m comment --comment hashi -j ACCEPT"
                ));
            }
            rules.push(format!(
                "ip6tables CHAIN INPUT{i} -s {MDNS_V6_SOURCE} -p udp --dport {MDNS_PORT} -m comment --comment hashi -j ACCEPT"
            ));
            Some(FirewallCommands {
                add: rules
                    .iter()
                    .map(|r| format!("sudo {}", r.replace("CHAIN", "-I")))
                    .collect(),
                remove: rules
                    .iter()
                    .map(|r| format!("sudo {}", r.replace("CHAIN", "-D")))
                    .collect(),
                note:
                    "Règles temporaires jusqu'au redémarrage. Pour les conserver : « sudo netfilter-persistent save » \
                       (Debian, Ubuntu) ou « sudo service iptables save » (Fedora, RHEL)."
                        .into(),
            })
        }
        FirewallManager::Nftables => {
            let i = c
                .interface
                .as_deref()
                .map(|i| format!(r#"iifname "{i}" "#))
                .unwrap_or_default();
            let mut add = Vec::new();
            for n in &c.v4 {
                add.push(format!(
                    r#"sudo nft insert rule inet filter input {i}ip saddr {n} tcp dport {p} accept comment "hashi""#
                ));
                add.push(format!(
                    r#"sudo nft insert rule inet filter input {i}ip saddr {n} udp dport {MDNS_PORT} accept comment "hashi""#
                ));
            }
            for n in &c.v6 {
                add.push(format!(
                    r#"sudo nft insert rule inet filter input {i}ip6 saddr {n} tcp dport {p} accept comment "hashi""#
                ));
            }
            add.push(format!(
                r#"sudo nft insert rule inet filter input {i}ip6 saddr {MDNS_V6_SOURCE} udp dport {MDNS_PORT} accept comment "hashi""#
            ));
            Some(FirewallCommands {
                add,
                remove: vec![
                    "sudo nft -a list chain inet filter input | grep hashi".into(),
                    "sudo nft delete rule inet filter input handle <numéro affiché après « handle »>".into(),
                ],
                note: "La table « inet filter » et la chaîne « input » sont les noms habituels : adaptez-les si « sudo nft list ruleset » \
                       en montre d'autres. Règles temporaires : ajoutez-les à /etc/nftables.conf pour les conserver."
                    .into(),
            })
        }
        FirewallManager::None | FirewallManager::Unknown => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> CommandContext {
        CommandContext {
            port: 29821,
            interface: Some("wlp2s0".into()),
            zone: Some("home".into()),
            v4: vec!["192.168.1.0/24".into()],
            v6: vec!["fd00:1::/64".into()],
        }
    }

    fn all(c: &FirewallCommands) -> String {
        format!("{}\n{}", c.add.join("\n"), c.remove.join("\n"))
    }

    #[test]
    fn firewalld_uses_zone_subnet_and_port() {
        let c = commands(FirewallManager::Firewalld, &ctx()).unwrap();
        assert_eq!(
            c.add[0],
            r#"sudo firewall-cmd --permanent --zone=home --add-rich-rule='rule family="ipv4" source address="192.168.1.0/24" port port="29821" protocol="tcp" accept'"#
        );
        assert!(c.add[1].contains(r#"family="ipv6" source address="fd00:1::/64""#));
        assert!(c.add.iter().any(|l| l.ends_with("--add-service=mdns")));
        assert_eq!(c.add.len(), c.remove.len());
        assert!(c.remove[0].contains("--remove-rich-rule"));
    }

    #[test]
    fn ufw_and_iptables_are_symmetric() {
        let u = commands(FirewallManager::Ufw, &ctx()).unwrap();
        assert_eq!(
            u.add[0],
            "sudo ufw allow in on wlp2s0 from 192.168.1.0/24 to any port 29821 proto tcp comment 'Hashi'"
        );
        assert_eq!(
            u.remove[0],
            "sudo ufw delete allow in on wlp2s0 from 192.168.1.0/24 to any port 29821 proto tcp"
        );
        let i = commands(FirewallManager::Iptables, &ctx()).unwrap();
        assert!(i.add[0].starts_with("sudo iptables -I INPUT -i wlp2s0 -s 192.168.1.0/24 -p tcp --dport 29821"));
        assert_eq!(i.add.len(), i.remove.len());
        for (a, r) in i.add.iter().zip(&i.remove) {
            assert_eq!(a.replace(" -I ", " -D "), *r);
        }
        assert!(
            i.add
                .iter()
                .any(|l| l.starts_with("sudo ip6tables") && l.contains("fe80::/10"))
        );
    }

    #[test]
    fn never_disables_the_firewall_and_stays_local() {
        for m in [
            FirewallManager::Firewalld,
            FirewallManager::Ufw,
            FirewallManager::Iptables,
            FirewallManager::Nftables,
        ] {
            let text = all(&commands(m, &ctx()).unwrap()).to_lowercase();
            for bad in [
                "disable",
                "stop",
                "flush",
                "-f ",
                "--panic",
                "0.0.0.0/0",
                "::/0",
                "policy accept",
                "systemctl",
            ] {
                assert!(!text.contains(bad), "{m:?} : « {bad} »\n{text}");
            }
            assert!(text.contains("192.168.1.0/24"));
        }
        assert!(commands(FirewallManager::None, &ctx()).is_none());
        assert!(commands(FirewallManager::Unknown, &ctx()).is_none());
        let empty = CommandContext {
            port: 1,
            ..Default::default()
        };
        assert!(commands(FirewallManager::Ufw, &empty).is_none());
    }

    #[test]
    fn without_zone_or_interface() {
        let c = CommandContext {
            zone: None,
            interface: None,
            ..ctx()
        };
        let f = commands(FirewallManager::Firewalld, &c).unwrap();
        assert!(f.add[0].starts_with("sudo firewall-cmd --permanent --add-rich-rule="));
        let u = commands(FirewallManager::Ufw, &c).unwrap();
        assert!(u.add[0].starts_with("sudo ufw allow in from 192.168.1.0/24"));
    }
}
