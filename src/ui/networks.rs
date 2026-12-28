//! The list in the top bar that decides which networks a scan covers.

use super::App;
use super::theme::palette;
use crate::net::Network;
use eframe::egui::{Button, Key, Label, Popup, PopupCloseBehavior, RichText, TextEdit, Ui, vec2};

pub struct Choice {
    pub(super) network: Network,
    pub(super) on: bool,
}

/// The first network is the one that leads to the internet.
pub fn choices(networks: Vec<Network>) -> Vec<Choice> {
    networks.into_iter().enumerate().map(|(i, network)| Choice { network, on: i == 0 }).collect()
}

/// How an audit names what it covers.
pub fn label(networks: &[Network]) -> String {
    match networks {
        [network] => format!("{}  ·  {}", network.adapter, network.cidr()),
        _ => networks.iter().map(Network::cidr).collect::<Vec<_>>().join(", "),
    }
}

impl App {
    pub(super) fn chosen_networks(&self) -> Vec<Network> {
        self.networks.iter().filter(|c| c.on).map(|c| c.network.clone()).collect()
    }

    pub(super) fn network_picker(&mut self, ui: &mut Ui) {
        let p = palette(ui);
        if self.networks.is_empty() {
            ui.label(RichText::new("No network connection").color(p.muted));
            return;
        }
        let chosen = self.chosen_networks();
        let title = match chosen.len() {
            0 => "Choose a network".to_owned(),
            // Some adapters have long names, and the top bar is short.
            1 => match label(&chosen) {
                long if long.chars().count() > 36 => chosen[0].cidr(),
                label => label,
            },
            n => format!("{n} networks"),
        };
        ui.add_enabled_ui(self.scan.is_none(), |ui| {
            let response = ui.add(Button::new(format!("{title}   ▼")).min_size(vec2(0.0, 36.0)));
            super::audits::name_for_screen_readers(&response, &format!("Networks to scan: {title}"));
            Popup::from_toggle_button_response(&response)
                .close_behavior(PopupCloseBehavior::CloseOnClickOutside)
                .show(|ui| {
                    ui.set_width(340.0);
                    self.network_list(ui);
                });
        });
    }

    fn network_list(&mut self, ui: &mut Ui) {
        let p = palette(ui);
        let mut switched = None;
        let mut removed = None;
        for (i, choice) in self.networks.iter().enumerate() {
            ui.horizontal(|ui| {
                let mut on = choice.on;
                if ui.checkbox(&mut on, label(std::slice::from_ref(&choice.network))).changed() {
                    switched = Some(i);
                }
                if choice.network.routed && ui.small_button("Remove").clicked() {
                    removed = Some(i);
                }
            });
        }
        if let Some(i) = switched {
            self.range_problem = None;
            if self.networks[i].on {
                self.networks[i].on = false;
            } else {
                self.switch_on(i);
            }
        }
        if let Some(i) = removed {
            self.networks.remove(i);
        }
        ui.separator();
        ui.horizontal(|ui| {
            let edit = TextEdit::singleline(&mut self.new_range)
                .hint_text("Another range, 10.0.20.0/24")
                .margin(vec2(10.0, 7.0))
                .desired_width(210.0);
            let response = ui.add(edit);
            super::audits::name_for_screen_readers(&response, "Another range");
            let enter = response.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
            if ui.add(Button::new("Add")).clicked() || enter {
                self.add_range();
            }
        });
        if let Some(problem) = &self.range_problem {
            ui.add(Label::new(RichText::new(problem).small().color(p.alert)).wrap());
        }
    }

    fn add_range(&mut self) {
        // The name servers of this computer also know the other networks of a company.
        let dns = self.networks.first().map(|c| c.network.dns.clone()).unwrap_or_default();
        self.range_problem = None;
        match Network::parse(&self.new_range, &dns) {
            Ok(network) if self.networks.iter().any(|c| c.network.cidr() == network.cidr()) => {
                self.range_problem = Some("This range is already in the list.".into());
            }
            Ok(network) => {
                self.networks.push(Choice { network, on: false });
                self.new_range.clear();
                self.switch_on(self.networks.len() - 1);
            }
            Err(problem) => self.range_problem = Some(problem),
        }
    }

    /// An audit knows devices by their address, so one address cannot be in two networks.
    fn switch_on(&mut self, index: usize) {
        let network = &self.networks[index].network;
        match self.networks.iter().find(|c| c.on && c.network.overlaps(network)) {
            Some(other) => {
                let text = format!(
                    "{} shares addresses with {}. Scan them one at a time.",
                    network.cidr(),
                    other.network.cidr()
                );
                self.range_problem = Some(text);
            }
            None => self.networks[index].on = true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_name_what_was_scanned() {
        let range = |text| Network::parse(text, &[]).unwrap();
        assert_eq!(label(&[range("10.0.0.0/24")]), "Added range  ·  10.0.0.0/24");
        assert_eq!(label(&[range("10.0.0.0/24"), range("10.0.9.0/24")]), "10.0.0.0/24, 10.0.9.0/24");
    }
}
