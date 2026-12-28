//! One number for how safe a device looks from the network. 100 is the best.
//!
//! The points are a judgement, not a standard, so whoever shows a score also shows
//! what lowered it.

use crate::model::{Evidence, Level, Score, Severity, Warning};
use crate::nmap;

/// What a problem costs. A critical one leaves 30 at most: a device that anyone can
/// take over is not saved by everything else being fine.
pub fn points(severity: Severity) -> u8 {
    match severity {
        Severity::Supplies | Severity::Upkeep => 0,
        Severity::Low => 5,
        Severity::Medium => 10,
        Severity::High => 25,
        Severity::Critical => 70,
    }
}

/// The score, or why there is none.
pub fn rate(e: &Evidence, warnings: &[Warning]) -> Result<Score, &'static str> {
    if e.unfinished {
        return Err("The scan did not finish checking this device.");
    }
    let lost: u32 = warnings.iter().map(|w| u32::from(points(w.severity))).sum();
    // Silence is not safety: the device may be asleep or behind a firewall.
    if e.ports.is_empty() && lost == 0 {
        return Err("Too little can be seen from the network to judge this device.");
    }
    let value = 100u32.saturating_sub(lost) as u8;
    let level = match value {
        80.. => Level::Good,
        50..80 => Level::NeedsAttention,
        _ => Level::AtRisk,
    };
    Ok(Score { value, level })
}

/// A reason to read the score with care.
pub fn remark(e: &Evidence) -> Option<&'static str> {
    if e.is_self {
        Some("This is your PC. It sees more of itself than other computers do, so its score can be too low.")
    } else if e.coverage < nmap::COVERAGE {
        Some("This scan was made with NetLantern 0.2.0 or older, which checked less.")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Port;

    fn rated(severities: &[Severity]) -> Result<Score, &'static str> {
        let e = Evidence { ports: vec![Port { number: 80, ..Default::default() }], ..Default::default() };
        let warnings: Vec<Warning> = severities.iter().map(|s| Warning::new(*s, "x")).collect();
        rate(&e, &warnings)
    }

    #[test]
    fn problems_lower_the_score() {
        use Severity::*;
        let cases: [(&[Severity], u8, Level); 8] = [
            (&[], 100, Level::Good),
            (&[Supplies, Upkeep], 100, Level::Good),
            (&[Low, Medium], 85, Level::Good),
            (&[Medium, Medium], 80, Level::Good),
            (&[High], 75, Level::NeedsAttention),
            (&[High, High], 50, Level::NeedsAttention),
            (&[Critical], 30, Level::AtRisk),
            (&[Critical, High, High], 0, Level::AtRisk),
        ];
        for (severities, value, level) in cases {
            assert_eq!(rated(severities), Ok(Score { value, level }), "{severities:?}");
        }
    }

    #[test]
    fn silence_is_not_a_good_score() {
        let mut e = Evidence::default();
        assert!(rate(&e, &[]).is_err());
        assert!(rate(&e, &[Warning::new(Severity::Supplies, "x")]).is_err());
        assert_eq!(rate(&e, &[Warning::new(Severity::High, "x")]).unwrap().value, 75);
        e.ports.push(Port { number: 80, ..Default::default() });
        e.unfinished = true;
        assert!(rate(&e, &[Warning::new(Severity::High, "x")]).is_err());
    }
}
