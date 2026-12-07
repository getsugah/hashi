//! Mise en forme lisible (tailles, durées, dates) pour la CLI et l'interface.

/// Taille lisible : 1,5 Mio.
pub fn size(n: u64) -> String {
    const UNITS: [&str; 5] = ["o", "Kio", "Mio", "Gio", "Tio"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} o")
    } else {
        format!("{v:.1} {}", UNITS[u]).replace('.', ",")
    }
}

pub fn duration(secs: u64) -> String {
    match secs {
        s if s < 60 => format!("{s} s"),
        s if s < 3600 => format!("{} min {:02} s", s / 60, s % 60),
        s => format!("{} h {:02} min", s / 3600, (s % 3600) / 60),
    }
}

/// Date locale : « 02/12/2026 14:05 ».
pub fn date(secs: i64) -> String {
    use chrono::{Local, TimeZone};
    match Local.timestamp_opt(secs, 0) {
        chrono::LocalResult::Single(d) | chrono::LocalResult::Ambiguous(d, _) => d.format("%d/%m/%Y %H:%M").to_string(),
        chrono::LocalResult::None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn human_sizes() {
        assert_eq!(size(512), "512 o");
        assert_eq!(size(1536), "1,5 Kio");
        assert_eq!(size(10 << 30), "10,0 Gio");
        assert_eq!(duration(75), "1 min 15 s");
        assert_eq!(duration(3_700), "1 h 01 min");
        assert_eq!(date(0).len(), 16);
    }
}
