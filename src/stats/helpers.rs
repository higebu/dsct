use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use packet_dissector_core::field::{Field, FieldValue};
use packet_dissector_core::packet::{Layer, Packet};

use super::{CountEntry, ResponseTimeStats};

/// Extract (src_ip, dst_ip) as [`IpAddr`] from IPv4 or IPv6 layers.
pub(super) fn extract_ip_addr_pair(packet: &Packet) -> Option<(IpAddr, IpAddr)> {
    if let Some(ipv4) = packet.layer_by_name("IPv4") {
        let src = match find_field(packet, ipv4, "src").map(|f| &f.value) {
            Some(FieldValue::Ipv4Addr(b)) => IpAddr::V4(Ipv4Addr::from(*b)),
            _ => return None,
        };
        let dst = match find_field(packet, ipv4, "dst").map(|f| &f.value) {
            Some(FieldValue::Ipv4Addr(b)) => IpAddr::V4(Ipv4Addr::from(*b)),
            _ => return None,
        };
        return Some((src, dst));
    }
    if let Some(ipv6) = packet.layer_by_name("IPv6") {
        let src = match find_field(packet, ipv6, "src").map(|f| &f.value) {
            Some(FieldValue::Ipv6Addr(b)) => IpAddr::V6(Ipv6Addr::from(*b)),
            _ => return None,
        };
        let dst = match find_field(packet, ipv6, "dst").map(|f| &f.value) {
            Some(FieldValue::Ipv6Addr(b)) => IpAddr::V6(Ipv6Addr::from(*b)),
            _ => return None,
        };
        return Some((src, dst));
    }
    None
}

/// Extract the transport layer name and (src_port, dst_port).
pub(super) fn extract_transport(packet: &Packet) -> Option<(&'static str, u16, u16)> {
    for name in &["UDP", "TCP"] {
        if let Some(layer) = packet.layer_by_name(name) {
            let src_port = field_u16(packet, layer, "src_port")?;
            let dst_port = field_u16(packet, layer, "dst_port")?;
            return Some((name, src_port, dst_port));
        }
    }
    None
}

/// Extract (src_ip, dst_ip) strings from IPv4 or IPv6 layers.
pub(super) fn extract_ip_pair(packet: &Packet) -> Option<(String, String)> {
    let (src, dst) = extract_ip_addr_pair(packet)?;
    Some((src.to_string(), dst.to_string()))
}

/// Resolve a display name for a layer field.
///
/// Falls back to the raw field value formatted as a string when no
/// `display_fn` is registered for the base field.
pub(super) fn display_name(
    packet: &Packet,
    layer: &Layer,
    name_field: &str,
    base_field: &str,
) -> Option<String> {
    if let Some(base_name) = name_field.strip_suffix("_name")
        && let Some(base_field_ref) = find_field(packet, layer, base_name)
        && let Some(display_fn) = base_field_ref.descriptor.display_fn
        && let Some(name) = display_fn(&base_field_ref.value, packet.layer_fields(layer))
    {
        return Some(name.to_owned());
    }
    find_field(packet, layer, base_field).map(|f| field_value_to_string(&f.value))
}

/// Look up a layer's own field by name, skipping nested container children.
pub(super) fn find_field<'a>(
    packet: &'a Packet<'_, '_>,
    layer: &Layer,
    name: &str,
) -> Option<&'a Field<'a>> {
    crate::field_iter::top_level_field_by_name(
        packet.layer_fields(layer),
        layer.field_range.start,
        name,
    )
}

pub(super) fn field_u8(packet: &Packet, layer: &Layer, name: &str) -> Option<u8> {
    match find_field(packet, layer, name).map(|f| &f.value) {
        Some(FieldValue::U8(v)) => Some(*v),
        _ => None,
    }
}

pub(super) fn field_str<'a>(
    packet: &'a Packet<'_, '_>,
    layer: &Layer,
    name: &str,
) -> Option<&'a str> {
    match find_field(packet, layer, name).map(|f| &f.value) {
        Some(FieldValue::Str(s)) => Some(s),
        _ => None,
    }
}

/// Convert a [`FieldValue`] to a display string for stats aggregation.
pub(super) fn field_value_to_string(value: &FieldValue) -> String {
    match value {
        FieldValue::Str(s) => (*s).to_string(),
        FieldValue::U8(v) => v.to_string(),
        FieldValue::U16(v) => v.to_string(),
        FieldValue::U32(v) => v.to_string(),
        FieldValue::U64(v) => v.to_string(),
        FieldValue::I32(v) => v.to_string(),
        FieldValue::Ipv4Addr(b) => Ipv4Addr::from(*b).to_string(),
        FieldValue::Ipv6Addr(b) => Ipv6Addr::from(*b).to_string(),
        FieldValue::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
        FieldValue::MacAddr(m) => m.to_string(),
        _ => String::new(),
    }
}

pub(super) fn field_u16(packet: &Packet, layer: &Layer, name: &str) -> Option<u16> {
    match find_field(packet, layer, name).map(|f| &f.value) {
        Some(FieldValue::U16(v)) => Some(*v),
        _ => None,
    }
}

pub(super) fn field_u32(packet: &Packet, layer: &Layer, name: &str) -> Option<u32> {
    match find_field(packet, layer, name).map(|f| &f.value) {
        Some(FieldValue::U32(v)) => Some(*v),
        _ => None,
    }
}

/// Sort entries by count descending and take top N.
pub(super) fn sorted_top_n(
    iter: impl Iterator<Item = (String, u64)>,
    top_n: usize,
) -> Vec<CountEntry> {
    let mut entries: Vec<CountEntry> = iter
        .map(|(name, count)| CountEntry { name, count })
        .collect();
    entries.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
    entries.truncate(top_n);
    entries
}

/// Compute percentile stats from a list of response times.
pub(super) fn compute_response_time_stats(mut times: Vec<f64>) -> Option<ResponseTimeStats> {
    if times.is_empty() {
        return None;
    }
    times.sort_by(|a, b| a.total_cmp(b));
    let n = times.len();
    let sum: f64 = times.iter().sum();
    Some(ResponseTimeStats {
        min: times[0],
        max: times[n - 1],
        mean: sum / n as f64,
        median: percentile(&times, 50.0),
        p95: percentile(&times, 95.0),
        p99: percentile(&times, 99.0),
        count: n as u64,
    })
}

/// Compute the p-th percentile from a sorted slice using linear interpolation.
pub(super) fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.len() == 1 {
        return sorted[0];
    }
    let rank = p / 100.0 * (sorted.len() - 1) as f64;
    let lower = rank.floor() as usize;
    let upper = rank.ceil() as usize;
    if lower == upper {
        sorted[lower]
    } else {
        let frac = rank - lower as f64;
        sorted[lower] * (1.0 - frac) + sorted[upper] * frac
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_helpers::{add_ipv4_udp, pkt};
    use super::*;
    use packet_dissector_core::packet::DissectBuffer;

    #[test]
    fn sorted_top_n_orders_by_count_desc_then_name_asc() {
        let input = vec![
            ("b".to_string(), 1u64),
            ("a".to_string(), 2u64),
            ("c".to_string(), 2u64),
        ];
        let sorted = sorted_top_n(input.clone().into_iter(), 10);
        assert_eq!(sorted.len(), 3);
        assert_eq!(sorted[0].name, "a");
        assert_eq!(sorted[0].count, 2);
        assert_eq!(sorted[1].name, "c");
        assert_eq!(sorted[1].count, 2);
        assert_eq!(sorted[2].name, "b");
        assert_eq!(sorted[2].count, 1);

        let truncated = sorted_top_n(input.into_iter(), 2);
        assert_eq!(truncated.len(), 2);
        assert_eq!(truncated[0].name, "a");
        assert_eq!(truncated[1].name, "c");
    }

    #[test]
    fn percentile_linear_interpolation_basic() {
        let v = [1.0f64, 2.0, 3.0, 4.0];
        assert!((percentile(&v, 0.0) - 1.0).abs() < 1e-9);
        assert!((percentile(&v, 50.0) - 2.5).abs() < 1e-9);
        assert!((percentile(&v, 100.0) - 4.0).abs() < 1e-9);

        let single = [7.5f64];
        assert!((percentile(&single, 50.0) - 7.5).abs() < 1e-9);
    }

    #[test]
    fn compute_response_time_stats_none_for_empty() {
        assert!(compute_response_time_stats(Vec::new()).is_none());
    }

    #[test]
    fn compute_response_time_stats_basic() {
        let times = vec![0.5, 0.1, 0.3, 0.2, 0.4];
        let Some(stats) = compute_response_time_stats(times) else {
            panic!("expected Some stats for non-empty input");
        };
        assert_eq!(stats.count, 5);
        assert!((stats.min - 0.1).abs() < 1e-9);
        assert!((stats.max - 0.5).abs() < 1e-9);
        assert!((stats.mean - 0.3).abs() < 1e-9);
        assert!((stats.median - 0.3).abs() < 1e-9);
    }

    #[test]
    fn field_value_to_string_handles_common_variants() {
        assert_eq!(field_value_to_string(&FieldValue::Str("hello")), "hello");
        assert_eq!(field_value_to_string(&FieldValue::U8(42)), "42");
        assert_eq!(field_value_to_string(&FieldValue::U16(1024)), "1024");
        assert_eq!(field_value_to_string(&FieldValue::U32(70000)), "70000");
        assert_eq!(
            field_value_to_string(&FieldValue::Ipv4Addr([10, 0, 0, 1])),
            "10.0.0.1"
        );
        assert_eq!(field_value_to_string(&FieldValue::Bytes(b"raw")), "raw");
    }

    #[test]
    fn extract_ip_ignores_nested_src_that_precedes_the_top_level_field() {
        // Same class as filter `bgp.code`: a nested child named `src` sits
        // in the flat layer slice before the real top-level `src`. A naive
        // `fields.iter().find` returns the nested address.
        let mut buf = DissectBuffer::new();
        buf.begin_layer("IPv4", None, &[], 0..20);
        let obj = buf.begin_container(
            packet_dissector_test_alloc::test_desc("options", "Options"),
            FieldValue::Object(0..0),
            0..0,
        );
        buf.push_field(
            packet_dissector_test_alloc::test_desc("src", "Nested Source"),
            FieldValue::Ipv4Addr([192, 0, 2, 1]),
            0..0,
        );
        buf.end_container(obj);
        buf.push_field(
            packet_dissector_test_alloc::test_desc("src", "Source"),
            FieldValue::Ipv4Addr([10, 0, 0, 1]),
            12..16,
        );
        buf.push_field(
            packet_dissector_test_alloc::test_desc("dst", "Destination"),
            FieldValue::Ipv4Addr([10, 0, 0, 2]),
            16..20,
        );
        buf.end_layer();
        let packet = pkt(&buf);

        let Some((src, dst)) = extract_ip_pair(&packet) else {
            panic!("expected extract_ip_pair to return Some");
        };
        assert_eq!(src, "10.0.0.1");
        assert_eq!(dst, "10.0.0.2");
    }

    #[test]
    fn extract_ip_and_transport_from_udp_over_ipv4() {
        let mut buf = DissectBuffer::new();
        add_ipv4_udp(&mut buf, [10, 0, 0, 1], [10, 0, 0, 2], 53000, 53);
        let packet = pkt(&buf);

        let Some((src, dst)) = extract_ip_pair(&packet) else {
            panic!("expected extract_ip_pair to return Some");
        };
        assert_eq!(src, "10.0.0.1");
        assert_eq!(dst, "10.0.0.2");

        let Some((proto, sport, dport)) = extract_transport(&packet) else {
            panic!("expected extract_transport to return Some");
        };
        assert_eq!(proto, "UDP");
        assert_eq!(sport, 53000);
        assert_eq!(dport, 53);
    }
}
