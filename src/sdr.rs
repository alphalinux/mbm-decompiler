// SPDX-License-Identifier: GPL-3.0-or-later
//! The IPMI Sensor Data Records of the firmware's `Sdrr` table.
//!
//! A Full Sensor Record describes each voltage and temperature that an LM80
//! measures. Its layout and reading conversion are those of Table 37-1, "Full
//! Sensor Record - SDR Type 01h", and section 30.3 of the IPMI v1.5
//! specification. Locator records (Tables 37-7 and 37-8) describe the FRU
//! EEPROMs and the MBM itself, and OEM records hold the rest.
//!
//! The firmware stores 0x5aa5 as the record ID and 0x01, for IPMI v1.0, as
//! the SDR version. Records start at multiples of 16 bytes.

use crate::firmware::is_printable;
use crate::format::escape_for_nasm;

pub const FULL_SENSOR_LEN: usize = 64;

/// The bytes before the name: the 5-byte header and 43 of the record.
const NAME_OFF: usize = 48;
const HEADER_LEN: usize = 5;

/// Record ID and SDR version.
const RECORD_START: [u8; 3] = [0xa5, 0x5a, 0x01];

const TYPE_FULL_SENSOR: u8 = 0x01;
const TYPE_FRU_LOCATOR: u8 = 0x11;
const TYPE_MC_LOCATOR: u8 = 0x12;
const TYPE_OEM: u8 = 0xc0;

/// The size of a locator record and of its name field.
const LOCATOR_LEN: usize = 32;
const LOCATOR_NAME_OFF: usize = 16;

/// The manufacturer ID of the OEM records: 232, Compaq.
const COMPAQ: [u8; 3] = [0xe8, 0x00, 0x00];

/// The sensor owner's I2C address (the BMC's) and LUN.
const OWNER: [u8; 2] = [0x20, 0x00];

/// Type/length code of an 8-bit ASCII name, to be ORed with its length.
const NAME_ASCII: u8 = 0xc0;

/// Threshold mask bits, the same for readable and settable thresholds.
const LOWER_CRITICAL: u8 = 1 << 1;
const UPPER_CRITICAL: u8 = 1 << 4;
const UPPER_NON_RECOVERABLE: u8 = 1 << 5;

/// The fields that differ between the records, or that say something.
struct FullSensor<'a> {
    number: u8,
    entity: u8,
    instance: u8,
    init: u8,
    caps: u8,
    sensor_type: u8,
    assert_mask: u16,
    deassert_mask: u16,
    /// Readable thresholds in the low byte, settable in the high one.
    thresholds: u16,
    units1: u8,
    unit: u8,
    m: i32,
    b: i32,
    r_exp: i32,
    b_exp: i32,
    nominal: u8,
    upper_non_recoverable: u8,
    upper_critical: u8,
    lower_critical: u8,
    oem: u8,
    name: &'a [u8],
}

/// Sign-extend the low `bits` bits of `v`.
fn sign_extend(v: u32, bits: u32) -> i32 {
    (v << (32 - bits)) as i32 >> (32 - bits)
}

/// A 10-bit factor: its low byte, and the 2 high bits at the top of the next.
fn factor(lo: u8, hi: u8) -> i32 {
    sign_extend(u32::from(lo) | u32::from(hi & 0xc0) << 2, 10)
}

impl<'a> FullSensor<'a> {
    fn parse(r: &'a [u8; FULL_SENSOR_LEN]) -> Self {
        let word = |i: usize| u16::from_le_bytes([r[i], r[i + 1]]);
        let len = usize::from(r[47] & 0x1f).min(FULL_SENSOR_LEN - NAME_OFF);
        Self {
            number: r[7],
            entity: r[8],
            instance: r[9],
            init: r[10],
            caps: r[11],
            sensor_type: r[12],
            assert_mask: word(14),
            deassert_mask: word(16),
            thresholds: word(18),
            units1: r[20],
            unit: r[21],
            m: factor(r[24], r[25]),
            b: factor(r[26], r[27]),
            r_exp: sign_extend(u32::from(r[29] >> 4), 4),
            b_exp: sign_extend(u32::from(r[29] & 0xf), 4),
            nominal: r[31],
            upper_non_recoverable: r[36],
            upper_critical: r[37],
            lower_critical: r[40],
            oem: r[46],
            name: &r[NAME_OFF..NAME_OFF + len],
        }
    }

    /// The record that the SDR_SENSOR macro assembles from the fields.
    fn to_bytes(&self) -> [u8; FULL_SENSOR_LEN] {
        let mut r = [0; FULL_SENSOR_LEN];
        let hi = |v: i32| (v >> 2) as u8 & 0xc0;
        r[..3].copy_from_slice(&RECORD_START);
        r[3] = TYPE_FULL_SENSOR;
        r[4] = (NAME_OFF - HEADER_LEN + self.name.len()) as u8;
        r[5..7].copy_from_slice(&OWNER);
        r[7..13].copy_from_slice(&[
            self.number,
            self.entity,
            self.instance,
            self.init,
            self.caps,
            self.sensor_type,
        ]);
        // Event/reading type: threshold.
        r[13] = 1;
        r[14..16].copy_from_slice(&self.assert_mask.to_le_bytes());
        r[16..18].copy_from_slice(&self.deassert_mask.to_le_bytes());
        r[18..20].copy_from_slice(&self.thresholds.to_le_bytes());
        r[20] = self.units1;
        r[21] = self.unit;
        r[24..28].copy_from_slice(&[self.m as u8, hi(self.m), self.b as u8, hi(self.b)]);
        r[29] = (self.r_exp << 4) as u8 | (self.b_exp as u8 & 0xf);
        // Analog characteristics: a nominal reading is given.
        r[30] = 1;
        r[31] = self.nominal;
        // Sensor maximum reading.
        r[34] = 0xff;
        r[36] = self.upper_non_recoverable;
        r[37] = self.upper_critical;
        r[40] = self.lower_critical;
        r[46] = self.oem;
        r[47] = NAME_ASCII | self.name.len() as u8;
        r[NAME_OFF..NAME_OFF + self.name.len()].copy_from_slice(self.name);
        r
    }

    /// The raw reading `raw` in the sensor's unit:
    /// (M * raw + B * 10^Bexp) * 10^Rexp.
    fn convert(&self, raw: u8) -> String {
        let raw = match self.units1 >> 6 {
            // 2's complement.
            2 => f64::from(raw as i8),
            _ => f64::from(raw),
        };
        let b = f64::from(self.b) * 10f64.powi(self.b_exp);
        let value = (f64::from(self.m) * raw + b) * 10f64.powi(self.r_exp);
        // Three decimals resolve the smallest step, less trailing zeros.
        let text = format!("{value:.3}");
        let text = text.trim_end_matches('0').trim_end_matches('.');
        let unit = match self.unit {
            1 => " C",
            4 => " V",
            _ => "",
        };
        format!("{text}{unit}")
    }

    /// The nominal reading and the thresholds in use.
    fn describe(&self) -> String {
        if self.m == 0 {
            // Sensors 0x13 and 0x14, the 48 V power supply outputs.
            return "conversion factors set at run time by InitPSdata".to_string();
        }
        let readable = self.thresholds as u8;
        let mut text = format!("nominal {}", self.convert(self.nominal));
        for (bit, name, raw) in [
            (LOWER_CRITICAL, "lower critical", self.lower_critical),
            (UPPER_CRITICAL, "upper critical", self.upper_critical),
            (
                UPPER_NON_RECOVERABLE,
                "upper non-recoverable",
                self.upper_non_recoverable,
            ),
        ] {
            if readable & bit != 0 {
                text.push_str(&format!(", {name} {}", self.convert(raw)));
            }
        }
        text
    }
}

/// The prelude's name for an IPMI entity ID.
fn entity_name(id: u8) -> String {
    match id {
        0x06 => "IPMI_MANAGEMENT_MODULE".to_string(),
        0x07 => "IPMI_SYSTEM_BOARD".to_string(),
        0x09 => "IPMI_PROCESSOR_MODULE".to_string(),
        0x0a => "IPMI_POWER_SUPPLY".to_string(),
        0x11 => "IPMI_OTHER_BOARD".to_string(),
        0x13 => "IPMI_POWER_UNIT".to_string(),
        0x20 => "IPMI_MEMORY_DEVICE".to_string(),
        _ => format!("{id:#04x}"),
    }
}

/// The prelude's name for an IPMI device type that is an EEPROM.
pub fn eeprom_name(device: u8) -> Option<&'static str> {
    Some(match device {
        0x08 => "IPMI_24C01",
        0x09 => "IPMI_24C02",
        0x0a => "IPMI_24C04",
        0x0b => "IPMI_24C08",
        0x0c => "IPMI_24C16",
        0x0e => "IPMI_24C32",
        0x0f => "IPMI_24C64",
        _ => return None,
    })
}

/// The row for the locator or OEM record at the start of `data`, and the
/// bytes it covers. None if the macro would not reproduce them.
pub fn record_row(data: &[u8]) -> Option<(usize, String)> {
    let (start, _) = data.split_first_chunk::<HEADER_LEN>()?;
    if start[..3] != RECORD_START {
        return None;
    }
    let end = HEADER_LEN + usize::from(start[4]);
    let len = end.next_multiple_of(16);
    let record = data.get(..len)?;
    if record[end..].iter().any(|&b| b != 0) {
        return None;
    }
    let text = match start[3] {
        TYPE_FRU_LOCATOR => fru_locator_row(record.try_into().ok()?, end)?,
        TYPE_MC_LOCATOR => mc_locator_row(record.try_into().ok()?, end)?,
        TYPE_OEM => oem_row(&record[HEADER_LEN..end])?,
        _ => return None,
    };
    Some((len, text))
}

/// The name of a locator record that ends at `end`, if its type/length code
/// agrees.
fn locator_name(r: &[u8; LOCATOR_LEN], end: usize) -> Option<String> {
    let name = r.get(LOCATOR_NAME_OFF..end)?;
    let valid = !name.is_empty()
        && r[15] == NAME_ASCII | name.len() as u8
        && name.iter().all(|&b| is_printable(b));
    valid.then(|| escape_for_nasm(name))
}

/// SDR_FRU: an EEPROM with FRU data, on a private bus of the MBM.
fn fru_locator_row(r: &[u8; LOCATOR_LEN], end: usize) -> Option<String> {
    let name = locator_name(r, end)?;
    // Logical device at LUN 0, channel 0, reserved; and "IPMI FRU
    // Inventory", OEM.
    if r[5] != OWNER[0] || r[7] & 0xf8 != 0x80 || r[8..10] != [0, 0] || r[11] != 2 || r[14] != 0 {
        return None;
    }
    let device = eeprom_name(r[10]).map_or_else(|| format!("{:#04x}", r[10]), str::to_string);
    Some(format!(
        "SDR_FRU\t{:#04x}, {}, {device}, {}, {}, {name}",
        r[6],
        r[7] & 7,
        entity_name(r[12]),
        r[13],
    ))
}

/// SDR_MC: a management controller, in the IPMI v1.0 layout, which lacks the
/// channel number of v1.5.
fn mc_locator_row(r: &[u8; LOCATOR_LEN], end: usize) -> Option<String> {
    let name = locator_name(r, end)?;
    if r[8..12] != [0; 4] || r[14] != 0 {
        return None;
    }
    Some(format!(
        "SDR_MC\t{:#04x}, {:#04x}, {:#04x}, {}, {}, {name}",
        r[5],
        r[6],
        r[7],
        entity_name(r[12]),
        r[13],
    ))
}

/// SDR_OEM: the `body` of an OEM record is the manufacturer ID, a subtype and
/// its data.
fn oem_row(body: &[u8]) -> Option<String> {
    let (&subtype, data) = body.strip_prefix(&COMPAQ)?.split_first()?;
    let hex = |d: &[u8]| d.iter().map(|b| format!(", {b:#04x}")).collect::<String>();
    Some(match (subtype, data) {
        (0, &[major, minor, rest]) => {
            format!("SDR_OEM\tSDR_OEM_REVISION, {major}, {minor:#x}, {rest:#04x}")
        }
        (1, &[owner, addr, bus, entity, ref rest @ ..]) => format!(
            "SDR_OEM\tSDR_OEM_LM80, {owner:#04x}, {addr:#04x}, {bus}, {}{}",
            entity_name(entity),
            hex(rest),
        ),
        (2, &[on]) => format!("SDR_OEM\tSDR_OEM_THERMAL_OVERRIDE, {on}"),
        _ => format!("SDR_OEM\t{subtype:#04x}{}", hex(data)),
    })
}

/// The SDR_SENSOR row, after a comment with its readings converted, for the
/// Full Sensor Record `r`. None if `r` is not one that the macro reproduces.
pub fn full_sensor_row(r: &[u8; FULL_SENSOR_LEN]) -> Option<String> {
    let s = FullSensor::parse(r);
    let printable = s.name.iter().all(|&b| is_printable(b));
    if s.name.is_empty() || !printable || s.to_bytes() != *r {
        return None;
    }
    let sensor_type = match s.sensor_type {
        1 => "IPMI_TEMPERATURE".to_string(),
        2 => "IPMI_VOLTAGE".to_string(),
        t => format!("{t:#04x}"),
    };
    let unit = match s.unit {
        1 => "IPMI_DEGREES_C".to_string(),
        4 => "IPMI_VOLTS".to_string(),
        u => format!("{u:#04x}"),
    };
    Some(format!(
        "; {}\n\tSDR_SENSOR\t{:#04x}, {}, {:#04x}, {:#04x}, {:#04x}, {sensor_type}, \
         {:#06x}, {:#06x}, {:#06x}, {:#04x}, {unit}, {}, {}, {}, {}, \
         {:#04x}, {:#04x}, {:#04x}, {:#04x}, {:#04x}, {}",
        s.describe(),
        s.number,
        entity_name(s.entity),
        s.instance,
        s.init,
        s.caps,
        s.assert_mask,
        s.deassert_mask,
        s.thresholds,
        s.units1,
        s.m,
        s.b,
        s.r_exp,
        s.b_exp,
        s.nominal,
        s.upper_non_recoverable,
        s.upper_critical,
        s.lower_critical,
        s.oem,
        escape_for_nasm(s.name),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// "LM80 PS/4", the -12 V supply: a negative B with an exponent.
    const PS4: [u8; 48] = [
        0xa5, 0x5a, 0x01, 0x01, 0x34, 0x20, 0x00, 0x12, 0x0a, 0x00, 0x73, 0x09, 0x02, 0x01, 0x04,
        0x22, 0x00, 0x20, 0x12, 0x12, 0x00, 0x04, 0x00, 0x00, 0x46, 0x00, 0xf1, 0xc0, 0x00, 0xd3,
        0x01, 0x2b, 0x00, 0x00, 0xff, 0x00, 0x00, 0x3c, 0x00, 0x00, 0x1a, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x12, 0xc9,
    ];

    fn record() -> [u8; FULL_SENSOR_LEN] {
        let mut r = [0; FULL_SENSOR_LEN];
        r[..48].copy_from_slice(&PS4);
        r[48..57].copy_from_slice(b"LM80 PS/4");
        r
    }

    #[test]
    fn converts_readings() {
        let r = record();
        let s = FullSensor::parse(&r);
        assert_eq!((s.m, s.b, s.r_exp, s.b_exp), (70, -15, -3, 3));
        assert_eq!(
            s.describe(),
            "nominal -11.99 V, lower critical -13.18 V, upper critical -10.8 V"
        );
    }

    #[test]
    fn rejects_records_the_macro_would_change() {
        assert!(full_sensor_row(&record()).is_some());
        for i in [5, 13, 22, 28, 33, 35, 44, 63] {
            let mut r = record();
            r[i] ^= 0x40;
            assert!(full_sensor_row(&r).is_none(), "byte {i}");
        }
    }

    const BASE_IO_CARD: [u8; 32] = [
        0xa5, 0x5a, 0x01, 0x11, 0x17, 0x20, 0x00, 0x80, 0x00, 0x00, 0x09, 0x02, 0x06, 0x00, 0x00,
        0xcc, 0x42, 0x61, 0x73, 0x65, 0x20, 0x49, 0x4f, 0x20, 0x43, 0x61, 0x72, 0x64, 0x00, 0x00,
        0x00, 0x00,
    ];

    /// The record of the LM80 on the Base IO Card.
    const BIO_LM80: [u8; 32] = [
        0xa5, 0x5a, 0x01, 0xc0, 0x0c, 0xe8, 0x00, 0x00, 0x01, 0x20, 0x50, 0x00, 0x06, 0x01, 0x08,
        0x0f, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ];

    #[test]
    fn decodes_locator_and_oem_records() {
        assert_eq!(
            record_row(&BASE_IO_CARD),
            Some((
                32,
                "SDR_FRU\t0x00, 0, IPMI_24C02, IPMI_MANAGEMENT_MODULE, 0, `Base IO Card`"
                    .to_string()
            ))
        );
        assert_eq!(
            record_row(&BIO_LM80),
            Some((
                32,
                "SDR_OEM\tSDR_OEM_LM80, 0x20, 0x50, 0, IPMI_MANAGEMENT_MODULE, 0x01, 0x08, 0x0f, 0x01"
                    .to_string()
            ))
        );
    }

    #[test]
    fn rejects_locators_the_macro_would_change() {
        for i in [0, 2, 4, 5, 7, 8, 9, 11, 14, 15, 31] {
            let mut r = BASE_IO_CARD;
            r[i] ^= 0x40;
            assert_eq!(record_row(&r), None, "byte {i}");
        }
    }
}
