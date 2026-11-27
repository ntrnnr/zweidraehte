//! Decode stored parameter bytes back into a typed value.
//!
//! The way back from what [`encode`](super::encode) produces: the bytes a
//! stored parameter holds, read from a device, become the number, text or
//! address a configuration would name. Only a parameter that a device's
//! user can change on the device is ever read back, so only those can be
//! decoded: the product keeps the type of each
//! ([`ProductData::customer_adjustable_parameter_type`]).
//!
//! A decoded value is what the device holds, taken as it is. Whether the
//! product allows it (a number inside its range, a choice the restriction
//! lists) is checked where a value enters a configuration, as for any
//! other value put there.
//!
//! Not every encoding has one way back:
//!
//! - A date stores its year without the century. The two digits are read
//!   as the date encoding defines them: 90 to 99 in the 1900s, the rest in
//!   the 2000s.
//! - A single-precision float is given as the shortest decimal number that
//!   is stored as the same bits, which is the number its user entered
//!   rather than its binary neighbour (0.1, not 0.100000001490116).
//! - A text ends at its first zero octet, wherever its field ends.

use base64::Engine;
use zweidraehte_ets_files::product::ProductData;
use zweidraehte_ets_files::runtime::model::ParameterValue as ModelValue;
use zweidraehte_ets_files::schema::{IpAddressVersion, ParameterTypeDef};
use zweidraehte_proto::dpt::KnxFloat16;

use super::ProviderError as Error;
use super::text::{TextEncoding, TextRule};

type Result<T> = core::result::Result<T, Error>;

/// The value of `product`'s parameter `id` that `octets` are: the bits of
/// its field, most significant first, in as many octets as they take,
/// which is how a download's parameter record and a read of the device
/// both give them.
///
/// Text is read as in a project that names no code page; see
/// [`decode_value_in`] for one that does.
///
/// # Errors
///
/// [`Error::ProductData`] for a parameter that is not one its device's
/// user can change, for a type that stores nothing or is not supported,
/// and for octets that are no value of the type.
pub fn decode_value(product: &ProductData, id: &str, octets: &[u8]) -> Result<ModelValue> {
    decode_value_in(product, id, octets, TextEncoding::default())
}

/// [`decode_value`] for a device in a project whose code page is
/// `project_code_page`; see [`encode_in`](super::encode_in).
///
/// # Errors
///
/// As [`decode_value`].
pub fn decode_value_in(
    product: &ProductData,
    id: &str,
    octets: &[u8],
    project_code_page: TextEncoding,
) -> Result<ModelValue> {
    let type_def = product
        .customer_adjustable_parameter_type(id)
        .ok_or_else(|| Error::ProductData(format!("parameter {id}: no type to read its value by")))?;
    let text = TextRule::of(product.programming_options(), project_code_page).map_err(Error::ProductData)?;

    decode(octets, type_def, text).map_err(|reason| Error::ProductData(format!("parameter {id}: {reason}")))
}

/// `octets` as an unsigned number, most significant octet first.
fn unsigned(octets: &[u8]) -> core::result::Result<u64, String> {
    if octets.len() > 8 {
        return Err(format!("{}-octet integers are not supported", octets.len()));
    }

    Ok(octets.iter().fold(0, |value, octet| value << 8 | u64::from(*octet)))
}

/// `octets`, which must be `length` of them.
fn exactly(octets: &[u8], length: usize) -> core::result::Result<&[u8], String> {
    if octets.len() == length {
        Ok(octets)
    } else {
        Err(format!("the type stores {length} octets but {} were read", octets.len()))
    }
}

fn decode(octets: &[u8], type_def: &ParameterTypeDef, text: TextRule) -> core::result::Result<ModelValue, String> {
    match type_def {
        ParameterTypeDef::TypeNumber(number) => {
            let raw = unsigned(octets)?;

            // A signed number is stored in two's complement of the type's
            // width, which need not be whole octets.
            let bits = u32::from(number.size_in_bit).min(octets.len() as u32 * 8);
            let negative = number.num_type == "signedInt" && bits != 0 && raw >> (bits - 1) & 1 != 0;

            let value = if negative && bits < 64 { raw | u64::MAX << bits } else { raw };

            // The bits of a number wider than 63 bits are kept as they are.
            Ok(ModelValue::Integer(value as i64))
        }
        ParameterTypeDef::TypeRestriction(restriction) if restriction.base == "BinaryValue" => {
            // The choice whose bytes these are, filled up to the field as
            // encoding fills them.
            let chosen = restriction.enumerations.iter().find(|choice| {
                choice
                    .binary_value
                    .as_deref()
                    .and_then(|encoded| base64::engine::general_purpose::STANDARD.decode(encoded).ok())
                    .is_some_and(|mut bytes| {
                        bytes.len() <= octets.len() && {
                            bytes.resize(octets.len(), 0);
                            bytes == octets
                        }
                    })
            });

            chosen
                .map(|choice| ModelValue::Integer(i64::from(choice.value)))
                .ok_or_else(|| format!("no choice of the restriction stores {octets:02X?}"))
        }
        ParameterTypeDef::TypeRestriction(_) | ParameterTypeDef::TypeTime(_) => {
            let raw = unsigned(octets)?;
            i64::try_from(raw).map(ModelValue::Integer).map_err(|_| format!("{raw} is no value of the type"))
        }
        ParameterTypeDef::TypeFloat(float) if float.encoding.starts_with("DPT 9") => {
            let octets = exactly(octets, 2)?;
            let raw = KnxFloat16::from_bytes([octets[0], octets[1]]).as_raw();

            // Sign, four bits of exponent, eleven of mantissa: the value is
            // a hundredth of the two's-complement mantissa times two to
            // the exponent. Dividing last keeps the hundredths exact.
            let mantissa = i32::from(raw & 0x07FF) - if raw & 0x8000 != 0 { 0x0800 } else { 0 };
            let exponent = (raw >> 11) & 0x0F;

            Ok(ModelValue::Float(f64::from(mantissa << exponent) / 100.0))
        }
        ParameterTypeDef::TypeFloat(float)
            if float.encoding.starts_with("DPT 14") || float.encoding == "IEEE-754 Single" =>
        {
            let octets = exactly(octets, 4)?;
            let single = f32::from_be_bytes([octets[0], octets[1], octets[2], octets[3]]);

            // The shortest decimal number of the same bits.
            let value = if single.is_finite() {
                single.to_string().parse().expect("a finite float prints as a number")
            } else {
                f64::from(single)
            };

            Ok(ModelValue::Float(value))
        }
        ParameterTypeDef::TypeFloat(float) if float.encoding == "IEEE-754 Double" => {
            let octets = exactly(octets, 8)?;
            let mut double = [0; 8];
            double.copy_from_slice(octets);

            Ok(ModelValue::Float(f64::from_be_bytes(double)))
        }
        ParameterTypeDef::TypeFloat(float) => Err(format!("float encoding {:?} is not supported", float.encoding)),
        ParameterTypeDef::TypeColor(color) => {
            let octets = exactly(octets, usize::from(color.space.size_bits() / 8))?;
            let digits: String = octets.iter().map(|octet| format!("{octet:02X}")).collect();

            Ok(ModelValue::Text(format!("#{digits}")))
        }
        ParameterTypeDef::TypeIpAddress(address) => {
            let octets = exactly(octets, usize::from(address.version.size_bits() / 8))?;

            let spelled = match address.version {
                IpAddressVersion::Ipv4 => {
                    core::net::Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]).to_string()
                }
                IpAddressVersion::Ipv6 => {
                    let mut address = [0; 16];
                    address.copy_from_slice(octets);
                    core::net::Ipv6Addr::from(address).to_string()
                }
            };

            Ok(ModelValue::Text(spelled))
        }
        ParameterTypeDef::TypeDate(date) => {
            if date.size_bits() != 24 {
                return Err(format!("date encoding {:?} is not supported", date.encoding));
            }

            let octets = exactly(octets, 3)?;

            // Day in five bits, month in four, year in seven; the bits
            // above them are reserved.
            let (day, month, year) = (octets[0] & 0x1F, octets[1] & 0x0F, u16::from(octets[2] & 0x7F));
            if day == 0 || !(1..=12).contains(&month) || year > 99 {
                return Err(format!("{octets:02X?} is no date"));
            }

            let year = if year >= 90 { 1900 + year } else { 2000 + year };

            Ok(ModelValue::Text(format!("{year:04}-{month:02}-{day:02}")))
        }
        ParameterTypeDef::TypeText(_) => {
            let end = octets.iter().position(|octet| *octet == 0).unwrap_or(octets.len());
            Ok(ModelValue::Text(text.encoding.decode(&octets[..end])))
        }
        ParameterTypeDef::TypeNone(_) | ParameterTypeDef::TypePicture(_) => Err("the type stores nothing".to_string()),
        // TODO: raw data, whose stored length precedes it; the read task
        // leaves such a parameter out.
        ParameterTypeDef::TypeRawData(_) => Err("raw data is not read back".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zweidraehte_ets_files::schema::ParameterType;

    const UTF8: TextRule = TextRule { encoding: TextEncoding::Utf8, zero_terminate: false };

    /// The type an XML fragment declares.
    fn type_of(xml: &str) -> ParameterTypeDef {
        let wrapped = format!(r#"<ParameterType Id="PT-1" Name="Type">{xml}</ParameterType>"#);
        quick_xml::de::from_str::<ParameterType>(&wrapped).expect("the type parses").type_def
    }

    fn decoded(xml: &str, octets: &[u8]) -> core::result::Result<ModelValue, String> {
        decode(octets, &type_of(xml), UTF8)
    }

    #[test]
    fn a_number_keeps_its_sign_at_the_width_of_its_type() {
        let unsigned = r#"<TypeNumber SizeInBit="8" Type="unsignedInt" minInclusive="0" maxInclusive="255"/>"#;
        assert_eq!(decoded(unsigned, &[0xFE]), Ok(ModelValue::Integer(254)));

        let signed = r#"<TypeNumber SizeInBit="8" Type="signedInt" minInclusive="-128" maxInclusive="127"/>"#;
        assert_eq!(decoded(signed, &[0xFE]), Ok(ModelValue::Integer(-2)));

        // Twelve bits in two octets: the sign is the twelfth bit.
        let narrow = r#"<TypeNumber SizeInBit="12" Type="signedInt" minInclusive="-2048" maxInclusive="2047"/>"#;
        assert_eq!(decoded(narrow, &[0x0F, 0xFF]), Ok(ModelValue::Integer(-1)));
        assert_eq!(decoded(narrow, &[0x07, 0xFF]), Ok(ModelValue::Integer(2047)));

        let wide = r#"<TypeNumber SizeInBit="16" Type="signedInt" minInclusive="-32768" maxInclusive="32767"/>"#;
        assert_eq!(decoded(wide, &[0x80, 0x00]), Ok(ModelValue::Integer(-32768)));
    }

    #[test]
    fn a_choice_is_its_number_and_a_binary_one_is_found_by_its_bytes() {
        let plain = r#"<TypeRestriction Base="Value" SizeInBit="8">
            <Enumeration Text="Off" Value="0" Id="PT-1_EN-0"/>
            <Enumeration Text="On" Value="7" Id="PT-1_EN-7"/>
        </TypeRestriction>"#;

        assert_eq!(decoded(plain, &[7]), Ok(ModelValue::Integer(7)));

        // A number no choice has is still what the device holds.
        assert_eq!(decoded(plain, &[3]), Ok(ModelValue::Integer(3)));

        // "AQI=" is 01 02, filled up to the four octets of the field.
        let binary = r#"<TypeRestriction Base="BinaryValue" SizeInBit="32">
            <Enumeration Text="None" Value="0" Id="PT-1_EN-0"/>
            <Enumeration Text="First" Value="1" BinaryValue="AQI=" Id="PT-1_EN-1"/>
            <Enumeration Text="Second" Value="2" BinaryValue="AQIDBA==" Id="PT-1_EN-2"/>
        </TypeRestriction>"#;

        assert_eq!(decoded(binary, &[1, 2, 0, 0]), Ok(ModelValue::Integer(1)));
        assert_eq!(decoded(binary, &[1, 2, 3, 4]), Ok(ModelValue::Integer(2)));
        assert!(decoded(binary, &[9, 9, 9, 9]).is_err());
    }

    #[test]
    fn a_float_is_the_number_that_was_entered() {
        let dpt9 = r#"<TypeFloat Encoding="DPT 9" minInclusive="-100" maxInclusive="100"/>"#;

        // Mantissa 1075 doubled once; -500 and -1500 in two's complement
        // under the sign bit; the smallest step; the largest value.
        for (stored, value) in [
            ([0x0C, 0x33], 21.5),
            ([0x86, 0x0C], -5.0),
            ([0x8A, 0x24], -30.0),
            ([0x00, 0x01], 0.01),
            ([0x7F, 0xFF], 670_760.96),
        ] {
            assert_eq!(decoded(dpt9, &stored), Ok(ModelValue::Float(value)), "{value}");
        }

        let single = r#"<TypeFloat Encoding="IEEE-754 Single" minInclusive="-100" maxInclusive="100"/>"#;
        assert_eq!(decoded(single, &0.1f32.to_be_bytes()), Ok(ModelValue::Float(0.1)));

        let dpt14 = r#"<TypeFloat Encoding="DPT 14" minInclusive="-100" maxInclusive="100"/>"#;
        assert_eq!(decoded(dpt14, &(-2.75f32).to_be_bytes()), Ok(ModelValue::Float(-2.75)));

        let double = r#"<TypeFloat Encoding="IEEE-754 Double" minInclusive="-100" maxInclusive="100"/>"#;
        assert_eq!(decoded(double, &0.1f64.to_be_bytes()), Ok(ModelValue::Float(0.1)));

        // Half a float is none.
        assert!(decoded(single, &[0, 0]).is_err());
    }

    #[test]
    fn a_time_a_colour_an_address_and_a_date_come_back_as_a_configuration_spells_them() {
        let time = r#"<TypeTime SizeInBit="16" Unit="Seconds" minInclusive="0" maxInclusive="65535"/>"#;
        assert_eq!(decoded(time, &[0x0E, 0x10]), Ok(ModelValue::Integer(3600)));

        let colour = r#"<TypeColor Space="RGB"/>"#;
        assert_eq!(decoded(colour, &[0xFF, 0x80, 0x0A]), Ok(ModelValue::Text("#FF800A".to_string())));

        let address = r#"<TypeIPAddress AddressType="HostAddress"/>"#;
        assert_eq!(decoded(address, &[192, 168, 1, 135]), Ok(ModelValue::Text("192.168.1.135".to_string())));

        let date = r#"<TypeDate Encoding="DPT 11"/>"#;
        assert_eq!(decoded(date, &[0x1F, 0x0C, 0x14]), Ok(ModelValue::Text("2020-12-31".to_string())));
        assert_eq!(decoded(date, &[0x0D, 0x03, 0x5C]), Ok(ModelValue::Text("1992-03-13".to_string())));
        assert!(decoded(date, &[0x00, 0x0C, 0x14]).is_err());
        assert!(decoded(date, &[0x1F, 0x0D, 0x14]).is_err());
    }

    #[test]
    fn a_value_goes_through_the_encoder_and_comes_back() {
        // What encoding stores, decoding reads: the two are each other's
        // inverse wherever the value has one way back.
        for (xml, value, bits) in [
            (
                r#"<TypeNumber SizeInBit="16" Type="signedInt" minInclusive="-500" maxInclusive="500"/>"#,
                ModelValue::Integer(-321),
                16,
            ),
            (r#"<TypeFloat Encoding="DPT 9" minInclusive="-100" maxInclusive="100"/>"#, ModelValue::Float(19.5), 16),
            (r#"<TypeColor Space="RGBW"/>"#, ModelValue::Text("#01020304".to_string()), 32),
            (r#"<TypeDate Encoding="DPT 11"/>"#, ModelValue::Text("2031-02-28".to_string()), 24),
            (r#"<TypeIPAddress AddressType="HostAddress"/>"#, ModelValue::Text("10.0.0.7".to_string()), 32),
            (r#"<TypeText SizeInBit="80"/>"#, ModelValue::Text("Küche".to_string()), 80),
        ] {
            let type_def = type_of(xml);
            let stored =
                super::super::encode::encode_value(&value, Some(&type_def), bits, UTF8).expect("the value encodes");

            assert_eq!(decode(&stored, &type_def, UTF8), Ok(value), "{xml}");
        }
    }

    #[test]
    fn a_text_ends_at_its_first_zero_and_is_read_in_its_encoding() {
        let text = type_of(r#"<TypeText SizeInBit="64"/>"#);
        let field = b"K\xFCche\0\0\0";

        let latin = TextRule { encoding: TextEncoding::Latin1, zero_terminate: true };

        assert_eq!(decode(field, &text, latin), Ok(ModelValue::Text("Küche".to_string())));

        // A field filled to its end has no zero to end at.
        assert_eq!(decode(b"12345678", &text, UTF8), Ok(ModelValue::Text("12345678".to_string())));
    }
}
