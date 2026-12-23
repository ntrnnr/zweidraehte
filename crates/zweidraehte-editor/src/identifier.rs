//! Identifiers for what an operator gives a name only.
//!
//! The project file refers to a net or a space by an identifier, which stays
//! when the name changes. It is read by people as well, so it is made from
//! the name.

/// An identifier made from `name` that `is_taken` does not know: `kueche`
/// for "Küche", and `kueche_2` for the next one. `kind` stands in where the
/// name has no letter to use, and goes ahead of one that starts with a digit.
///
/// The result is always an identifier in the project's grammar.
pub fn identifier_for(name: &str, kind: &str, is_taken: impl Fn(&str) -> bool) -> String {
    let mut words = String::new();
    for character in name.chars().flat_map(char::to_lowercase) {
        match character {
            'ä' => words.push_str("ae"),
            'ö' => words.push_str("oe"),
            'ü' => words.push_str("ue"),
            'ß' => words.push_str("ss"),
            _ if character.is_ascii_alphanumeric() => words.push(character),
            _ if words.is_empty() || words.ends_with('_') => {}
            _ => words.push('_'),
        }
    }

    let words = words.trim_end_matches('_');
    let base = match words.chars().next() {
        Some(first) if first.is_ascii_alphabetic() => words.to_owned(),
        Some(_) => format!("{kind}_{words}"),
        None => kind.to_owned(),
    };

    if !is_taken(&base) {
        return base;
    }

    (2..)
        .map(|number: u32| format!("{base}_{number}"))
        .find(|candidate| !is_taken(candidate))
        .expect("a project has fewer things than there are numbers")
}

#[cfg(test)]
mod tests {
    use zweidraehte_project::SpaceId;

    use super::*;

    #[test]
    fn a_name_becomes_an_identifier_that_is_free() {
        for (name, identifier) in [
            ("Küche", "kueche"),
            ("Living room / TV", "living_room_tv"),
            ("  1. OG  ", "space_1_og"),
            ("Straße", "strasse"),
            ("Café", "caf"),
            ("居間", "space"),
            ("", "space"),
            ("Hall", "hall_3"),
        ] {
            let made = identifier_for(name, "space", |id| ["hall", "hall_2"].contains(&id));

            assert_eq!(made, identifier, "{name}");
            SpaceId::new(made).expect("the grammar takes it");
        }
    }
}
