//! Identifiers an organization may not hold on a legitimate-interest basis are hidden as reports
//! arrive: resident registration numbers (PIPA art. 24-2) and payment card numbers. The extension
//! hides them before sending, but reports also come from the web form and the API, so the server
//! does it again. Phone numbers and email addresses are ordinary personal data and stay (the
//! extension hides them when the reporter leaves its option on). Linear scan, no regex.

/// `(text with identifiers replaced, how many were replaced)`.
pub fn redact_identifiers(text: &str) -> (String, usize) {
    let c: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let (mut i, mut n) = (0, 0);
    while i < c.len() {
        let after_digit = i > 0 && c[i - 1].is_ascii_digit();
        if c[i].is_ascii_digit() && !after_digit {
            if let Some(end) = rrn_at(&c, i) {
                out.push_str(&crate::trf!("[주민등록번호 가림]", "[ID number hidden]"));
                (i, n) = (end, n + 1);
                continue;
            }
            if i == 0 || c[i - 1] != '-' {
                if let Some(end) = card_at(&c, i) {
                    out.push_str(&crate::trf!("[카드번호 가림]", "[card number hidden]"));
                    (i, n) = (end, n + 1);
                    continue;
                }
            }
        }
        out.push(c[i]);
        i += 1;
    }
    (out, n)
}

/// The text with identifiers replaced.
pub fn redact(text: &str) -> String {
    redact_identifiers(text).0
}

fn is_digit_at(c: &[char], k: usize) -> bool {
    c.get(k).is_some_and(char::is_ascii_digit)
}

/// `YYMMDD-GNNNNNN` (dash or space optional) starting at `i`; returns the end index. G is 1..4 for
/// residents and 5..8 for registered foreigners. The latter is common in ordinary 13-digit numbers
/// (millisecond timestamps), so there the first six digits must also be a possible date.
fn rrn_at(c: &[char], i: usize) -> Option<usize> {
    if !(i..i + 6).all(|k| is_digit_at(c, k)) {
        return None;
    }
    let mut j = i + 6;
    if c.get(j).is_some_and(|x| *x == '-' || x.is_whitespace()) {
        j += 1;
    }
    let kind_ok = match c.get(j) {
        Some('1'..='4') => true,
        Some('5'..='8') => month_day_at(c, i + 2),
        _ => false,
    };
    let ok = kind_ok && (j + 1..j + 7).all(|k| is_digit_at(c, k)) && !is_digit_at(c, j + 7);
    ok.then_some(j + 7)
}

/// Four digits at `i` that read as a month and a day.
fn month_day_at(c: &[char], i: usize) -> bool {
    let two = |k: usize| (c[k] as u8 - b'0') * 10 + (c[k + 1] as u8 - b'0');
    (1..=12).contains(&two(i)) && (1..=31).contains(&two(i + 2))
}

/// 13 to 19 digits, single spaces or dashes allowed between them, passing the Luhn check;
/// the longest such run starting at `i`. Returns the end index.
fn card_at(c: &[char], i: usize) -> Option<usize> {
    let (mut digits, mut ends, mut j) = (Vec::new(), Vec::new(), i);
    while digits.len() < 19 && is_digit_at(c, j) {
        digits.push(c[j] as u8 - b'0');
        j += 1;
        ends.push(j);
        if matches!(c.get(j), Some(' ' | '-')) && is_digit_at(c, j + 1) {
            j += 1;
        }
    }
    (13..=digits.len())
        .rev()
        .find(|&k| !is_digit_at(c, ends[k - 1]) && luhn(&digits[..k]))
        .map(|k| ends[k - 1])
}

fn luhn(d: &[u8]) -> bool {
    let sum: u32 = d
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &x)| {
            let y = if i % 2 == 1 { x * 2 } else { x };
            u32::from(if y > 9 { y - 9 } else { y })
        })
        .sum();
    sum.is_multiple_of(10)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hides_resident_numbers_and_cards_only() {
        let (s, n) = redact_identifiers(
            "주민번호 900101-1234567, 카드 4111 1111 1111 1111, 전화 010-1234-5678, 주문 123456789012345",
        );
        assert_eq!(n, 2, "{s}");
        assert!(!s.contains("1234567,") && !s.contains("4111"), "{s}");
        assert!(s.contains("010-1234-5678"), "phone numbers stay: {s}");
        assert!(
            s.contains("123456789012345"),
            "a non-Luhn number stays: {s}"
        );
    }

    #[test]
    fn leaves_longer_digit_runs_and_dates_alone() {
        for t in [
            "9001011234567890",
            "x900101-9234567",
            "1734567890123",
            "991301-5234567",
            "2026-12-20 10:00",
            "id 12345678901234567890123",
        ] {
            assert_eq!(redact_identifiers(t).1, 0, "{t}");
        }
        assert_eq!(redact_identifiers("9001011234567").1, 1);
        assert_eq!(
            redact_identifiers("외국인 900101-5234567, 9912318234567").1,
            2
        );
        assert_eq!(redact_identifiers("4111111111111111").1, 1);
    }

    #[test]
    fn linear_on_hostile_input() {
        let s = "1 ".repeat(50_000);
        let t0 = std::time::Instant::now();
        redact_identifiers(&s);
        assert!(t0.elapsed().as_millis() < 500);
    }
}
