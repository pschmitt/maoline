//! Checks the signed user agent of [console](https://github.com/pschmitt/console).
//!
//! `console/VERSION (oci-sig=v1.UNIX_TIME.HEX)`, where `HEX` is HMAC-SHA256
//! over `console-oci-v1\nINSTANCE_OCID\nUNIX_TIME` with a shared key.

use jiff::Timestamp;
use ring::hmac;

/// A shorter key is refused.
pub const MIN_KEY: usize = 32;
/// Clock difference tolerated for a signature from the future, in seconds.
const SKEW: i64 = 60;
/// How old a signature may be when a connection is created. Console signs
/// once and may first have to wait for an old connection to go away.
const MAX_AGE_CREATE: i64 = 300;
/// Console closes a connection with the signature it opened it with.
const MAX_AGE_DELETE: i64 = 24 * 3600;

/// Did console, with KEY, make the request EVENT_NAME about INSTANCE at AT?
pub fn verify(
    key: &hmac::Key,
    event_name: &str,
    user_agent: &str,
    instance: &str,
    at: Timestamp,
) -> bool {
    let max_age = match event_name {
        "CreateInstanceConsoleConnection" => MAX_AGE_CREATE,
        "DeleteInstanceConsoleConnection" => MAX_AGE_DELETE,
        _ => return false,
    };
    let Some((_, rest)) = user_agent.split_once("(oci-sig=v1.") else {
        return false;
    };
    let Some((time, signature)) = rest.split_once(')').and_then(|(s, _)| s.split_once('.')) else {
        return false;
    };
    let (Ok(signed_at), Some(signature)) = (time.parse::<i64>(), unhex(signature)) else {
        return false;
    };
    let Some(age) = at.as_second().checked_sub(signed_at) else {
        return false;
    };
    if !(-SKEW..=max_age).contains(&age) {
        return false;
    }
    let message = format!("console-oci-v1\n{instance}\n{signed_at}");
    hmac::verify(key, message.as_bytes(), &signature).is_ok()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const INSTANCE: &str = "ocid1.instance.oc1..example";
    const CREATE: &str = "CreateInstanceConsoleConnection";
    const DELETE: &str = "DeleteInstanceConsoleConnection";
    const T: i64 = 1_767_225_600;
    // The vector console's own test uses.
    const AGENT: &str = "Oracle-PythonSDK/2 console/0.1.0 (oci-sig=v1.1767225600.6fda540a6a831c57ac70ccb12c4090954cc8cba37065ec00feca964bdcf1c270)";

    fn check(key: &str, name: &str, agent: &str, instance: &str, at: i64) -> bool {
        let key = hmac::Key::new(hmac::HMAC_SHA256, key.as_bytes());
        verify(
            &key,
            name,
            agent,
            instance,
            Timestamp::from_second(at).unwrap(),
        )
    }

    #[test]
    fn only_a_fresh_signature_for_this_instance_counts() {
        let key = "0123456789abcdef0123456789abcdef";
        assert!(check(key, CREATE, AGENT, INSTANCE, T + 5));
        assert!(check(key, CREATE, AGENT, INSTANCE, T + 300));
        assert!(!check(key, CREATE, AGENT, INSTANCE, T + 301), "stale");
        assert!(!check(key, CREATE, AGENT, INSTANCE, T - 61), "future");
        assert!(check(key, DELETE, AGENT, INSTANCE, T + 3600));
        assert!(!check(key, DELETE, AGENT, INSTANCE, T + 90_000));
        assert!(!check(key, "InstanceAction", AGENT, INSTANCE, T));
        assert!(!check(key, CREATE, AGENT, "ocid1.instance.oc1..other", T));
        assert!(!check(&key.replace('0', "1"), CREATE, AGENT, INSTANCE, T));
    }

    #[test]
    fn unsigned_and_mangled_agents_do_not_count() {
        let key = "0123456789abcdef0123456789abcdef";
        for agent in [
            "",
            "console/0.1.0",
            "console/0.1.0 (oci-sig=v1.)",
            "console/0.1.0 (oci-sig=v1.1767225600.)",
            "console/0.1.0 (oci-sig=v1.1767225600.zz)",
            "console/0.1.0 (oci-sig=v1.99999999999999999999.00)",
            &AGENT.replace(')', ""),
            &AGENT.replace("1767225600", "1767225601"),
        ] {
            assert!(!check(key, CREATE, agent, INSTANCE, T), "{agent}");
        }
    }
}
