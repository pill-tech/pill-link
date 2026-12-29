//! The JSON text messages on a hub's rendezvous connection.
//!
//! ```text
//! relay → hub   {"t":"challenge","v":1,"challenge":"<b64u 32>","ts":<ms>}
//! hub → relay   {"t":"auth","v":1,"origin":"https://pill.link","hub_key":"…","challenge":"…","nonce":"…","ts":<ms>,"sig":"…"}
//! relay → hub   {"t":"welcome","v":1,"hub_id":"…","replaced":false,"limits":{…}[,"region":"weur"]}
//! relay → hub   {"t":"bye","code":4013,"reason":"replaced by a newer connection"}
//! ```
//!
//! After `welcome` everything else on the connection is binary
//! [`Frame`](crate::Frame)s.

use serde::de::IgnoredAny;
use serde::{Deserialize, Deserializer, Serialize};

use crate::auth::HubAuth;
use crate::ids::HubId;

/// A text message from the relay to a hub.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum RelayMessage {
    /// Prove you hold your key.
    Challenge {
        /// Protocol version.
        v: u8,
        /// 32 random bytes, base64url.
        challenge: String,
        /// The relay's clock, milliseconds since the Unix epoch.
        ts: u64,
    },
    /// The hub is registered; frames may flow.
    Welcome {
        /// Protocol version.
        v: u8,
        /// The id the relay routes this hub by.
        hub_id: HubId,
        /// Whether this connection replaced an older one for the same hub.
        replaced: bool,
        /// The limits the relay enforces on this connection.
        limits: Limits,
    },
    /// The relay is closing the connection, and why.
    Bye {
        /// A close code from [`crate::close`].
        code: u16,
        /// A short reason, for people.
        reason: String,
    },
}

/// What `welcome` may also say, apart from [`RelayMessage::Welcome`]: a relay
/// that leaves any of it out is as good. Read from the same text. It only
/// informs, so a field that is not as described counts as left out, and takes
/// no other with it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct WelcomeExtras {
    /// Where the relay keeps the hub's connection, in the relay's own words
    /// (on Cloudflare, a Durable Object location hint such as `weur`): 1 to
    /// [`MAX_REGION`] of `a-z`, `0-9`, `-` and `_`, so it is safe in a URL, a
    /// header or a log whatever the relay sent.
    #[serde(default, deserialize_with = "region")]
    pub region: Option<String>,
}

/// The longest region, in bytes.
pub const MAX_REGION: usize = 32;

/// Reads a region from any JSON value: `None` when it is not one.
fn region<'de, D: Deserializer<'de>>(value: D) -> Result<Option<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Value {
        Text(String),
        Other(IgnoredAny),
    }
    let Value::Text(text) = Value::deserialize(value)? else {
        return Ok(None);
    };
    let region = text.trim();
    let valid = (1..=MAX_REGION).contains(&region.len())
        && region
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'));
    Ok(valid.then(|| region.to_owned()))
}

/// A text message from a hub to the relay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum HubMessage {
    /// The answer to a challenge.
    Auth(HubAuth),
}

/// The limits a relay enforces on a hub's connection, sent in `welcome`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    /// The largest payload of one data frame, in bytes.
    pub max_frame: u32,
    /// Bytes either side may have in flight on one stream before more are
    /// granted.
    pub window: u32,
    /// How many streams may be open to the hub at once.
    pub max_streams: u32,
    /// How often the relay pings, in milliseconds. Silence for three of
    /// these ends the connection.
    pub ping_interval_ms: u64,
    /// How long a stream may carry nothing before the relay closes it, in
    /// milliseconds.
    pub idle_timeout_ms: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_messages_are_tagged() {
        let bye = RelayMessage::Bye {
            code: 4013,
            reason: "replaced".into(),
        };
        let json = serde_json::to_string(&bye).unwrap();
        assert_eq!(json, r#"{"t":"bye","code":4013,"reason":"replaced"}"#);
        assert_eq!(serde_json::from_str::<RelayMessage>(&json).unwrap(), bye);
    }

    #[test]
    fn welcome_round_trips() {
        let welcome = RelayMessage::Welcome {
            v: 1,
            hub_id: HubId::parse(&"a".repeat(32)).unwrap(),
            replaced: true,
            limits: Limits {
                max_frame: 1,
                window: 2,
                max_streams: 3,
                ping_interval_ms: 4,
                idle_timeout_ms: 5,
            },
        };
        let json = serde_json::to_string(&welcome).unwrap();
        assert!(json.starts_with(r#"{"t":"welcome""#));
        assert_eq!(serde_json::from_str::<RelayMessage>(&json).unwrap(), welcome);
    }

    #[test]
    fn welcome_reads_with_and_without_a_region() {
        let welcome = |extra: &str| {
            format!(
                r#"{{"t":"welcome","v":1,"hub_id":"{}","replaced":false,"limits":{{"max_frame":1,"window":1,"max_streams":1,"ping_interval_ms":1,"idle_timeout_ms":1}}{extra}}}"#,
                "a".repeat(32)
            )
        };
        let oversized = format!(r#","region":"{}""#, "a".repeat(900_000));
        for (extra, region) in [
            ("", None),
            (oversized.as_str(), None),
            (r#","region":"me""#, Some("me")),
            (r#","region":null"#, None),
            (r#","region":["me"]"#, None),
            (r#","region":123"#, None),
            (r#","region":1.5"#, None),
            (r#","region":true"#, None),
            (r#","region":{}"#, None),
            (r#","region":{"a":[1,{"b":null}]}"#, None),
            (r#","region":"weur""#, Some("weur")),
            (r#","region":"us-east-1""#, Some("us-east-1")),
            (r#","region":"eu_west_2""#, Some("eu_west_2")),
            (r#","region":" weur\t""#, Some("weur")),
            (r#","region":"""#, None),
            (r#","region":"   ""#, None),
            (r#","region":"WEUR""#, None),
            (r#","region":"w eur""#, None),
            (r#","region":"wéur""#, None),
            (r#","region":"me&r=weur#\r\nX-Evil: 1\u001b[31m""#, None),
            (
                r#","region":"abcdefghijklmnopqrstuvwxyz012345""#,
                Some("abcdefghijklmnopqrstuvwxyz012345"),
            ),
            (r#","region":"abcdefghijklmnopqrstuvwxyz0123456""#, None),
        ] {
            let text = welcome(extra);
            let shown: String = extra.chars().take(60).collect();
            // The message itself reads the same: a hub from before `region` too.
            assert!(
                matches!(serde_json::from_str(&text), Ok(RelayMessage::Welcome { .. })),
                "{shown}"
            );
            // Read, not failed: a bad region takes no other field with it.
            let extras: WelcomeExtras = serde_json::from_str(&text).expect(&shown);
            assert_eq!(extras.region.as_deref(), region, "{shown}");
        }
    }

    #[test]
    fn a_bad_hub_id_in_welcome_is_refused() {
        let json = r#"{"t":"welcome","v":1,"hub_id":"NOPE","replaced":false,"limits":{"max_frame":1,"window":1,"max_streams":1,"ping_interval_ms":1,"idle_timeout_ms":1}}"#;
        assert!(serde_json::from_str::<RelayMessage>(json).is_err());
    }
}
