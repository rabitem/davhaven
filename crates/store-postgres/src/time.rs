//! PostgreSQL TIMESTAMPTZ encodes microseconds from 2000-01-01 UTC.
//! Keep the driver and its wire format at the adapter boundary.
use davhaven_domain::time::{SignedDuration, UtcInstant};
use sqlx::encode::IsNull;
use sqlx::error::BoxDynError;
use sqlx::postgres::{PgArgumentBuffer, PgHasArrayType, PgTypeInfo, PgValueFormat, PgValueRef};
use sqlx::{Decode, Encode, Postgres, Type};

/// A timestamp in a query or a decoded scalar.
#[derive(Clone, Copy, Debug)]
pub struct PgInstant(
    /// Decoded UTC instant at PostgreSQL precision.
    pub UtcInstant,
);

/// Nullable column for derived rows. Both conversions are infallible after decoding.
pub(crate) struct Nullable(Option<UtcInstant>);

fn epoch() -> UtcInstant {
    UtcInstant::UNIX_EPOCH + SignedDuration::from_secs(946_684_800)
}

impl From<PgInstant> for UtcInstant {
    fn from(value: PgInstant) -> Self {
        value.0
    }
}

impl From<Nullable> for Option<UtcInstant> {
    fn from(value: Nullable) -> Self {
        value.0
    }
}

impl Type<Postgres> for PgInstant {
    fn type_info() -> PgTypeInfo {
        PgTypeInfo::with_name("timestamptz")
    }
}

impl Type<Postgres> for Nullable {
    fn type_info() -> PgTypeInfo {
        PgInstant::type_info()
    }
}

impl PgHasArrayType for PgInstant {
    fn array_type_info() -> PgTypeInfo {
        PgTypeInfo::array_of("timestamptz")
    }
}

impl Encode<'_, Postgres> for PgInstant {
    fn encode_by_ref(&self, buf: &mut PgArgumentBuffer) -> Result<IsNull, BoxDynError> {
        let micros = i64::try_from((self.0 - epoch()).as_micros())?;
        Encode::<Postgres>::encode(micros, buf)
    }
}

impl Decode<'_, Postgres> for PgInstant {
    fn decode(value: PgValueRef<'_>) -> Result<Self, BoxDynError> {
        match value.format() {
            PgValueFormat::Binary => {
                let micros = <i64 as Decode<Postgres>>::decode(value)?;
                epoch()
                    .checked_add(SignedDuration::from_micros(micros))
                    .map(Self)
                    .ok_or_else(|| "timestamptz outside the calendar range".into())
            }
            PgValueFormat::Text => {
                let text = value.as_str()?;
                // PostgreSQL prints whole-hour offsets without minutes.
                let short = text.len().checked_sub(3).and_then(|i| text.as_bytes().get(i));
                let normalized = if matches!(short, Some(b'+' | b'-')) {
                    format!("{text}:00")
                } else {
                    text.to_owned()
                };
                Ok(Self(normalized.parse()?))
            }
        }
    }
}

impl Decode<'_, Postgres> for Nullable {
    fn decode(value: PgValueRef<'_>) -> Result<Self, BoxDynError> {
        Ok(Self(
            <Option<PgInstant> as Decode<Postgres>>::decode(value)?.map(|t| t.0),
        ))
    }
}
