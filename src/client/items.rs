//! The values of a push, each with the name of the object it came from.

use super::notify::Notification;
use crate::axdr::{Data, ScaledValue, Seq, SeqIter, Unit};
use crate::cosem::CaptureObject;
use crate::obis::Obis;

/// One value of a push.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PushItem<'a> {
    /// The object the value came from.
    pub logical_name: Obis,
    /// Which attribute it is. `None` when the meter sent only the name.
    pub attribute: Option<CaptureObject>,
    /// The value as sent.
    pub value: Data<'a>,
    /// The power of ten and the unit, when the meter sent them next to the value.
    pub scaler_unit: Option<(i8, Unit)>,
}

impl PushItem<'_> {
    /// The value with its scaler and unit.
    ///
    /// `None` when it is not a number, or came without a scaler. Many meters leave the
    /// scaler out; then it must be read from the register or taken from the meter's manual.
    #[must_use]
    pub fn scaled(&self) -> Option<ScaledValue> {
        let (scaler, unit) = self.scaler_unit?;
        Some(ScaledValue::new(self.value.as_i64()?, scaler, unit))
    }
}

/// The items of a push, from [`Notification::items`] or [`Notification::items_as`].
#[derive(Debug, Clone)]
pub struct PushItems<'a>(Source<'a>);

#[derive(Debug, Clone)]
enum Source<'a> {
    /// The fields in the order of the descriptors that name them.
    Listed { names: Names<'a>, fields: SeqIter<'a> },
    /// The names stand next to the values.
    Named(SeqIter<'a>),
    /// An event notification.
    One(Option<PushItem<'a>>),
}

#[derive(Debug, Clone)]
enum Names<'a> {
    Sent(SeqIter<'a>),
    Given(core::slice::Iter<'a, CaptureObject>),
}

impl<'a> Notification<'a> {
    /// The values with their names, when the push itself says what they are.
    ///
    /// Three layouts do:
    ///
    /// * the push begins with its own object list, which names every field;
    /// * each value is in a structure behind its name, with or without scaler and unit;
    /// * names and values alternate, with or without scaler and unit.
    ///
    /// One time or text may come before the names, and one after the last value. They have no
    /// name, so they are not among the items; [`Notification::body`] has them. The answer is
    /// `None` unless the *whole* push fits, because a wrong guess would put a value under
    /// another object's name. For those meters use [`Notification::items_as`], or read
    /// [`Notification::body`].
    #[must_use]
    pub fn items(&self) -> Option<PushItems<'a>> {
        let fields = match self {
            Self::Event(n) => {
                let a = n.descriptor;
                let object = CaptureObject::new(a.class_id, a.instance_id, a.attribute_id, 0);
                return Some(PushItems(Source::One(Some(PushItem::listed(object, n.value)))));
            }
            Self::Data(n) => n.body.as_seq()?,
        };
        listed(fields).or_else(|| named(fields))
    }

    /// The values under the names in `layout`, for a push that carries no names.
    ///
    /// `layout` names every field in order, as the meter's push object list does. The answer
    /// is `None` when the number of fields differs. A meter that sends several kinds of push
    /// can be read by trying the layout of each, if they differ in length.
    ///
    /// Nothing in such a push shows that the layout is the right one. If somebody changes
    /// the list in the meter to another of the same length, the names are wrong.
    #[must_use]
    pub fn items_as(&self, layout: &'a [CaptureObject]) -> Option<PushItems<'a>> {
        let Self::Data(n) = self else { return None };
        let fields = n.body.as_structure()?;
        (fields.len() == layout.len() && fields.iter().all(|f| f.is_ok()))
            .then(|| PushItems(Source::Listed { names: Names::Given(layout.iter()), fields: fields.iter() }))
    }
}

impl<'a> PushItem<'a> {
    const fn listed(object: CaptureObject, value: Data<'a>) -> Self {
        Self { logical_name: object.logical_name, attribute: Some(object), value, scaler_unit: None }
    }
}

/// A push whose first field is the push object list. The list's first entry is itself.
fn listed(fields: Seq<'_>) -> Option<PushItems<'_>> {
    let mut values = fields.iter();
    let list = values.next()?.ok()?.as_array()?;
    let mut names = list.iter();
    let itself = CaptureObject::from_data(&names.next()?.ok()?).ok()?;
    let sound = (itself.class_id, itself.attribute_index) == (40, 2)
        && list.len() == fields.len()
        && names.clone().all(|n| n.is_ok_and(|n| CaptureObject::from_data(&n).is_ok()))
        && values.clone().all(|v| v.is_ok());
    sound.then_some(PushItems(Source::Listed { names: Names::Sent(names), fields: values }))
}

/// A push with a name next to every value.
fn named(fields: Seq<'_>) -> Option<PushItems<'_>> {
    let mut rest = fields.iter();
    let first = rest.clone().next()?.ok()?;
    if is_remark(&first) {
        rest.next();
    }
    let mut check = rest.clone();
    let mut count = 0usize;
    loop {
        skip_nulls(&mut check);
        if check.len() == 0 {
            break;
        }
        let last = check.len() == 1 && check.clone().next()?.is_ok_and(|d| is_remark(&d));
        if last {
            break;
        }
        next_named(&mut check)?;
        count = count.saturating_add(1);
    }
    (count > 0).then_some(PushItems(Source::Named(rest)))
}

/// A time or a text without a name. A number would rather be a value whose name comes after
/// it, which is a layout this does not read.
fn is_remark(d: &Data<'_>) -> bool {
    matches!(d, Data::OctetString(_) | Data::VisibleString(_) | Data::DateTime(_)) && name(d).is_none()
}

/// Text of six characters is no name: value group A has four bits.
fn name(d: &Data<'_>) -> Option<Obis> {
    d.as_obis().filter(|o| o.0[0] < 16)
}

fn scaler_unit(d: &Data<'_>) -> Option<(i8, Unit)> {
    let s = d.as_structure().filter(|s| s.len() == 2)?;
    match (s.get(0).ok()?, s.get(1).ok()?) {
        (Data::Integer(scaler), Data::Enum(unit)) => Some((scaler, Unit(unit))),
        _ => None,
    }
}

/// Kamstrup sends null for both the name and the value of a phase the meter does not have.
fn skip_nulls(fields: &mut SeqIter<'_>) {
    while matches!(fields.clone().next(), Some(Ok(Data::Null))) {
        fields.next();
    }
}

/// Read one entry. `None` when there is none, or when something else is there.
fn next_named<'a>(fields: &mut SeqIter<'a>) -> Option<PushItem<'a>> {
    skip_nulls(fields);
    let first = fields.next()?.ok()?;
    if let Some(entry) = first.as_structure() {
        let logical_name = name(&entry.get(0).ok()?)?;
        let value = entry.get(1).ok()?;
        let scaler_unit = match entry.len() {
            2 => None,
            3 => Some(scaler_unit(&entry.get(2).ok()?)?),
            _ => return None,
        };
        return Some(PushItem { logical_name, attribute: None, value, scaler_unit });
    }
    let logical_name = name(&first)?;
    // Two names in a row: which of them has the next value is anybody's guess.
    let value = fields.next()?.ok().filter(|v| name(v).is_none())?;
    let scaler_unit = fields.clone().next().and_then(|d| scaler_unit(&d.ok()?));
    if scaler_unit.is_some() {
        fields.next();
    }
    Some(PushItem { logical_name, attribute: None, value, scaler_unit })
}

impl<'a> Iterator for PushItems<'a> {
    type Item = PushItem<'a>;

    // Everything was checked before the iterator was handed out, so no error is lost here.
    fn next(&mut self) -> Option<PushItem<'a>> {
        match &mut self.0 {
            Source::Listed { names, fields } => {
                let object = match names {
                    Names::Sent(list) => CaptureObject::from_data(&list.next()?.ok()?).ok()?,
                    Names::Given(list) => *list.next()?,
                };
                Some(PushItem::listed(object, fields.next()?.ok()?))
            }
            Source::Named(fields) => next_named(fields),
            Source::One(item) => item.take(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::axdr::DataBuf;
    use crate::codec::{Decode, Encode};
    use crate::xdlms::{DataNotification, LongInvokeId, OptionalDateTime};
    use alloc::vec;
    use alloc::vec::Vec;

    const POWER: [u8; 6] = [1, 0, 1, 7, 0, 255];
    const ENERGY: [u8; 6] = [1, 0, 1, 8, 0, 255];

    fn octets(b: &[u8]) -> DataBuf {
        DataBuf::OctetString(b.to_vec())
    }
    fn number(n: u16) -> DataBuf {
        DataBuf::LongUnsigned(n)
    }
    fn watt() -> DataBuf {
        DataBuf::Structure(vec![DataBuf::Integer(-1), DataBuf::Enum(27)])
    }
    fn entry(class: u16, name: [u8; 6], attribute: i8) -> DataBuf {
        DataBuf::Structure(vec![number(class), octets(&name), DataBuf::Integer(attribute), number(0)])
    }

    /// Name, value and whether a scaler came with it, for every item.
    fn read(fields: Vec<DataBuf>, layout: Option<&[CaptureObject]>) -> Option<Vec<([u8; 6], i64, bool)>> {
        let mut body = Vec::new();
        DataBuf::Structure(fields).encode(&mut body).unwrap();
        let body = Data::from_bytes(&body).unwrap();
        let n = Notification::Data(DataNotification {
            long_invoke_id: LongInvokeId(1),
            date_time: OptionalDateTime(None),
            body,
        });
        let items = match layout {
            Some(layout) => n.items_as(layout),
            None => n.items(),
        }?;
        Some(
            items
                .map(|i| (i.logical_name.0, i.value.as_i64().unwrap_or(-1), i.scaler_unit.is_some()))
                .collect(),
        )
    }

    #[test]
    fn names_next_to_values_are_read_in_every_mixture() {
        let time = || octets(&[7; 12]);
        let pair = DataBuf::Structure(vec![octets(&POWER), number(5)]);
        let triple = DataBuf::Structure(vec![octets(&ENERGY), number(6), watt()]);
        let expected = Some(vec![(POWER, 5, false), (ENERGY, 6, true)]);
        assert_eq!(read(vec![pair.clone(), triple.clone()], None), expected);
        let nulls = || [DataBuf::Null, DataBuf::Null];
        let padded =
            [&[time(), pair.clone()][..], &nulls(), core::slice::from_ref(&triple), &nulls()].concat();
        assert_eq!(read(padded, None), expected);
        assert_eq!(read(vec![time(), pair, octets(&ENERGY), number(6), watt()], None), expected);
        assert_eq!(read(vec![time(), octets(&POWER), number(5), triple, octets(b"123456")], None), expected);
    }

    #[test]
    fn a_push_that_does_not_fit_as_a_whole_has_no_items() {
        let (p, e) = (|| octets(&POWER), || octets(&ENERGY));
        for fields in [
            vec![],
            vec![number(5), number(6)],
            vec![octets(b"KFM_001"), number(5)],
            // The value stands before its name.
            vec![number(5), p(), number(6), e()],
            // A name without a value, at the end and in the middle.
            vec![p(), number(5), e()],
            vec![p(), e(), number(5)],
            // A number that belongs to nothing.
            vec![p(), number(5), number(6), e(), number(7)],
            vec![DataBuf::Structure(vec![p(), number(5), number(6)])],
            vec![DataBuf::Structure(vec![p()])],
        ] {
            assert_eq!(read(fields.clone(), None), None, "{fields:?}");
        }
    }

    #[test]
    fn a_list_names_the_fields_only_if_it_is_a_push_list_of_the_same_length() {
        let push = |first: DataBuf, more: Vec<DataBuf>| {
            let mut fields = vec![DataBuf::Array(vec![first, entry(3, POWER, 2), entry(3, POWER, 3)])];
            fields.extend(more);
            read(fields, None)
        };
        let itself = || entry(40, [0, 8, 25, 9, 0, 255], 2);
        let expected = vec![(POWER, 5, false), (POWER, -1, false)];
        assert_eq!(push(itself(), vec![number(5), watt()]), Some(expected));
        assert_eq!(push(itself(), vec![number(5)]), None);
        assert_eq!(push(itself(), vec![number(5), watt(), number(6)]), None);
        assert_eq!(push(entry(7, ENERGY, 2), vec![number(5), watt()]), None);
    }

    #[test]
    fn a_given_layout_must_name_every_field() {
        let layout = [CaptureObject::new(3, Obis(POWER), 2, 0), CaptureObject::new(3, Obis(ENERGY), 2, 0)];
        let fields = || vec![number(5), number(6)];
        assert_eq!(read(fields(), Some(&layout)), Some(vec![(POWER, 5, false), (ENERGY, 6, false)]));
        assert_eq!(read(fields(), Some(&layout[..1])), None);
        assert_eq!(read(vec![number(5)], Some(&layout)), None);
    }
}
