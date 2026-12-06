//! A stored response's header fields as one block: every name and value in
//! one allocation, their end offsets in another. A hit walks the block in
//! place (`Served::fields`), and an entry costs two allocations instead of two
//! per field.

use std::sync::Arc;

#[derive(Clone)]
pub struct StoredFields {
    bytes: Arc<[u8]>,
    /// Per field, in order: where its name ends and where its value ends.
    ends: Arc<[(u32, u32)]>,
}

impl StoredFields {
    /// `None` when the block would pass 4 GiB, which no real head does.
    pub(crate) fn new(fields: &[(&[u8], &[u8])]) -> Option<Self> {
        let total: usize = fields.iter().map(|(n, v)| n.len() + v.len()).sum();
        u32::try_from(total).ok()?;
        let mut bytes = Vec::with_capacity(total);
        let ends = fields
            .iter()
            .map(|(name, value)| {
                bytes.extend_from_slice(name);
                let name_end = bytes.len() as u32; // total fits, checked above
                bytes.extend_from_slice(value);
                (name_end, bytes.len() as u32)
            })
            .collect();
        Some(Self {
            bytes: bytes.into(),
            ends,
        })
    }

    pub fn iter(&self) -> impl ExactSizeIterator<Item = (&[u8], &[u8])> + Clone + '_ {
        let mut start = 0;
        self.ends.iter().map(move |&(name_end, value_end)| {
            let (name_end, value_end) = (name_end as usize, value_end as usize);
            let field = (
                &self.bytes[start..name_end],
                &self.bytes[name_end..value_end],
            );
            start = value_end;
            field
        })
    }

    /// The first value of `name`, compared case-insensitively.
    pub fn get(&self, name: &[u8]) -> Option<&[u8]> {
        self.iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v)
    }

    pub fn len(&self) -> usize {
        self.ends.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }

    /// What the block holds, for the entry's budget.
    pub(crate) fn byte_len(&self) -> usize {
        self.bytes.len() + std::mem::size_of_val(&*self.ends)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields_come_back_in_order_with_empty_names_values_and_repeats() {
        let input: &[(&[u8], &[u8])] = &[
            (b"Content-Type", b"text/html"),
            (b"x-empty", b""),
            (b"Vary", b"Accept"),
            (b"vary", b"Origin"),
        ];
        let stored = StoredFields::new(input).unwrap();
        assert_eq!(stored.iter().collect::<Vec<_>>(), input);
        assert_eq!(stored.get(b"VARY"), Some(b"Accept".as_slice()));
        assert_eq!(stored.get(b"x-empty"), Some(b"".as_slice()));
        assert_eq!(stored.get(b"etag"), None);
        assert!(StoredFields::new(&[]).unwrap().is_empty());
    }
}
