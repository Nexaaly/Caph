//! The shared cache (caph-cache, RFC 9111) driven by request and response
//! sequences an upstream and clients control: Cache-Control, Vary, validators,
//! ages and dates in any combination, with time moving on. No panic, and
//! every hit it serves renders its fields.
#![no_main]

use std::time::{Duration, SystemTime};

use caph_cache::{Cache, Fill, Lookup, Request, ResponseHead};
use caph_fuzz::Bytes;
use libfuzzer_sys::fuzz_target;

const REQUEST_FIELDS: &[&[u8]] = &[
    b"cache-control",
    b"authorization",
    b"cookie",
    b"accept-encoding",
    b"if-none-match",
    b"if-modified-since",
    b"pragma",
    b"range",
];
const RESPONSE_FIELDS: &[&[u8]] = &[
    b"cache-control",
    b"expires",
    b"date",
    b"age",
    b"etag",
    b"last-modified",
    b"vary",
    b"content-length",
    b"set-cookie",
    b"content-encoding",
];
const METHODS: &[&[u8]] = &[b"GET", b"HEAD", b"POST", b"PUT", b"DELETE"];
const STATUSES: &[u16] = &[200, 203, 204, 206, 301, 304, 404, 410, 500, 503];

/// `count` fields named from `names`, with visible-ASCII values.
fn fields(
    bytes: &mut Bytes<'_>,
    names: &[&'static [u8]],
    store: &mut Vec<(&'static [u8], Vec<u8>)>,
) {
    store.clear();
    let count = bytes.u8().unwrap_or(0) % 5;
    for _ in 0..count {
        let name = names[usize::from(bytes.u8().unwrap_or(0)) % names.len()];
        let value = bytes
            .chunk()
            .unwrap_or_default()
            .iter()
            .map(|b| 0x20 + b % 0x5f)
            .collect();
        store.push((name, value));
    }
}

fn fill(fill: Fill<'_>, req: &Request<'_>, head: &ResponseHead<'_>, body: &[u8]) {
    if let Some(mut writer) = fill.begin(req, head) {
        for chunk in body.chunks(7) {
            if !writer.push(chunk) {
                return;
            }
        }
        writer.finish();
    }
}

fuzz_target!(|data: &[u8]| {
    let cache = Cache::new(64 * 1024, 16 * 1024, 2);
    let mut now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let mut bytes = Bytes::new(data);
    let (mut req_fields, mut resp_fields) = (Vec::new(), Vec::new());
    while let Some(op) = bytes.u8() {
        if op % 8 == 7 {
            now += Duration::from_secs(u64::from(bytes.u16().unwrap_or(0)));
            continue;
        }
        let method = METHODS[usize::from(op >> 3) % METHODS.len()];
        let target: Vec<u8> = std::iter::once(b'/')
            .chain(
                bytes
                    .chunk()
                    .unwrap_or_default()
                    .iter()
                    .map(|b| b'a' + b % 26),
            )
            .collect();
        fields(&mut bytes, REQUEST_FIELDS, &mut req_fields);
        let status = STATUSES[usize::from(bytes.u8().unwrap_or(0)) % STATUSES.len()];
        fields(&mut bytes, RESPONSE_FIELDS, &mut resp_fields);
        let body = bytes.chunk().unwrap_or_default();
        let req_list: Vec<(&[u8], &[u8])> = req_fields.iter().map(|(n, v)| (*n, &v[..])).collect();
        let resp_list: Vec<(&[u8], &[u8])> =
            resp_fields.iter().map(|(n, v)| (*n, &v[..])).collect();
        let req = Request {
            method,
            scheme: b"https",
            authority: b"a.test",
            target: &target,
            headers: &req_list,
            now,
        };
        let head = ResponseHead {
            status,
            headers: &resp_list,
            request_time: now,
            response_time: now,
        };
        if op % 8 == 6 {
            cache.observe_head(&req, &head);
            continue;
        }
        match cache.lookup(&req) {
            Lookup::Hit(served) => {
                let computed = served.computed();
                let _ = served.fields(&computed).count();
                let _ = served.status_code();
            }
            Lookup::Stale(stale, slot) => {
                if let Some(served) = stale.while_revalidating(&req) {
                    let _ = served.fields(&served.computed()).count();
                }
                let _ = stale.on_error(&req, Some(500));
                if let Some(slot) = slot {
                    fill(slot, &req, &head, body);
                }
            }
            Lookup::Fill(slot) => fill(slot, &req, &head, body),
            Lookup::Wait(_) | Lookup::Bypass | Lookup::OnlyIfCached => {}
        }
    }
    assert!(
        cache.accounted_bytes() <= 64 * 1024 + 16 * 1024,
        "over budget"
    );
});
