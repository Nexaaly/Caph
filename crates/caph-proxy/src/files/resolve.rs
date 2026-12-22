//! Blocking filesystem resolution, shared representation selection, stable
//! post-read `fstat` verification with bounded retries, and exact range reading.

use std::{io, os::unix::fs::FileExt, path::PathBuf, sync::Arc, time::Instant};

use caph_config::{Coding, Encode, FilesSpec};
use caph_files::{
    Conditions, FileIdentity, Outcome as FileOutcome, ResolvedWithSidecar, Validators, mime,
    resolve::is_precompressed_extension,
};

use super::{
    BUFFER_COMPRESS_LIMIT, MAX_CACHED_FILE, MAX_STABLE_READ_ATTEMPTS, OwnedBody,
    cache::ExistingHint, next_obs_seq, sidecar_slot,
};
use crate::encode;

/// Owned conditional request headers passed to `spawn_blocking` only on cache
/// misses so representation selection and precondition evaluation happen BEFORE
/// any file body bytes are read from disk.
pub(super) struct OwnedConditions {
    pub(super) method: Box<[u8]>,
    pub(super) if_match: Option<Box<str>>,
    pub(super) if_none_match: Option<Box<str>>,
    pub(super) if_modified_since: Option<Box<str>>,
    pub(super) if_unmodified_since: Option<Box<str>>,
    pub(super) range: Option<Box<str>>,
    pub(super) if_range: Option<Box<str>>,
}

impl OwnedConditions {
    pub(super) fn from_head(head: &caph_http::h1::RequestHead) -> OwnedConditions {
        let header = |name: &[u8]| {
            head.header(name)
                .and_then(|v| std::str::from_utf8(v).ok())
                .map(Box::<str>::from)
        };
        OwnedConditions {
            method: Box::from(head.method()),
            if_match: header(b"if-match"),
            if_none_match: header(b"if-none-match"),
            if_modified_since: header(b"if-modified-since"),
            if_unmodified_since: header(b"if-unmodified-since"),
            range: header(b"range"),
            if_range: header(b"if-range"),
        }
    }

    pub(super) fn as_conditions(&self) -> Conditions<'_> {
        Conditions {
            method: &self.method,
            if_match: self.if_match.as_deref(),
            if_none_match: self.if_none_match.as_deref(),
            if_modified_since: self.if_modified_since.as_deref(),
            if_unmodified_since: self.if_unmodified_since.as_deref(),
            range: self.range.as_deref(),
            if_range: self.if_range.as_deref(),
        }
    }
}

pub(super) struct ResolveInput<'a> {
    pub(super) spec: &'a FilesSpec,
    pub(super) path: &'a [u8],
    pub(super) sidecar_cands: &'a [Coding],
    pub(super) conditions: &'a OwnedConditions,
    pub(super) accept_encoding: Option<&'a [u8]>,
    pub(super) encode: Option<&'a Encode>,
    pub(super) can_stream: bool,
    pub(super) hint: Option<Box<ExistingHint>>,
}

pub(super) enum SelectedRep {
    Sidecar {
        coding: Coding,
        id: FileIdentity,
        validators: Validators,
        etag: String,
        last_modified: String,
        body: OwnedBody,
        cacheable: bool,
    },
    Dynamic {
        coding: Coding,
        etag: String,
        last_modified: String,
    },
    Identity {
        etag: String,
        last_modified: String,
    },
}

pub(super) struct LoadedFile {
    pub(super) checked_at: Instant,
    pub(super) start_seq: u64,
    pub(super) done_seq: u64,
    pub(super) rewritten: bool,
    pub(super) base_id: FileIdentity,
    pub(super) base_path: PathBuf,
    pub(super) content_type: &'static str,
    pub(super) base_body: OwnedBody,
    pub(super) base_cacheable: bool,
    pub(super) rep: SelectedRep,
    pub(super) outcome: FileOutcome,
    /// Number of leading entries in `sidecar_cands` confirmed absent or stale
    /// on disk (`0` when sidecars were not probed).
    pub(super) missing_sidecars: usize,
}

pub(super) enum BlockingResult {
    File(Box<LoadedFile>),
    AddSlash,
    RemoveSlash,
    NotFound,
}

pub(super) struct ResolveOutcome {
    pub(super) result: io::Result<BlockingResult>,
    pub(super) done_seq: u64,
}

pub(super) struct RepDecision {
    pub(super) coding: Option<Coding>,
    pub(super) validators: Validators,
    pub(super) outcome: FileOutcome,
}

/// Negotiates dynamic on-the-fly compression identically for `GET` and `HEAD`
/// (RFC 9110 section 9.3.2) so `HEAD` and `GET` emit matching strong ETags on
/// `compress` sites.
pub(super) fn negotiate_dynamic(
    encode: Option<&Encode>,
    can_stream: bool,
    accept_encoding: Option<&[u8]>,
    content_type: &str,
    base_len: u64,
) -> Option<Coding> {
    encode::decide(
        encode,
        encode::RequestInfo {
            method: b"GET",
            streams: can_stream,
            accept_encoding,
        },
        encode::ResponseInfo {
            status: 200,
            content_type: Some(content_type.as_bytes()),
            content_encoding: None,
            cache_control: None,
            length: Some(base_len),
        },
    )
    .coding()
}

/// Evaluates preconditions strictly against a precompressed sidecar's
/// validators without byte-range evaluation (RFC 9110 sections 8.8.3.3,
/// 13.2.2, and 14.2).
pub(super) fn evaluate_sidecar(
    conditions: &Conditions<'_>,
    validators: &Validators,
    sidecar_len: u64,
) -> FileOutcome {
    let no_range = Conditions {
        range: None,
        if_range: None,
        ..*conditions
    };
    caph_files::conditional::evaluate_representation(&no_range, validators, sidecar_len)
}

/// Selects between dynamic compression and identity (including byte ranges),
/// constructs full-`FileIdentity` validators, and evaluates preconditions in
/// one shared helper used by both cache hits and cache misses.
#[allow(clippy::too_many_arguments)]
pub(super) fn select_base_representation(
    base_id: &FileIdentity,
    base_validators: &Validators,
    content_type: &str,
    wants_range: bool,
    conditions: &Conditions<'_>,
    encode: Option<&Encode>,
    can_stream: bool,
    accept_encoding: Option<&[u8]>,
) -> RepDecision {
    if !wants_range
        && let Some(coding) = negotiate_dynamic(
            encode,
            can_stream,
            accept_encoding,
            content_type,
            base_id.len,
        )
    {
        let validators = Validators::for_identity_encoded(base_id, coding.token());
        let no_range = Conditions {
            range: None,
            if_range: None,
            ..*conditions
        };
        let outcome =
            caph_files::conditional::evaluate_representation(&no_range, &validators, base_id.len);
        return RepDecision {
            coding: Some(coding),
            validators,
            outcome,
        };
    }
    let outcome =
        caph_files::conditional::evaluate_representation(conditions, base_validators, base_id.len);
    RepDecision {
        coding: None,
        validators: base_validators.clone(),
        outcome,
    }
}

pub(super) enum BodyLoad {
    Loaded {
        body: OwnedBody,
        cacheable: bool,
    },
    /// Post-read `fstat` differed from `pre_id` (or the file shrank during
    /// reading); caller must retry with fresh metadata rather than publishing
    /// or serving a mismatched snapshot.
    Changed,
}

/// Loads `file` into an [`OwnedBody`] on the blocking thread, reusing a
/// verified `hint_bytes` snapshot when unchanged, skipping disk reads when
/// `!need_body`, returning [`BodyLoad::Changed`] whenever post-read `fstat`
/// differs from `pre_id`, and converting fresh buffers up to `max_buffer`
/// directly to `Arc<[u8]>` off the async worker thread. Cache residency remains
/// gated strictly on `pre_id.len <= MAX_CACHED_FILE`.
pub(super) fn load_body(
    file: std::fs::File,
    pre_id: FileIdentity,
    hint_bytes: Option<Arc<[u8]>>,
    need_body: bool,
    max_buffer: u64,
) -> io::Result<BodyLoad> {
    let cacheable = pre_id.len <= MAX_CACHED_FILE;
    if let Some(bytes) = hint_bytes
        && bytes.len() as u64 == pre_id.len
    {
        return Ok(BodyLoad::Loaded {
            body: OwnedBody::Memory(bytes),
            cacheable,
        });
    }
    if !need_body {
        return Ok(BodyLoad::Loaded {
            body: OwnedBody::Empty,
            cacheable: false,
        });
    }
    if pre_id.len == 0 {
        return Ok(BodyLoad::Loaded {
            body: OwnedBody::Memory(Arc::from([])),
            cacheable: true,
        });
    }
    if pre_id.len <= max_buffer {
        let mut buf = Vec::with_capacity(pre_id.len as usize);
        match read_range_into(&file, 0, pre_id.len as usize, &mut buf) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(BodyLoad::Changed),
            Err(e) => return Err(e),
        }
        let post_id = FileIdentity::from_metadata(&file.metadata()?)?;
        if post_id != pre_id {
            return Ok(BodyLoad::Changed);
        }
        return Ok(BodyLoad::Loaded {
            body: OwnedBody::Memory(Arc::<[u8]>::from(buf)),
            cacheable,
        });
    }
    Ok(BodyLoad::Loaded {
        body: OwnedBody::File(Arc::new(file)),
        cacheable: false,
    })
}

pub(super) fn resolve_and_maybe_read(input: &ResolveInput<'_>) -> ResolveOutcome {
    resolve_and_maybe_read_with_hook(input, |_| {})
}

/// Runs [`resolve_once`] in a bounded retry loop (`MAX_STABLE_READ_ATTEMPTS`)
/// whenever post-read `fstat` detects a concurrent modification. `before_read`
/// is a zero-cost hook (no-op in production) used by unit tests to inject
/// deterministic concurrent in-place edits between open and read.
pub(super) fn resolve_and_maybe_read_with_hook<F>(
    input: &ResolveInput<'_>,
    mut before_read: F,
) -> ResolveOutcome
where
    F: FnMut(usize),
{
    for attempt in 0..MAX_STABLE_READ_ATTEMPTS {
        let start_seq = next_obs_seq();
        match resolve_once(input, start_seq, attempt, &mut before_read) {
            Ok(Some(res)) => {
                let done_seq = match &res {
                    BlockingResult::File(loaded) => loaded.done_seq,
                    _ => next_obs_seq(),
                };
                return ResolveOutcome {
                    result: Ok(res),
                    done_seq,
                };
            }
            Ok(None) => continue, // post-read fstat changed: retry from scratch
            Err(e) => {
                return ResolveOutcome {
                    result: Err(e),
                    done_seq: next_obs_seq(),
                };
            }
        }
    }
    ResolveOutcome {
        result: Err(io::Error::other("file modified concurrently during read")),
        done_seq: next_obs_seq(),
    }
}

fn resolve_once<F>(
    input: &ResolveInput<'_>,
    start_seq: u64,
    attempt: usize,
    before_read: &mut F,
) -> io::Result<Option<BlockingResult>>
where
    F: FnMut(usize),
{
    let checked_at = Instant::now();
    let conditions = input.conditions.as_conditions();
    let head_only = conditions.method == b"HEAD";
    let opts = caph_files::Options {
        root: &input.spec.root,
        try_files: &input.spec.try_files,
        index: &input.spec.index,
    };

    // When GET carries a Range header, resolve the base file first so
    // `selects_range` decides whether an active single range suppresses
    // sidecars (RFC 9110 §13.1.5, §14.2). Invalid ranges, multi-range requests,
    // and failed If-Range still probe and serve precompressed sidecars.
    let (base, sidecar, rewritten, base_id, base_validators, wants_range) = if conditions.method
        == b"GET"
        && conditions.range.is_some()
    {
        let (base, rewritten) =
            match caph_files::resolve::resolve_with_sidecar(&opts, input.path, &[])? {
                ResolvedWithSidecar::File {
                    base, rewritten, ..
                } => (base, rewritten),
                ResolvedWithSidecar::AddSlash => return Ok(Some(BlockingResult::AddSlash)),
                ResolvedWithSidecar::RemoveSlash => return Ok(Some(BlockingResult::RemoveSlash)),
                ResolvedWithSidecar::NotFound => return Ok(Some(BlockingResult::NotFound)),
            };
        let base_id = base.identity();
        let base_validators = Validators::from_identity(&base_id);
        let wants_range =
            caph_files::conditional::selects_range(&conditions, &base_validators, base_id.len);
        let mut sidecar = None;
        if !wants_range
            && base.len > 0
            && !input.sidecar_cands.is_empty()
            && !is_precompressed_extension(&base.path)
        {
            for (idx, &coding) in input.sidecar_cands.iter().enumerate() {
                let Some(ext) = coding.sidecar_ext() else {
                    continue;
                };
                if let Some(open) =
                    caph_files::resolve::open_sidecar(&input.spec.root, &base.path, ext)?
                {
                    if open.len == 0 || open.modified < base.modified {
                        continue;
                    }
                    sidecar = Some((idx, open));
                    break;
                }
            }
        }
        (
            base,
            sidecar,
            rewritten,
            base_id,
            base_validators,
            wants_range,
        )
    } else {
        let mut exts = [""; Coding::ALL.len()];
        let mut ext_n = 0usize;
        for &c in input.sidecar_cands {
            if let Some(ext) = c.sidecar_ext() {
                exts[ext_n] = ext;
                ext_n += 1;
            }
        }
        let (base, sidecar, rewritten) =
            match caph_files::resolve::resolve_with_sidecar(&opts, input.path, &exts[..ext_n])? {
                ResolvedWithSidecar::File {
                    base,
                    sidecar,
                    rewritten,
                } => (base, sidecar, rewritten),
                ResolvedWithSidecar::AddSlash => return Ok(Some(BlockingResult::AddSlash)),
                ResolvedWithSidecar::RemoveSlash => return Ok(Some(BlockingResult::RemoveSlash)),
                ResolvedWithSidecar::NotFound => return Ok(Some(BlockingResult::NotFound)),
            };
        let base_id = base.identity();
        let base_validators = Validators::from_identity(&base_id);
        (base, sidecar, rewritten, base_id, base_validators, false)
    };

    let content_type = mime::content_type(&base.path);
    let hint_base_bytes = input.hint.as_ref().and_then(|h| {
        (h.base_id == base_id)
            .then(|| h.base_bytes.as_ref().map(Arc::clone))
            .flatten()
    });

    // 1. Precompressed sidecar matched.
    if let Some((idx, sc_open)) = sidecar {
        let coding = input.sidecar_cands[idx];
        let sc_id = sc_open.identity();
        let slot = sidecar_slot(coding).expect("sidecar coding has slot");
        let sc_validators = Validators::for_sidecar_identity(&base_id, &sc_id, coding.token());
        let outcome = evaluate_sidecar(&conditions, &sc_validators, sc_id.len);
        let need_body = !head_only && matches!(outcome, FileOutcome::Full);
        let hint_sc_bytes = input.hint.as_ref().and_then(|h| {
            if h.base_id != base_id {
                return None;
            }
            let (hint_sc_id, bytes) = h.sidecars[slot].as_ref()?;
            (*hint_sc_id == sc_id && bytes.len() as u64 == sc_id.len).then(|| Arc::clone(bytes))
        });
        before_read(attempt);
        let (sc_body, sc_cacheable) = match load_body(
            sc_open.file,
            sc_id,
            hint_sc_bytes,
            need_body,
            MAX_CACHED_FILE,
        )? {
            BodyLoad::Loaded { body, cacheable } => (body, cacheable),
            BodyLoad::Changed => return Ok(None),
        };
        let done_seq = next_obs_seq();
        let etag = sc_validators.etag();
        let last_modified = sc_validators.last_modified();
        return Ok(Some(BlockingResult::File(Box::new(LoadedFile {
            checked_at,
            start_seq,
            done_seq,
            rewritten,
            base_id,
            base_path: base.path,
            content_type,
            base_body: OwnedBody::Empty,
            base_cacheable: false,
            rep: SelectedRep::Sidecar {
                coding,
                id: sc_id,
                validators: sc_validators,
                etag,
                last_modified,
                body: sc_body,
                cacheable: sc_cacheable,
            },
            outcome,
            missing_sidecars: idx,
        }))));
    }

    let missing_sidecars =
        if wants_range || base_id.len == 0 || is_precompressed_extension(&base.path) {
            0
        } else {
            input.sidecar_cands.len()
        };

    // 2. Shared base representation selection (dynamic compression vs identity).
    let decision = select_base_representation(
        &base_id,
        &base_validators,
        content_type,
        wants_range,
        &conditions,
        input.encode,
        input.can_stream,
        input.accept_encoding,
    );

    if let Some(coding) = decision.coding {
        let need_body = !head_only && matches!(decision.outcome, FileOutcome::Full);
        before_read(attempt);
        // Buffered dynamic compression reads up to BUFFER_COMPRESS_LIMIT under
        // the same post-read fstat retry loop while keeping cache residency
        // gated strictly at MAX_CACHED_FILE.
        let (base_body, base_cacheable) = match load_body(
            base.file,
            base_id,
            hint_base_bytes,
            need_body,
            BUFFER_COMPRESS_LIMIT,
        )? {
            BodyLoad::Loaded { body, cacheable } => (body, cacheable),
            BodyLoad::Changed => return Ok(None),
        };
        let done_seq = next_obs_seq();
        let etag = decision.validators.etag();
        let last_modified = decision.validators.last_modified();
        return Ok(Some(BlockingResult::File(Box::new(LoadedFile {
            checked_at,
            start_seq,
            done_seq,
            rewritten,
            base_id,
            base_path: base.path,
            content_type,
            base_body,
            base_cacheable,
            rep: SelectedRep::Dynamic {
                coding,
                etag,
                last_modified,
            },
            outcome: decision.outcome,
            missing_sidecars,
        }))));
    }

    let (base_body, base_cacheable) = match decision.outcome {
        FileOutcome::Partial { .. } if !head_only => {
            if let Some(bytes) = hint_base_bytes
                && bytes.len() as u64 == base_id.len
            {
                (OwnedBody::Memory(bytes), true)
            } else {
                // Keep the open file descriptor on cold 206 requests so only
                // the requested slice is read instead of up to MAX_CACHED_FILE.
                (OwnedBody::File(Arc::new(base.file)), false)
            }
        }
        FileOutcome::Full => {
            before_read(attempt);
            match load_body(
                base.file,
                base_id,
                hint_base_bytes,
                !head_only,
                MAX_CACHED_FILE,
            )? {
                BodyLoad::Loaded { body, cacheable } => (body, cacheable),
                BodyLoad::Changed => return Ok(None),
            }
        }
        FileOutcome::Partial { .. }
        | FileOutcome::NotModified
        | FileOutcome::PreconditionFailed
        | FileOutcome::RangeNotSatisfiable => {
            match load_body(base.file, base_id, hint_base_bytes, false, MAX_CACHED_FILE)? {
                BodyLoad::Loaded { body, cacheable } => (body, cacheable),
                BodyLoad::Changed => return Ok(None),
            }
        }
    };
    let done_seq = next_obs_seq();
    let etag = decision.validators.etag();
    let last_modified = decision.validators.last_modified();
    Ok(Some(BlockingResult::File(Box::new(LoadedFile {
        checked_at,
        start_seq,
        done_seq,
        rewritten,
        base_id,
        base_path: base.path,
        content_type,
        base_body,
        base_cacheable,
        rep: SelectedRep::Identity {
            etag,
            last_modified,
        },
        outcome: decision.outcome,
        missing_sidecars,
    }))))
}

/// Reads exactly `len` bytes at `offset` into `buf`, reusing its capacity
/// across chunks, or fails if the file shrank.
pub(super) fn read_range_into(
    file: &std::fs::File,
    offset: u64,
    len: usize,
    buf: &mut Vec<u8>,
) -> io::Result<()> {
    buf.resize(len, 0);
    let mut filled = 0;
    while filled < len {
        match file.read_at(&mut buf[filled..len], offset + filled as u64) {
            Ok(0) => {
                buf.truncate(filled);
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "file shrank while serving",
                ));
            }
            Ok(n) => filled += n,
            Err(e) => {
                buf.truncate(filled);
                return Err(e);
            }
        }
    }
    Ok(())
}
