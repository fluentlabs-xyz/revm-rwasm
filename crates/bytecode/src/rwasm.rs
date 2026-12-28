use crate::BytecodeDecodeError;
use core::sync::atomic::{AtomicBool, Ordering};
use primitives::{Bytes, OnceLock, B256};
use rwasm::v2::{DecodeError, Error, Module};
use std::sync::Arc;

/// Rwasm magic number in array form.
pub static RWASM_MAGIC_BYTES: Bytes = primitives::bytes!("ef52");
/// Wasm magic number in array form.
pub static WASM_MAGIC_BYTES: Bytes = primitives::bytes!("0061736d");

/// rWasm bytecode: its raw bytes, and the module that is decoded from them.
///
/// A code [by hash](Self::new_by_hash) says its length and hash without its bytes, and may have none.
#[derive(Clone, Debug)]
pub struct RwasmBytecode {
    /// The module, or why the raw bytes have none, once somebody has asked for it.
    module: OnceLock<Result<Arc<Module>, BytecodeDecodeError>>,
    /// Private, so that whoever reads the bytes does it through [`Self::raw`].
    source: Source,
    /// Cached hash of the original bytecode.
    pub(crate) hash: OnceLock<B256>,
}

/// What a code is made from.
#[derive(Clone)]
enum Source {
    Bytes(Bytes),
    ByHash {
        length: usize,
        bytes: Option<Bytes>,
        /// Whether anybody has asked for the bytes, of this code or of a clone.
        asked: Arc<AtomicBool>,
    },
}

impl core::fmt::Debug for Source {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Bytes(bytes) => bytes.fmt(f),
            Self::ByHash { length, .. } => write!(f, "{length} bytes by their hash"),
        }
    }
}

impl PartialEq for RwasmBytecode {
    fn eq(&self, other: &Self) -> bool {
        self.raw() == other.raw()
    }
}

impl Eq for RwasmBytecode {}

impl RwasmBytecode {
    /// Create a new rWasm module from bytes.
    ///
    /// # Errors
    ///
    /// When the bytes are not one rWasm module, with nothing behind it.
    pub fn new(raw: Bytes) -> Result<Self, BytecodeDecodeError> {
        let bytecode = Self::new_undecoded(raw);
        bytecode.module()?;
        Ok(bytecode)
    }

    /// Takes the bytes of a code without decoding them: [`Self::module`] does, when the code is run.
    ///
    /// DANGER: nothing says that these bytes decode. It is only for bytes that are bound by the
    /// code hash of an account, in a state whose every writer has decoded the code before it was
    /// stored. Bytes from anywhere else go through [`Self::new`].
    pub fn new_undecoded(raw: Bytes) -> Self {
        Self {
            module: OnceLock::new(),
            source: Source::Bytes(raw),
            hash: OnceLock::new(),
        }
    }

    /// Takes the hash and the length of an rWasm code for its bytes. `bytes` are the code's own,
    /// where the caller has them: they change no answer, but without them [`Self::raw`] panics.
    ///
    /// DANGER: nothing here compares the three. That there is a code with this hash, that it begins
    /// with [`RWASM_MAGIC_BYTES`] and has this length must be held by whoever takes the result of
    /// the run.
    pub fn new_by_hash(hash: B256, length: usize, bytes: Option<Bytes>) -> Self {
        let bytecode = Self {
            module: OnceLock::new(),
            source: Source::ByHash {
                length,
                bytes,
                asked: Arc::default(),
            },
            hash: OnceLock::new(),
        };
        let _ = bytecode.hash.set(hash);
        bytecode
    }

    /// Takes a module and the bytes it was decoded from or encodes to.
    pub(crate) fn new_decoded(module: Arc<Module>, raw: Bytes) -> Self {
        let bytecode = Self::new_undecoded(raw);
        let _ = bytecode.module.set(Ok(module));
        bytecode
    }

    /// The module of the raw bytes, decoded by the first call.
    ///
    /// # Errors
    ///
    /// When the bytes are not one rWasm module, with nothing behind it. Code that is to be run and has none must
    /// end the run: an exit code or a halted frame would be a result that no node gives.
    pub fn module(&self) -> Result<&Arc<Module>, BytecodeDecodeError> {
        let decode = || match Module::decode(self.raw()) {
            Ok(module) => Ok(Arc::new(module)),
            Err(Error::Decode(DecodeError::StackForm(version))) => {
                Err(BytecodeDecodeError::RwasmStackForm(version))
            }
            Err(_) => Err(BytecodeDecodeError::MalformedRwasmBinary),
        };
        self.module
            .get_or_init(decode)
            .as_ref()
            .map_err(|error| *error)
    }

    /// Return raw rWasm bytes
    ///
    /// # Panics
    ///
    /// When the code came by its hash and without them.
    #[inline]
    pub fn raw(&self) -> &Bytes {
        match &self.source {
            Source::Bytes(bytes) => bytes,
            Source::ByHash { bytes, asked, .. } => {
                asked.store(true, Ordering::Relaxed);
                bytes.as_ref().unwrap_or_else(|| self.has_no_bytes())
            }
        }
    }

    #[cold]
    fn has_no_bytes(&self) -> ! {
        let hash = self.hash.get().copied().unwrap_or_default();
        panic!("code {hash}: its bytes are asked for, and only its hash is known")
    }

    /// The number of raw bytes.
    #[inline]
    pub(crate) fn len(&self) -> usize {
        match &self.source {
            Source::Bytes(bytes) => bytes.len(),
            Source::ByHash { length, .. } => *length,
        }
    }

    /// Whether the code came by its hash, with its bytes or without: [`Self::new_by_hash`].
    #[inline]
    pub fn is_by_hash(&self) -> bool {
        matches!(self.source, Source::ByHash { .. })
    }

    /// Whether anybody has asked a code that came by its hash for its bytes, or a clone of it.
    pub fn was_asked_for_bytes(&self) -> bool {
        match &self.source {
            Source::Bytes(_) => false,
            Source::ByHash { asked, .. } => asked.load(Ordering::Relaxed),
        }
    }

    /// Where a frame of this code starts. Nobody reads the bytes of an rWasm code there, so it does
    /// not count as asking for them: a code by hash points at the two that every one begins with.
    #[inline]
    pub(crate) fn as_ptr(&self) -> *const u8 {
        match &self.source {
            Source::Bytes(bytes) => bytes.as_ptr(),
            Source::ByHash { .. } => RWASM_MAGIC_BYTES.as_ptr(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Bytecode;
    use primitives::keccak256;
    use rwasm::{
        v2::{Entry, Source},
        ImportLinker,
    };

    /// A module without anything in it.
    fn code() -> (Arc<Module>, Bytes) {
        let wasm = b"\0asm\x01\0\0\0";
        let compiled = Module::compile(
            wasm,
            Entry::AnyOf(&[]),
            1,
            1,
            &ImportLinker::default(),
            None,
            Source::Included,
        )
        .unwrap();
        (Arc::new(compiled.module), compiled.bytes.into())
    }

    #[test]
    fn undecoded_code_is_decoded_only_when_its_module_is_asked_for() {
        let (module, raw) = code();
        let bytecode = Bytecode::new_rwasm_undecoded(raw.clone());
        assert!(bytecode.is_rwasm());
        assert_eq!(bytecode.len(), raw.len());
        assert_eq!(bytecode.original_bytes(), raw);
        assert_eq!(bytecode.hash_slow(), keccak256(&raw));
        assert_eq!(bytecode, Bytecode::new_raw(raw.clone()));

        let Bytecode::Rwasm(code) = &bytecode else {
            panic!("rWasm expected")
        };
        assert_eq!(**code, RwasmBytecode::new(raw).unwrap());
        assert!(
            code.module.get().is_none(),
            "decoded before it was asked for"
        );
        assert_eq!(code.module(), Ok(&module));
        assert!(code.module.get().is_some(), "decoded again by each call");
    }

    #[test]
    fn code_that_does_not_decode_is_an_error_where_it_is_decoded() {
        let error = BytecodeDecodeError::MalformedRwasmBinary;
        let (_, raw) = code();
        let cut = raw.slice(..raw.len() - 1);
        assert_eq!(RwasmBytecode::new(cut.clone()), Err(error));
        assert_eq!(Bytecode::new_raw_checked(cut.clone()), Err(error));
        let undecoded = RwasmBytecode::new_undecoded(cut);
        // the second time from what the first has left
        assert_eq!(undecoded.module(), Err(error));
        assert_eq!(undecoded.module(), Err(error));
    }

    #[test]
    fn a_code_is_one_module_and_nothing_behind_it() {
        let (_, raw) = code();
        let longer: Bytes = [&raw[..], &[0]].concat().into();
        let error = BytecodeDecodeError::MalformedRwasmBinary;
        assert_eq!(RwasmBytecode::new_undecoded(longer).module(), Err(error));
    }

    #[test]
    fn a_module_of_the_stack_form_is_refused_by_name() {
        for version in [1, 3] {
            let code: Bytes = [0xef, 0x52, version, 0].into();
            let error = Bytecode::new_raw_checked(code).unwrap_err();
            assert_eq!(error, BytecodeDecodeError::RwasmStackForm(version));
            assert_eq!(
                error.to_string(),
                format!("a module of the stack form, version {version}; deploy it again")
            );
        }
    }

    const NO_BYTES: &str = "its bytes are asked for, and only its hash is known";

    /// Whether `run` ends for the bytes that `code` does not have.
    fn ends_without_bytes<T>(code: &Bytecode, run: impl FnOnce(&Bytecode) -> T) -> bool {
        let end = std::panic::catch_unwind(core::panic::AssertUnwindSafe(|| drop(run(code))));
        end.is_err_and(|why| {
            let why = why.downcast_ref::<std::string::String>();
            why == Some(&format!("code {}: {NO_BYTES}", code.hash_slow()))
        })
    }

    fn was_asked(code: &Bytecode) -> bool {
        matches!(code, Bytecode::Rwasm(code) if code.was_asked_for_bytes())
    }

    #[test]
    fn code_by_hash_answers_as_its_bytes_do_and_is_not_asked_for_them() {
        let (_, raw) = code();
        let whole = Bytecode::new_rwasm_undecoded(raw.clone());
        assert!(!whole.is_by_hash());
        for bytes in [None, Some(raw.clone())] {
            let code = Bytecode::new_rwasm_by_hash(keccak256(&raw), raw.len(), bytes);
            assert!(code.is_by_hash());
            assert_eq!(code.hash_slow(), whole.hash_slow());
            assert_eq!(code.len(), whole.len());
            assert_eq!(code.is_empty(), whole.is_empty());
            assert_eq!(code.kind(), whole.kind());
            assert_eq!(code.eip7702_address(), None);
            assert!(code.legacy_jump_table().is_none());
            // SAFETY: both point at the two bytes at least that every rWasm code begins with.
            let first = |code: &Bytecode| unsafe { *code.bytecode_ptr().cast::<[u8; 2]>() };
            assert_eq!(first(&code), first(&whole));
            let shown = format!("{code:?}");
            assert!(
                shown.contains(&format!("{} bytes by their hash", raw.len())),
                "{shown}"
            );
            assert!(shown.contains(&whole.hash_slow().to_string()), "{shown}");
            assert!(!was_asked(&code));
        }
    }

    #[test]
    fn whoever_reads_a_code_by_hash_asks_for_its_bytes_or_ends_without_them() {
        use core::hash::Hash;
        let (module, raw) = code();
        let whole = Bytecode::new_rwasm_undecoded(raw.clone());
        let module_of = |code: &Bytecode| match code {
            Bytecode::Rwasm(code) => code.module().cloned(),
            _ => unreachable!(),
        };
        type Read<'a> = &'a dyn Fn(&Bytecode) -> bool;
        let reads: [(&str, Read<'_>); 10] = [
            ("bytecode", &|code| *code.bytecode() == raw),
            ("bytes", &|code| code.bytes() == raw),
            ("bytes_ref", &|code| *code.bytes_ref() == raw),
            ("bytes_slice", &|code| code.bytes_slice() == *raw),
            ("original_bytes", &|code| code.original_bytes() == raw),
            ("original_byte_slice", &|code| {
                code.original_byte_slice() == *raw
            }),
            ("module", &|code| module_of(code).as_ref() == Ok(&module)),
            ("eq", &|code| *code == whole && whole == *code),
            ("cmp", &|code| code.cmp(&whole).is_eq()),
            ("hash", &|code| {
                code.hash(&mut std::collections::hash_map::DefaultHasher::new());
                true
            }),
        ];
        let by_hash = |bytes| Bytecode::new_rwasm_by_hash(whole.hash_slow(), raw.len(), bytes);
        for (name, read) in reads {
            assert!(ends_without_bytes(&by_hash(None), read), "{name}");
            let code = by_hash(Some(raw.clone()));
            let Bytecode::Rwasm(inner) = &code else {
                unreachable!()
            };
            let clones = [
                code.clone(),
                Bytecode::Rwasm(std::sync::Arc::new((**inner).clone())),
            ];
            assert!(read(&code), "{name}");
            assert!(was_asked(&code) && clones.iter().all(was_asked), "{name}");
        }
    }

    #[cfg(feature = "serde")]
    #[test]
    fn serde_asks_a_code_by_hash_for_its_bytes() {
        let (_, raw) = code();
        let hash = keccak256(&raw);
        let whole = serde_json::to_string(&Bytecode::new_raw(raw.clone())).unwrap();
        let none = Bytecode::new_rwasm_by_hash(hash, raw.len(), None);
        assert!(ends_without_bytes(&none, serde_json::to_string));
        let code = Bytecode::new_rwasm_by_hash(hash, raw.len(), Some(raw));
        assert_eq!(serde_json::to_string(&code).unwrap(), whole);
        assert!(was_asked(&code));
    }

    #[cfg(feature = "serde")]
    #[test]
    fn serde_carries_the_bytes_and_reads_no_code_without_a_module() {
        let (_, raw) = code();
        let decoded = serde_json::to_string(&Bytecode::new_raw(raw.clone())).unwrap();
        let undecoded = Bytecode::new_rwasm_undecoded(raw.clone());
        assert_eq!(serde_json::to_string(&undecoded).unwrap(), decoded);
        assert_eq!(
            serde_json::from_str::<Bytecode>(&decoded).unwrap(),
            undecoded
        );

        let cut = Bytecode::new_rwasm_undecoded(raw.slice(..raw.len() - 1));
        let written = serde_json::to_string(&cut).unwrap();
        let error = serde_json::from_str::<Bytecode>(&written).unwrap_err();
        assert_eq!(error.to_string(), "malformed rwasm binary");
    }
}
