use crate::BytecodeDecodeError;
use primitives::{Bytes, OnceLock, B256};
use rwasm::v2::{DecodeError, Error, Module};
use std::sync::Arc;

/// Rwasm magic number in array form.
pub static RWASM_MAGIC_BYTES: Bytes = primitives::bytes!("ef52");
/// Wasm magic number in array form.
pub static WASM_MAGIC_BYTES: Bytes = primitives::bytes!("0061736d");

/// rWasm bytecode wrapper.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RwasmBytecode {
    /// The module that the raw bytes decode to.
    pub module: Arc<Module>,
    /// Raw rWasm bytes.
    pub raw: Bytes,
    /// Cached hash of the original bytecode.
    pub(crate) hash: OnceLock<B256>,
}

impl RwasmBytecode {
    /// Create a new rWasm module from bytes.
    ///
    /// # Errors
    ///
    /// When the bytes are not one rWasm module, with nothing behind it.
    pub fn new(raw: Bytes) -> Result<Self, BytecodeDecodeError> {
        let module = Module::decode(&raw).map_err(|error| match error {
            Error::Decode(DecodeError::StackForm(version)) => {
                BytecodeDecodeError::RwasmStackForm(version)
            }
            _ => BytecodeDecodeError::MalformedRwasmBinary,
        })?;
        Ok(Self {
            module: Arc::new(module),
            raw,
            hash: OnceLock::new(),
        })
    }

    /// Return raw rWasm bytes
    #[inline]
    pub const fn raw(&self) -> &Bytes {
        &self.raw
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Bytecode;
    use rwasm::{
        v2::{Entry, Source},
        ImportLinker,
    };

    /// The bytes of a module without anything in it.
    fn code() -> Bytes {
        let wasm = b"\0asm\x01\0\0\0";
        let compiled = Module::compile(
            wasm,
            Entry::AnyOf(&[]),
            1,
            1,
            &ImportLinker::default(),
            None,
            Source::Included,
        );
        compiled.unwrap().bytes.into()
    }

    #[test]
    fn a_code_is_one_module_and_nothing_behind_it() {
        let raw = code();
        let code = RwasmBytecode::new(raw.clone()).unwrap();
        assert_eq!(code.module.encode(), raw);
        let longer: Bytes = [&raw[..], &[0]].concat().into();
        let error = BytecodeDecodeError::MalformedRwasmBinary;
        assert_eq!(RwasmBytecode::new(longer), Err(error));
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

    #[cfg(feature = "serde")]
    #[test]
    fn serde_carries_the_bytes_and_reads_no_code_without_a_module() {
        let raw = code();
        let code = Bytecode::new_raw(raw.clone());
        let written = serde_json::to_string(&code).unwrap();
        assert_eq!(serde_json::from_str::<Bytecode>(&written).unwrap(), code);

        let cut = written.replace(&raw.to_string(), &raw.slice(..raw.len() - 1).to_string());
        assert_ne!(cut, written);
        let error = serde_json::from_str::<Bytecode>(&cut).unwrap_err();
        assert_eq!(error.to_string(), "malformed rwasm binary");
    }
}
