use ribergshamra_pkcs12::Pkcs12Limits;

pub(in crate::a1) const MAX_CERTIFICATE_LEN: usize = 64 * 1024;
pub(super) const MAX_INTERMEDIATE_COUNT: usize = 8;
pub(super) const MAX_CHAIN_BYTES: usize = 256 * 1024;
pub(super) const IMPORT_LIMITS: Pkcs12Limits = Pkcs12Limits {
    max_input_len: 1024 * 1024,
    max_password_len: 1024,
    max_salt_len: 64,
    max_iterations: 500_000,
    max_kdf_work: 2_000_000,
    max_content_infos: 8,
    max_bags: 32,
};
