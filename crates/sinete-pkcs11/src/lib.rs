//! PKCS#11 module (phase 4).
//!
//! Same role as the Windows KSP for programs that load PKCS#11 modules on
//! Windows, macOS and Linux. Signing requests go to the local agent; the key
//! never leaves the server.
