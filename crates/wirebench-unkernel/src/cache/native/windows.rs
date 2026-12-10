use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use std::{io, ptr};
use windows_sys::{
    Win32::{
        Foundation::{CloseHandle, ERROR_NOT_FOUND, WAIT_ABANDONED, WAIT_OBJECT_0},
        Security::Credentials::{
            CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredFree, CredReadW,
            CredWriteW,
        },
        System::Threading::{CreateMutexW, ReleaseMutex, WaitForSingleObject},
    },
    core::w,
};

const TARGET: *const u16 = w!("unkernel-rs/native-cache-key/v1");

// Credential Manager scopes generic credentials to the current user, independent
// of the chosen cache directory or the permissions on files in it.
fn read() -> io::Result<Option<hmac::Key>> {
    let mut credential = ptr::null_mut();
    // SAFETY: TARGET is NUL terminated. CredReadW owns the returned allocation.
    if unsafe { CredReadW(TARGET, CRED_TYPE_GENERIC, 0, &mut credential) } == 0 {
        let err = io::Error::last_os_error();
        return if err.raw_os_error() == Some(ERROR_NOT_FOUND as i32) {
            Ok(None)
        } else {
            Err(err)
        };
    }
    // SAFETY: a successful read yields a valid CREDENTIALW until CredFree.
    unsafe {
        let entry = &*credential;
        let key = if entry.CredentialBlobSize == 32 && !entry.CredentialBlob.is_null() {
            let bytes = std::slice::from_raw_parts(entry.CredentialBlob, 32);
            Ok(Some(hmac::Key::new(hmac::HMAC_SHA256, bytes)))
        } else {
            Err(io::Error::other("invalid cache credential"))
        };
        CredFree(credential.cast());
        key
    }
}

fn read_or_create() -> io::Result<hmac::Key> {
    if let Some(key) = read()? {
        return Ok(key);
    }
    let mut bytes = [0; 32];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| io::Error::other("OS entropy unavailable"))?;
    let entry = CREDENTIALW {
        Type: CRED_TYPE_GENERIC,
        TargetName: TARGET.cast_mut(),
        CredentialBlob: bytes.as_mut_ptr(),
        CredentialBlobSize: bytes.len() as u32,
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        ..Default::default()
    };
    // SAFETY: CredWriteW copies the input before returning. All buffers outlive the call.
    if unsafe { CredWriteW(&entry, 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(hmac::Key::new(hmac::HMAC_SHA256, &bytes))
}

pub(super) fn user_key() -> io::Result<hmac::Key> {
    if let Some(key) = read()? {
        return Ok(key);
    }
    // Serialize first-time creation across processes. On contention the caller
    // can compile in memory and leave the existing credential untouched.
    let name = w!("Local\\unkernel-rs-native-cache-key-v1");
    // SAFETY: the name is NUL terminated. This function owns the returned handle.
    let mutex = unsafe { CreateMutexW(ptr::null(), 0, name) };
    if mutex.is_null() {
        return Err(io::Error::last_os_error());
    }
    let result = match unsafe { WaitForSingleObject(mutex, 2_000) } {
        WAIT_OBJECT_0 | WAIT_ABANDONED => {
            let result = read_or_create();
            unsafe { ReleaseMutex(mutex) };
            result
        }
        _ => Err(io::Error::other("cache credential lock unavailable")),
    };
    unsafe { CloseHandle(mutex) };
    result
}
