mod ingest;
mod pairing;
mod path_health;
mod senders;
pub mod session;
pub mod spool;
mod supervisor;

pub use session::{LumaMobileClient, MobileTestOptions};

#[cfg(target_os = "android")]
mod android_jni_bridge {
    use std::sync::{Arc, RwLock, Weak};

    use crate::mobile_client::ingest::MediaIngest;

    static ACTIVE_INGEST: RwLock<Option<Weak<MediaIngest>>> = RwLock::new(None);

    pub(crate) fn register_active_ingest(ingest: &Arc<MediaIngest>) {
        *ACTIVE_INGEST.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::downgrade(ingest));
    }

    pub(crate) fn unregister_active_ingest(ingest: &Arc<MediaIngest>) {
        let mut guard = ACTIVE_INGEST.write().unwrap_or_else(|e| e.into_inner());
        if let Some(ref weak) = *guard
            && weak.upgrade().is_none_or(|cur| Arc::ptr_eq(&cur, ingest))
        {
            *guard = None;
        }
    }

    pub(crate) fn active_ingest() -> Option<Arc<MediaIngest>> {
        ACTIVE_INGEST
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .and_then(Weak::upgrade)
    }
}

#[cfg(target_os = "android")]
pub(crate) use android_jni_bridge::{
    active_ingest, register_active_ingest, unregister_active_ingest,
};
