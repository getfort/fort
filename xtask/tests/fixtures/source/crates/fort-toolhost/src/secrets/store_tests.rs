//! The secret store's own tests may reveal.

async fn roundtrip(store: &Store) {
    let _ = store.reveal().await;
}
