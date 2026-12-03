//! Explicit selector and per-response confirmation, including legacy-server failure.
#![allow(clippy::unwrap_used)]
mod support;
use fort_proto::v1::{GetToolLogsResponse, get_tool_logs_response::Part};
use support::{Fake, config_dir, run};
const ID: &str = "01JB8Z5Q3W4X6Y7Z8A9BCDEFGT";
#[tokio::test]
async fn cli_startup_confirmation_every_chunk() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    for format in ["table", "json", "yaml"] {
        for sequence in [vec![false], vec![true, false], vec![]] {
            fake.ctl(|c| {
                c.logs = sequence
                    .iter()
                    .map(|yes| GetToolLogsResponse {
                        part: Some(Part::Chunk(if *yes {
                            b"verified\n".to_vec()
                        } else {
                            b"UNCONFIRMED-PAYLOAD".to_vec()
                        })),
                        failed_startup: *yes,
                    })
                    .collect();
            });
            let r = run(
                &cfg,
                &format!("tool logs {ID} --failed-startup -o {format}"),
                "",
                None,
            )
            .await;
            assert_ne!(r.code, 0);
            assert!(!r.out.contains("UNCONFIRMED-PAYLOAD"));
        }
    }
    fake.ctl(|c| {
        c.logs = vec![GetToolLogsResponse {
            part: Some(Part::Chunk(b"empty=true\n".to_vec())),
            failed_startup: true,
        }];
    });
    assert_eq!(
        run(&cfg, &format!("tool logs {ID} --failed-startup"), "", None)
            .await
            .code,
        0
    );
}

#[tokio::test]
async fn cli_startup_quiet_and_heartbeat_only_still_require_confirmation() {
    use fort_proto::v1::Heartbeat;
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    fake.ctl(|c| {
        c.logs = vec![GetToolLogsResponse {
            part: Some(Part::Chunk(b"unverified".to_vec())),
            failed_startup: false,
        }];
    });
    let r = run(
        &cfg,
        &format!("-q tool logs {ID} --failed-startup"),
        "",
        None,
    )
    .await;
    assert_ne!(r.code, 0);
    assert!(r.out.is_empty());
    fake.ctl(|c| {
        c.logs = vec![GetToolLogsResponse {
            part: Some(Part::Heartbeat(Heartbeat::default())),
            failed_startup: false,
        }];
    });
    assert_ne!(
        run(&cfg, &format!("tool logs {ID} --failed-startup"), "", None)
            .await
            .code,
        0
    );
}
