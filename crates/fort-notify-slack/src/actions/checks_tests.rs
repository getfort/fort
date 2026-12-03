use super::*;

fn press(user: &str, ts: &str) -> Press {
    Press {
        action_id: "arc_approve_once".into(),
        value: String::new(),
        action_ts: format!("{ts}.1"),
        user: user.into(),
        team: "T0FORT".into(),
        channel_id: "C1".into(),
        message_ts: ts.into(),
    }
}

#[test]
fn a_repeat_press_is_seen_once() {
    let mut d = Dedupe::default();
    assert!(d.first(&press("U1", "100")));
    assert!(!d.first(&press("U1", "100")));
    assert!(d.first(&press("U2", "100")), "another person's press");
    assert!(d.first(&press("U1", "101")), "another message");
}

#[test]
fn guests_bots_and_other_teams_may_not_press() {
    let human = UserInfo {
        is_bot: false,
        deleted: false,
        guest: false,
        team_id: "T0FORT".into(),
    };
    assert!(person_may_press(&human, "T0FORT", false));
    for u in [
        UserInfo {
            is_bot: true,
            ..human.clone()
        },
        UserInfo {
            deleted: true,
            ..human.clone()
        },
        UserInfo {
            guest: true,
            ..human.clone()
        },
        UserInfo {
            team_id: "T0OTHER".into(),
            ..human.clone()
        },
    ] {
        assert!(!person_may_press(&u, "T0FORT", false), "{u:?}");
    }
    let guest = UserInfo {
        guest: true,
        ..human
    };
    assert!(person_may_press(&guest, "T0FORT", true), "allow_guests");
}
