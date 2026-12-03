//! The Slack side of linking (design/05 §2.10, AUTH-011): a person who ran
//! `fort identity slack link` sends `link <code>` to the app, by DM or as `/fort link <code>`;
//! the code is completed for their Slack account and the reply names the Fort principal. The
//! code never reaches a log.

use std::sync::Arc;

use fort_authn::{LinkError, SlackLinker};
use fort_core::identity::{SlackTeamId, SlackUserId};
use fort_store::repos::IdentityRepo;

use crate::socket::LinkText;

/// The reply to any other text.
pub(crate) const HELP: &str =
    "Send `link <code>` with the code from `fort identity slack link` to link your account.";

/// The reply to one DM or command.
pub(crate) async fn handle(
    linker: &Arc<dyn SlackLinker>,
    identities: &Arc<dyn IdentityRepo>,
    t: &LinkText,
) -> String {
    let text = t.text.trim();
    // `link ` in any letter case, compared on ASCII bytes, so no character is split.
    let Some(code) = text
        .get(..5)
        .filter(|w| w.eq_ignore_ascii_case("link "))
        .and(text.get(5..))
        .map(str::trim)
        .filter(|c| !c.is_empty())
    else {
        return HELP.to_owned();
    };
    let (Ok(team), Ok(user)) = (SlackTeamId::new(&t.team), SlackUserId::new(&t.user)) else {
        return "This message could not be read.".to_owned();
    };
    match linker.complete(code, &team, &user).await {
        Ok(id) => match identities.get_principal(&id).await {
            Ok(Some(p)) => format!("Linked to {}.", p.display),
            _ => "Linked.".to_owned(),
        },
        Err(LinkError::CodeInvalid) => "That code is not valid or has expired.".to_owned(),
        Err(LinkError::AlreadyLinked) => "This Slack account is already linked.".to_owned(),
        Err(LinkError::PrincipalDisabled) => "That Fort account is disabled.".to_owned(),
        Err(LinkError::NotOidcUser) => "Only a person's Fort account can be linked.".to_owned(),
        Err(_) => "Fort could not link the account; try again.".to_owned(),
    }
}
