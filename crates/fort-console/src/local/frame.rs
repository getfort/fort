//! The frame every local page shares (SPA-659): the console's look on fixed HTML. One stylesheet,
//! served from the embedded assets like the pages' scripts (no new route, CSP unchanged: its
//! `style-src 'self'` allows it, and nothing here is an inline style or a `<style>` block). The
//! stylesheet is the console's own `tokens.css` and `base.css` followed by `local.css`, so the
//! colours and fonts are the console's, not a copy of them, and the pages are light only like it.

/// Where the stylesheet is served, under the embedded assets (`/assets/<name>`).
pub(crate) const STYLE_SHEET: &str = "assets/local-v1.css";

/// The stylesheet: system fonts only, no `@import`, no `url()`.
pub(crate) const STYLE_CSS: &str = concat!(
    include_str!("../../../../console/src/design/tokens.css"),
    "\n",
    include_str!("../../../../console/src/design/base.css"),
    "\n",
    include_str!("local.css"),
);

/// The Fort mark, the console's `FortMark`, inline so it needs no request. Its colours come from
/// the stylesheet's `fort-mark__*` classes.
const MARK: &str = "<svg width=\"32\" height=\"32\" viewBox=\"0 0 32 32\" aria-hidden=\"true\" \
focusable=\"false\" class=\"fort-mark\"><rect width=\"32\" height=\"32\" rx=\"7\" \
class=\"fort-mark__bg\"/><path d=\"M9 9h3v2.5h2V9h4v2.5h2V9h3v5l-1.5 1.5V24h-4.5v-4a2 2 0 0 \
0-4 0v4H10.5v-8.5L9 14z\" class=\"fort-mark__tower\"/></svg>";

/// The card's width: `Narrow` for the forms, `Wide` for a confirmation, which shows a call.
#[derive(Clone, Copy)]
pub(crate) enum Width {
    /// Sign in, passwords and the plain notices.
    Narrow,
    /// A confirmation page, with the call and its arguments.
    Wide,
}

/// The whole page. `title` must already be escaped, and `head` and `inner` are the caller's own
/// markup (anything supplied in them already went through `escape_html`).
pub(crate) fn page(title: &str, head: &str, inner: &str, width: Width) -> String {
    let card = match width {
        Width::Narrow => "fort-local__card",
        Width::Wide => "fort-local__card fort-local__card--wide",
    };
    format!(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>{title}</title>\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <link rel=\"stylesheet\" href=\"/{STYLE_SHEET}\">\n{head}</head>\n\
         <body class=\"fort-local\"><main class=\"{card}\">\n\
         <div class=\"fort-local__brand\">{MARK}<div><div class=\"fort-local__name\">Fort</div>\
         <div class=\"fort-local__tag\">Operator console</div></div></div>\n\
         <h1>{title}</h1>\n{inner}</main></body></html>\n"
    )
}
