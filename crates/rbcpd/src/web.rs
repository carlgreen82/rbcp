//! HTML pages and the embedded web interface. Pages carry no inline script
//! (the content security policy forbids it); behaviour lives in app.js.

use axum::http::header;
use axum::response::IntoResponse;

pub const APP_JS: &str = include_str!("web/app.js");
pub const APP_CSS: &str = include_str!("web/app.css");

pub fn asset(content_type: &'static str, body: &'static str) -> impl IntoResponse {
    ([(header::CONTENT_TYPE, content_type), (header::CACHE_CONTROL, "no-cache")], body)
}

pub fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            c => o.push(c),
        }
    }
    o
}

fn page(title: &str, site: &str, body: &str, script: bool) -> String {
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} · {site}</title>
<link rel="icon" href="data:,">
<link rel="stylesheet" href="/static/app.css">
{js}
</head>
<body>
{body}
</body>
</html>
"#,
        title = esc(title),
        site = esc(site),
        js = if script { r#"<script src="/static/app.js" defer></script>"# } else { "" },
    )
}

pub fn index_page(site: &str) -> String {
    let body = format!(
        r#"<header class="bar">
  <div class="brand"><span class="logo">rbcp</span><span class="site">{site}</span></div>
  <div class="who"><span id="whoami"></span><button id="logout" class="ghost">Sign out</button></div>
</header>
<main>
  <section class="browser">
    <div class="toolbar">
      <nav id="crumbs" aria-label="Location"></nav>
      <div class="actions">
        <button id="newfolder" class="ghost" hidden>New folder</button>
        <label id="pick" class="button" hidden>Upload files<input id="files" type="file" multiple hidden></label>
      </div>
    </div>
    <div id="drop" class="drop">
      <table id="listing"><thead><tr><th>Name</th><th class="num">Size</th><th>Modified</th></tr></thead><tbody></tbody></table>
      <p id="empty" class="muted" hidden>This folder is empty.</p>
      <div id="dropmsg" class="dropmsg">Drop files to upload them here</div>
    </div>
    <p id="error" class="error" role="alert" hidden></p>
    <p class="hint">Large or many files? Use the rbcp client: <code>rbcp login <span class="origin"></span></code>, then
    <code>rbcp -r ./data <span class="origin"></span>/<span class="here"></span></code></p>
  </section>
  <section class="activity">
    <div class="toolbar"><h2>Transfers</h2><label class="small" id="allwrap" hidden><input type="checkbox" id="all"> Everyone's</label></div>
    <ul id="uploads" class="jobs"></ul>
    <ul id="transfers" class="jobs"></ul>
  </section>
</main>"#,
        site = esc(site)
    );
    page("Files", site, &body, true)
}

pub fn login_page(site: &str, sso: Option<&str>, local: bool, return_to: &str, error: Option<&str>) -> String {
    let mut body = format!(
        r#"<main class="narrow"><div class="card"><div class="brand"><span class="logo">rbcp</span><span class="site">{}</span></div><h1>Sign in</h1>"#,
        esc(site)
    );
    if let Some(e) = error {
        body.push_str(&format!(r#"<p class="error" role="alert">{}</p>"#, esc(e)));
    }
    let rt = esc(return_to);
    let rt_q = esc(&url::form_urlencoded::byte_serialize(return_to.as_bytes()).collect::<String>());
    if let Some(label) = sso {
        body.push_str(&format!(r#"<a class="button wide" href="/auth/oidc/start?return_to={rt_q}">{}</a>"#, esc(label)));
    }
    if local {
        if sso.is_some() {
            body.push_str(r#"<p class="or"><span>or</span></p>"#);
        }
        body.push_str(&format!(
            r#"<form method="post" action="/auth/local">
<input type="hidden" name="return_to" value="{rt}">
<label>User name<input name="username" autocomplete="username" required autofocus></label>
<label>Password<input name="password" type="password" autocomplete="current-password" required></label>
<button type="submit" class="{cls} wide">Sign in with password</button>
</form>"#,
            cls = if sso.is_some() { "ghost" } else { "" }
        ));
    }
    if sso.is_none() && !local {
        body.push_str(r#"<p class="muted">No sign-in method is turned on. Ask the administrator to check the server configuration.</p>"#);
    }
    body.push_str("</div></main>");
    page("Sign in", site, &body, false)
}

pub fn cli_consent_page(site: &str, username: &str, label: &str, csrf: &str) -> String {
    let body = format!(
        r#"<main class="narrow"><div class="card">
<div class="brand"><span class="logo">rbcp</span><span class="site">{site}</span></div>
<h1>Allow rbcp client?</h1>
<p><strong>{label}</strong> wants to transfer files as <strong>{user}</strong>.</p>
<p class="muted">Only allow this if you just ran <code>rbcp login</code> yourself. You can sign the client out later with <code>rbcp logout</code>.</p>
<form method="post" action="/auth/cli/approve" class="row">
<input type="hidden" name="csrf" value="{csrf}">
<button type="submit" name="decision" value="deny" class="ghost">Deny</button>
<button type="submit" name="decision" value="allow">Allow</button>
</form></div></main>"#,
        site = esc(site),
        label = esc(label),
        user = esc(username),
        csrf = esc(csrf)
    );
    page("Allow client", site, &body, false)
}

/// For `rbcp login --no-browser`: the code to paste into the terminal.
pub fn cli_code_page(site: &str, code: Option<&str>) -> String {
    let inner = match code {
        Some(c) => format!(
            r#"<h1>Paste this code into rbcp</h1><p class="muted">It works once, within two minutes.</p><p><code class="code">{}</code></p>"#,
            esc(c)
        ),
        None => "<h1>Not allowed</h1><p>The rbcp client was not signed in.</p>".to_string(),
    };
    let body = format!(
        r#"<main class="narrow"><div class="card"><div class="brand"><span class="logo">rbcp</span><span class="site">{}</span></div>{inner}</div></main>"#,
        esc(site)
    );
    page("rbcp client", site, &body, false)
}
