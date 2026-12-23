//! The page's DOM as the library reads it: `DOM.getDocument` with `pierce` (frames of the same process, open and closed
//! shadow roots; spike 8.0 found every password and one-time-code field this way), the classification of secret
//! fields, and the functions the library runs on an element (`Runtime.callFunctionOn`). No function here is exposed to
//! an agent: the first version has no tool that runs a script in the page.

use crate::error::SecretKind;
use serde::Serialize;
use serde_json::Value;
use std::collections::HashMap;

/// Where a field is, relative to its target's document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum FrameKind {
    /// The tab's own document.
    Main,
    /// A frame rendered in the same process as its parent (its document is inside the parent's DOM).
    SameProcessFrame,
    /// A frame rendered in another process (a cross-site frame: its own protocol target).
    CrossProcessFrame,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ShadowKind {
    Open,
    Closed,
}

/// A form control found in a document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Control {
    pub backend: i64,
    /// `INPUT`, `TEXTAREA`, `SELECT`.
    pub tag: String,
    pub attrs: HashMap<String, String>,
    /// Inside a same-process frame of the walked document.
    pub in_frame: bool,
    /// The innermost shadow root around it.
    pub shadow: Option<ShadowKind>,
}

fn attrs_of(n: &Value) -> HashMap<String, String> {
    let a = n.get("attributes").and_then(Value::as_array).cloned().unwrap_or_default();
    a.chunks(2)
        .filter_map(|p| Some((p.first()?.as_str()?.to_ascii_lowercase(), p.get(1)?.as_str().unwrap_or_default().to_owned())))
        .collect()
}

/// Every `INPUT`, `TEXTAREA` and `SELECT` under a `DOM.getDocument(depth -1, pierce)` root.
pub fn controls(root: &Value) -> Vec<Control> {
    let mut out = Vec::new();
    let mut stack: Vec<(&Value, bool, Option<ShadowKind>)> = vec![(root, false, None)];
    while let Some((n, in_frame, shadow)) = stack.pop() {
        let tag = n.get("nodeName").and_then(Value::as_str).unwrap_or_default();
        if matches!(tag, "INPUT" | "TEXTAREA" | "SELECT") {
            if let Some(b) = n.get("backendNodeId").and_then(Value::as_i64) {
                out.push(Control { backend: b, tag: tag.to_owned(), attrs: attrs_of(n), in_frame, shadow });
            }
        }
        if let Some(d) = n.get("contentDocument") {
            stack.push((d, true, None));
        }
        for sr in n.get("shadowRoots").and_then(Value::as_array).into_iter().flatten() {
            let k = if sr.get("shadowRootType").and_then(Value::as_str) == Some("closed") { ShadowKind::Closed } else { ShadowKind::Open };
            // User-agent shadow roots (inside inputs themselves) hold no controls of the page.
            if sr.get("shadowRootType").and_then(Value::as_str) == Some("user-agent") {
                continue;
            }
            stack.push((sr, in_frame, Some(k)));
        }
        // (A template's content is inert and not walked.)
        for c in n.get("children").and_then(Value::as_array).into_iter().flatten().rev() {
            stack.push((c, in_frame, shadow));
        }
    }
    out
}

/// Whether a control is a password or one-time-code field: `type=password`, or an `autocomplete` token
/// `current-password`, `new-password` or `one-time-code`.
pub fn secret_kind(tag: &str, attrs: &HashMap<String, String>) -> Option<SecretKind> {
    if tag != "INPUT" {
        return None;
    }
    let ac = attrs.get("autocomplete").map(|s| s.to_ascii_lowercase()).unwrap_or_default();
    let tokens: Vec<&str> = ac.split_whitespace().collect();
    if tokens.contains(&"one-time-code") {
        return Some(SecretKind::OneTimeCode);
    }
    if attrs.get("type").is_some_and(|t| t.eq_ignore_ascii_case("password")) || tokens.contains(&"current-password") || tokens.contains(&"new-password") {
        return Some(SecretKind::Password);
    }
    None
}

/// SHA-256 in the page's script (the Web Crypto API exists only in secure contexts, and an administration panel on
/// plain HTTP is not one). Input: a string of byte values below 256.
const SHA256_JS: &str = "function sha256(ascii){function rr(v,a){return (v>>>a)|(v<<(32-a))}var mp=Math.pow,mw=mp(2,32),result='',words=[],bl=ascii.length*8,hash=[],k=[],pc=0,ic={},i,j;for(var c=2;pc<64;c++){if(!ic[c]){for(i=0;i<313;i+=c){ic[i]=c}hash[pc]=(mp(c,.5)*mw)|0;k[pc++]=(mp(c,1/3)*mw)|0}}ascii+='\\x80';while(ascii.length%64-56)ascii+='\\x00';for(i=0;i<ascii.length;i++){j=ascii.charCodeAt(i);if(j>>8)return '';words[i>>2]|=j<<((3-i)%4)*8}words[words.length]=((bl/mw)|0);words[words.length]=bl;for(j=0;j<words.length;){var w=words.slice(j,j+=16),oh=hash;hash=hash.slice(0,8);for(i=0;i<64;i++){var w15=w[i-15],w2=w[i-2],a=hash[0],e=hash[4];var t1=hash[7]+(rr(e,6)^rr(e,11)^rr(e,25))+((e&hash[5])^((~e)&hash[6]))+k[i]+(w[i]=(i<16)?w[i]:(w[i-16]+(rr(w15,7)^rr(w15,18)^(w15>>>3))+w[i-7]+(rr(w2,17)^rr(w2,19)^(w2>>>10)))|0);var t2=(rr(a,2)^rr(a,13)^rr(a,22))+((a&hash[1])^(a&hash[2])^(hash[1]&hash[2]));hash=[(t1+t2)|0].concat(hash);hash[4]=(hash[4]+t1)|0}for(i=0;i<8;i++){hash[i]=(hash[i]+oh[i])|0}}for(i=0;i<8;i++){for(j=3;j+1;j--){var b=(hash[i]>>(j*8))&255;result+=((b<16)?0:'')+b.toString(16)}}return result}";

/// Run on a control: `{h, empty}`, the SHA-256 of its state (value, and the checked state of a box) and whether the
/// value is empty. The value does not leave the page.
pub fn hash_function() -> String {
    format!(
        "function(){{{SHA256_JS}const el=this;let v='';\
         if(el.type==='checkbox'||el.type==='radio'){{v=(el.checked?'1':'0')+el.value}}\
         else if(el.tagName==='SELECT'){{v=[...el.options].map(o=>o.selected?'1':'0').join('')}}\
         else{{v=String(el.value??'')}}\
         return {{h:sha256(unescape(encodeURIComponent(v))),empty:(el.tagName==='SELECT'?false:String(el.value??'')==='')}}}}"
    )
}

/// Run on a `<select>`: its options (an option is disabled also through a disabled `<optgroup>`).
pub const SELECT_OPTIONS_JS: &str = "function(){const el=this;if(el.tagName!=='SELECT')return null;\
    return {multiple:el.multiple,options:[...el.options].map(o=>({label:o.label,value:o.value,selected:o.selected,disabled:o.matches(':disabled')}))}}";

/// Run on a `<select>` with (kind, wanted): finds the option by `index`, `value` or `label` (exact, then trimmed and
/// case-insensitive) without changing anything. Returns `{error:'not_select'}`, `{error:'no_option'}`,
/// `{error:'disabled_select'}`, `{error:'disabled_option',label}`, or `{index,label,multiple,already,open}` where
/// `already` says the option is the whole selection now and `open` that the browser's own list of the drop-down is
/// open (the `:open` pseudo-class; a browser without it answers false). An option is disabled also through a disabled `<optgroup>`
/// (`:disabled` covers both; the `disabled` property does not).
pub const SELECT_FIND_JS: &str = "function(kind,wanted){const el=this;if(el.tagName!=='SELECT')return {error:'not_select'};const o=[...el.options];let i=-1;\
    if(kind==='index'){i=(wanted>=0&&wanted<o.length)?wanted:-1}\
    else if(kind==='value'){i=o.findIndex(x=>x.value===wanted)}\
    else{i=o.findIndex(x=>x.label===wanted);if(i<0){const w=String(wanted).trim().toLowerCase();i=o.findIndex(x=>x.label.trim().toLowerCase()===w)}}\
    if(i<0)return {error:'no_option'};if(el.matches(':disabled'))return {error:'disabled_select'};\
    if(o[i].matches(':disabled'))return {error:'disabled_option',label:o[i].label};\
    const already=el.multiple?(o[i].selected&&el.selectedOptions.length===1):el.selectedIndex===i;\
    let open=false;try{open=el.matches(':open')}catch(x){}\
    return {index:i,label:o[i].label,multiple:el.multiple,already,open}}";

/// Run on a `<select>` with an index: makes that option the selection by script, which fires no event. Used only to
/// put the selection next to the wanted option before the one trusted key press that moves onto it (see
/// `WebSession::select_option`).
pub const SELECT_PRESET_JS: &str = "function(i){this.selectedIndex=i}";

/// Run on a `<select>` with an index: whether that option is now the whole selection, and the labels selected.
pub const SELECT_CHECK_JS: &str = "function(i){const el=this;const s=[...el.selectedOptions].map(x=>x.label);\
    return {ok:el.multiple?(!!el.options[i]&&el.options[i].selected&&s.length===1):el.selectedIndex===i,selected:s}}";

/// Run on an editable element: selects all its content, so the next inserted text replaces it.
pub const SELECT_ALL_JS: &str = "function(){if(typeof this.select==='function'){this.select()}else{const r=document.createRange();\
    r.selectNodeContents(this);const s=getSelection();s.removeAllRanges();s.addRange(r)}}";

/// The state of the field `e`: what it is and where ([`crate::FieldState`]).
macro_rules! field_state {
    () => {
        "const d=e.ownerDocument,w=d.defaultView,s={tag:e.tagName.toLowerCase(),input_type:String(e.type||''),\
         autocomplete:e.getAttribute('autocomplete')||'',site:'',origin:'',isolated:isolated,top:isolated?!!w&&w===w.top:window===window.top};\
         const l=isolated?w&&w.location:location;if(l){s.site=l.origin!=='null'?l.origin:l.protocol==='about:'?l.protocol+l.pathname:l.protocol;s.origin=isolated?w.origin:s.site}"
    };
}

/// Run on a field with (whether this is a world of our own): its [`crate::FieldState`]. In the page's own world only
/// the script's own `location` is asked for the origin (the browser runs it in the field's frame): a page can put other
/// objects in the place of `window.origin` and `document.defaultView`, not of that, nor of `window` and `window.top`.
pub const FIELD_STATE_JS: &str = concat!("function(isolated){const e=this;", field_state!(), "return s}");

/// Run on a field with (text, the expected [`crate::FieldState`]): replaces its content by the text. Returns `null`, or why
/// nothing was inserted: `changed` (the field is another one now), `focus` (it does not take the focus: it left the page,
/// or a handler of the page moved the focus on), `refused` (the browser did not insert).
///
/// One script task, so no timer of the page, no other protocol call and no input of the user comes between the check and
/// the insertion. `Input.insertText` writes into whatever has the focus when it arrives: with the check before it, a
/// page that moved the focus a moment later got the password in a visible field (job-nwb8). The page sees the same
/// trusted `input` event. Closed shadow roots are followed from the element outwards.
pub const FILL_JS: &str = concat!(
    "function(text,x){const e=this,isolated=x.isolated;",
    field_state!(),
    "const changed=()=>e.tagName.toLowerCase()!==x.tag||String(e.type||'')!==x.input_type||(e.getAttribute('autocomplete')||'')!==x.autocomplete;\
     if(changed()||s.origin!==x.origin||s.site!==x.site)return 'changed';\
     e.focus();e.select();if(changed())return 'changed';\
     if(!e.isConnected)return 'focus';\
     for(let n=e;n;){const r=n.getRootNode();if(r.activeElement!==n)return 'focus';n=r.host}\
     if(text===''){d.execCommand('delete');return null}\
     return d.execCommand('insertText',false,text)?null:'refused'}"
);

/// Evaluated in a document: the focused `<select>`, following open shadow roots and same-process frames (a closed
/// shadow root cannot be followed from the page's script); `'frame'` when the focus is in a cross-process frame (asked
/// separately); `null` otherwise. (A headless page has no window focus, so `document.hasFocus()` is not used.)
pub const FOCUSED_SELECT_JS: &str = "(()=>{let e=document.activeElement;\
    while(e){if(e.shadowRoot&&e.shadowRoot.activeElement){e=e.shadowRoot.activeElement;continue}\
    if(e.tagName==='IFRAME'){let d=null;try{d=e.contentDocument}catch(x){}if(d&&d.activeElement){e=d.activeElement;continue}}break}\
    return e&&e.tagName==='SELECT'?e:(e&&e.tagName==='IFRAME'?'frame':null)})()";

/// Evaluated in a document: the focused element, following open shadow roots and same-process frames as
/// [`FOCUSED_SELECT_JS`] does; `'frame'` when the focus is in a cross-process frame; `null` when nothing but the
/// document's body has the focus. Added for the tool layer's gate (8.2): a key goes to this element.
pub const FOCUSED_JS: &str = "(()=>{let e=document.activeElement;\
    while(e){if(e.shadowRoot&&e.shadowRoot.activeElement){e=e.shadowRoot.activeElement;continue}\
    if(e.tagName==='IFRAME'){let d=null;try{d=e.contentDocument}catch(x){}if(d&&d.activeElement){e=d.activeElement;continue}return 'frame'}break}\
    return (!e||e.tagName==='BODY'||e.tagName==='HTML')?null:e})()";

/// Run on a field: the button that Enter in it would submit its form with (the form's default button: its first
/// submit button), or `null` when Enter does not submit through a button (not an `<input>` of a text-like kind, no
/// form, no submit button). Added for the tool layer's gate (8.2).
pub const DEFAULT_BUTTON_JS: &str = "function(){const el=this;if(el.tagName!=='INPUT')return null;\
    const t=(el.type||'').toLowerCase();if(['checkbox','radio','button','submit','reset','image','file','color','range','hidden'].includes(t))return null;\
    const f=el.form;if(!f)return null;\
    for(const c of f.elements){const k=(c.getAttribute('type')||'').toLowerCase();\
    if(c.tagName==='BUTTON'&&(k===''||k==='submit'))return c;if(c.tagName==='INPUT'&&(k==='submit'||k==='image'))return c}\
    return null}";

/// Whether a protocol error means the element (or its document) is gone.
pub fn is_gone_message(m: &str) -> bool {
    [
        "No node with given id found",
        "No node found for given backend id",
        "Could not find node with given id",
        "Node is detached from document",
        "Cannot find context with specified id",
        "Node with given id does not belong to the document",
        "Cannot find object with id",
    ]
    .iter()
    .any(|p| m.contains(p))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn input(b: i64, attrs: &[&str]) -> Value {
        json!({"nodeName": "INPUT", "backendNodeId": b, "attributes": attrs})
    }

    #[test]
    fn classifies_secret_fields() {
        let a = |pairs: &[(&str, &str)]| pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect::<HashMap<_, _>>();
        assert_eq!(secret_kind("INPUT", &a(&[("type", "PASSWORD")])), Some(SecretKind::Password));
        assert_eq!(secret_kind("INPUT", &a(&[("autocomplete", "one-time-code")])), Some(SecretKind::OneTimeCode));
        assert_eq!(secret_kind("INPUT", &a(&[("type", "password"), ("autocomplete", "section-x one-time-code")])), Some(SecretKind::OneTimeCode));
        assert_eq!(secret_kind("INPUT", &a(&[("autocomplete", "current-password")])), Some(SecretKind::Password));
        assert_eq!(secret_kind("INPUT", &a(&[("type", "text"), ("autocomplete", "username")])), None);
        assert_eq!(secret_kind("TEXTAREA", &a(&[("autocomplete", "one-time-code")])), None);
    }

    #[test]
    fn walks_frames_and_shadow_roots() {
        let doc = json!({"nodeName": "#document", "children": [{"nodeName": "HTML", "children": [
            input(2, &["type", "password", "id", "mainpw"]),
            {"nodeName": "IFRAME", "contentDocument": {"nodeName": "#document", "children": [input(8, &["type", "password"]), input(9, &["autocomplete", "one-time-code"])]}},
            {"nodeName": "SPAN", "shadowRoots": [{"nodeName": "#document-fragment", "shadowRootType": "open", "children": [input(3, &["type", "password"])]}]},
            {"nodeName": "SPAN", "shadowRoots": [{"nodeName": "#document-fragment", "shadowRootType": "closed", "children": [input(4, &["type", "password"]), input(5, &["autocomplete", "one-time-code"])]}]},
            {"nodeName": "INPUT", "backendNodeId": 6, "attributes": ["type", "text"], "shadowRoots": [{"shadowRootType": "user-agent", "children": [input(99, &[])]}]},
            {"nodeName": "TEXTAREA", "backendNodeId": 7},
        ]}]});
        let c = controls(&doc);
        let got: Vec<(i64, bool, Option<ShadowKind>, Option<SecretKind>)> = c.iter().map(|c| (c.backend, c.in_frame, c.shadow, secret_kind(&c.tag, &c.attrs))).collect();
        assert_eq!(
            got,
            vec![
                (2, false, None, Some(SecretKind::Password)),
                (8, true, None, Some(SecretKind::Password)),
                (9, true, None, Some(SecretKind::OneTimeCode)),
                (3, false, Some(ShadowKind::Open), Some(SecretKind::Password)),
                (4, false, Some(ShadowKind::Closed), Some(SecretKind::Password)),
                (5, false, Some(ShadowKind::Closed), Some(SecretKind::OneTimeCode)),
                (6, false, None, None),
                (7, false, None, None),
            ]
        );
    }

    #[test]
    fn gone_messages() {
        assert!(is_gone_message("No node found for given backend id"));
        assert!(!is_gone_message("Node does not have a layout object"));
    }
}
