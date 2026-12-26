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
    /// `input`, `textarea`, `select`: the local name, which is lower case also in an XHTML document (`nodeName` is not
    /// the same in both).
    pub tag: String,
    pub attrs: HashMap<String, String>,
    /// Inside a same-process frame of the walked document.
    pub in_frame: bool,
    /// The innermost shadow root around it.
    pub shadow: Option<ShadowKind>,
}

pub(crate) fn attrs_of(n: &Value) -> HashMap<String, String> {
    let a = n.get("attributes").and_then(Value::as_array).cloned().unwrap_or_default();
    a.chunks(2)
        .filter_map(|p| Some((p.first()?.as_str()?.to_ascii_lowercase(), p.get(1)?.as_str().unwrap_or_default().to_owned())))
        .collect()
}

/// An element's local name in lower case.
pub(crate) fn tag_of(n: &Value) -> String {
    let name = n.get("localName").and_then(Value::as_str).filter(|t| !t.is_empty()).or_else(|| n.get("nodeName").and_then(Value::as_str));
    name.unwrap_or_default().to_ascii_lowercase()
}

/// Where a part of the document is: in a same-process frame of the session's document, in a shadow root.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Place {
    in_frame: bool,
    shadow: Option<ShadowKind>,
}

/// The elements of a document a person can put text into.
#[derive(Debug, Default)]
pub(crate) struct Fields {
    /// Every `input`, `textarea` and `select`.
    pub controls: Vec<Control>,
    /// The elements with a `contenteditable` attribute that turns editing on, also inside another one.
    pub hosts: Vec<i64>,
    /// The documents: one may be in design mode, which only a script can tell.
    pub documents: Vec<i64>,
    /// Elements whose children the browser left out of the answer.
    pub cut: Vec<(i64, Place)>,
}

impl Fields {
    /// Adds what is under a node of `DOM.getDocument` or `DOM.describeNode` (with `pierce`); `seen`: the node itself was
    /// added already.
    pub fn walk(&mut self, root: &Value, place: Place, mut seen: bool) {
        let mut stack: Vec<(&Value, Place)> = vec![(root, place)];
        while let Some((n, place)) = stack.pop() {
            let backend = n.get("backendNodeId").and_then(Value::as_i64);
            let children = n.get("children").and_then(Value::as_array);
            if let Some(b) = backend {
                if !std::mem::take(&mut seen) {
                    let tag = tag_of(n);
                    if matches!(tag.as_str(), "input" | "textarea" | "select") {
                        self.controls.push(Control { backend: b, tag, attrs: attrs_of(n), in_frame: place.in_frame, shadow: place.shadow });
                    } else if n.get("nodeName").and_then(Value::as_str) == Some("#document") {
                        self.documents.push(b);
                    } else if attrs_of(n).get("contenteditable").is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "" | "true" | "plaintext-only")) {
                        self.hosts.push(b);
                    }
                }
                if children.is_none() && n.get("childNodeCount").and_then(Value::as_i64).unwrap_or(0) > 0 {
                    self.cut.push((b, place));
                }
            }
            if let Some(d) = n.get("contentDocument") {
                stack.push((d, Place { in_frame: true, shadow: None }));
            }
            for sr in n.get("shadowRoots").and_then(Value::as_array).into_iter().flatten() {
                let k = if sr.get("shadowRootType").and_then(Value::as_str) == Some("closed") { ShadowKind::Closed } else { ShadowKind::Open };
                // User-agent shadow roots (inside inputs themselves) hold no controls of the page.
                if sr.get("shadowRootType").and_then(Value::as_str) == Some("user-agent") {
                    continue;
                }
                stack.push((sr, Place { shadow: Some(k), ..place }));
            }
            // (A template's content is inert and not walked.)
            for c in children.into_iter().flatten().rev() {
                stack.push((c, place));
            }
        }
    }

    /// Every element whose state is hashed.
    pub fn backends(&self) -> impl Iterator<Item = i64> + '_ {
        self.controls.iter().map(|c| c.backend).chain(self.hosts.iter().copied()).chain(self.documents.iter().copied())
    }

    /// The password and one-time-code fields.
    pub fn secrets(&self) -> impl Iterator<Item = (&Control, SecretKind)> {
        self.controls.iter().filter_map(|c| Some((c, secret_kind(&c.tag, &c.attrs)?)))
    }
}

/// Whether a control is a password or one-time-code field: `type=password`, or an `autocomplete` token
/// `current-password`, `new-password` or `one-time-code`.
pub fn secret_kind(tag: &str, attrs: &HashMap<String, String>) -> Option<SecretKind> {
    if !tag.eq_ignore_ascii_case("input") {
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

/// Run on a control, an element with `contenteditable` or a document, with `{cache, visited}`: whether the document came
/// from the back-forward cache, and whether the person was on the page. Returns `null` for what is not editable (a document
/// not in design mode), else: `h`, the SHA-256 of its state (value, checked state, options, text); `empty`; `id`, the
/// SHA-256 of its origin, kind, name and content, by which the same content is recognised in another element ('' for one
/// that is not); `restored`, whether the browser put back content that is not the page's (a value other than the default,
/// any text of an editable element) on going through the history; `length` of the content in characters. The content does
/// not leave the page.
pub(crate) fn field_hash_function() -> String {
    format!(
        "function(at){{{SHA256_JS}const el=this,sha=s=>sha256(unescape(encodeURIComponent(s))),page=el.nodeType===9,w=(page?el:el.ownerDocument).defaultView;\
         let t=page?'document':el.localName,k='',v='',empty,own=false,again=true;\
         if(page){{if(el.designMode!=='on')return null;v=String((el.body||el.documentElement||el).textContent||'');empty=v.trim()==='';own=!empty}}\
         else if(t==='select'){{const o=[...el.options];v=o.map(x=>x.selected?'1':'0').join('');empty=false;\
         own=o.some(x=>x.selected!==x.defaultSelected)&&!(el.selectedIndex===0&&!o.some(x=>x.defaultSelected))}}\
         else if(t==='input'||t==='textarea'){{k=String(el.type||'');v=String(el.value??'');empty=v==='';\
         if(k==='checkbox'||k==='radio'){{v=(el.checked?'1':'0')+v;own=el.checked!==el.defaultChecked}}\
         else if(['hidden','submit','button','reset','image'].includes(k)){{again=false}}\
         else{{own=!empty&&(k==='file'||v!==el.defaultValue)}}}}\
         else{{v=String(el.textContent||'');empty=v.trim()==='';own=!empty}}\
         const name=page?'':String(el.getAttribute('name')||el.getAttribute('aria-label')||el.getAttribute('placeholder')||'');\
         if(empty||(!name&&(t==='select'||k==='checkbox'||k==='radio')))again=false;\
         let back=false;try{{back=w.performance.getEntriesByType('navigation')[0].type==='back_forward'}}catch(x){{}}\
         return {{h:sha(v),empty,id:again?sha(JSON.stringify([w?w.location.origin:'',t,k,name,v])):'',restored:own&&(at.cache||(at.visited&&back)),length:[...v].length}}}}"
    )
}

/// Run on a `<select>`: its options (an option is disabled also through a disabled `<optgroup>`).
pub const SELECT_OPTIONS_JS: &str = "function(){const el=this;if(el.localName!=='select')return null;\
    return {multiple:el.multiple,options:[...el.options].map(o=>({label:o.label,value:o.value,selected:o.selected,disabled:o.matches(':disabled')}))}}";

/// Run on a `<select>` with (kind, wanted): finds the option by `index`, `value` or `label` (exact, then trimmed and
/// case-insensitive) without changing anything. Returns `{error:'not_select'}`, `{error:'no_option'}`,
/// `{error:'disabled_select'}`, `{error:'disabled_option',label}`, or `{index,label,multiple,already,open}` where
/// `already` says the option is the whole selection now and `open` that the browser's own list of the drop-down is
/// open (the `:open` pseudo-class; a browser without it answers false). An option is disabled also through a disabled `<optgroup>`
/// (`:disabled` covers both; the `disabled` property does not).
pub const SELECT_FIND_JS: &str = "function(kind,wanted){const el=this;if(el.localName!=='select')return {error:'not_select'};const o=[...el.options];let i=-1;\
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

/// Run on the element a key goes to, in a world of our own, with (the key, an index): the elements the key activates
/// besides the element itself, one an index, then `null`. Enter in a control of a form clicks the form's default button
/// (its first enabled submit button in tree order), whatever the kind of the control, except for one that is itself a
/// button; Enter and Space in a list with `aria-activedescendant` act on that element. `form.elements` is not used: it
/// leaves out `<input type=image>`. `c.type` is the type in effect (an unknown one of a `<button>` is `submit`).
pub const KEY_ACTIVATES_JS: &str = "function(key,i){const el=this,out=[],t=el.localName,k=String(el.type||''),root=el.getRootNode();\
    const button=t==='button'||(t==='input'&&['button','submit','reset','image','file','color'].includes(k));\
    if(key==='Enter'&&!button&&(t==='input'||t==='select')&&el.form){for(const c of root.querySelectorAll('button,input')){\
    if(c.form===el.form&&(c.type==='submit'||c.type==='image')&&!c.matches(':disabled')){out.push(c);break}}}\
    const id=el.getAttribute('aria-activedescendant'),a=el.ariaActiveDescendantElement||(id&&root.getElementById?root.getElementById(id):null);\
    if(a)out.push(a);return out[i]||null}";

/// Run on a node with (whether all of it is wanted): what a person would read on it, as `[whole, shown]`; `shown` leaves out
/// the content of editable elements, which may be the person's. The label, the text (as laid out, so hidden parts are not in
/// it), the title: the first there is, or all of them. Both are empty for a text node (its element has the text) and for an
/// editable element (a click there only puts the caret), and for the whole page. `apart`: without what the controls inside it
/// say; a click on the element beside them does not press them.
pub const SHOWN_TEXT_JS: &str = "function(all,apart){const el=this;if(el.nodeType!==1||el.isContentEditable||el===el.ownerDocument.body||el===el.ownerDocument.documentElement)return ['',''];\
    const t=el.localName,at=n=>el.getAttribute(n)||'',field=['input','textarea','select'].includes(t),flat=s=>String(s).replace(/\\s+/g,' ').trim();\
    const button=t==='input'&&['button','submit','reset'].includes(el.type);\
    const inner='a[href],button,input,select,textarea,summary,[role=button],[role=link],[role=menuitem],[role=tab],[role=checkbox],[role=radio],[role=switch],[role=option]';\
    const walk=skip=>{let r='';const w=document.createTreeWalker(el,4);\
    for(let n;n=w.nextNode();){const p=n.parentElement;if(!skip(p)&&!p.closest('script,style,noscript')&&p.checkVisibility())r+=' '+n.data}return r};\
    const within=p=>{const c=apart?p.closest(inner):null;return !!c&&c!==el&&el.contains(c)};\
    const text=button?el.value:field?'':apart&&el.querySelector(inner)?walk(within):(el.innerText??el.textContent??'');let own=text;\
    if(!field&&el.querySelector('[contenteditable]'))own=walk(p=>p.isContentEditable||within(p));\
    const say=s=>{const parts=[at('aria-label'),s,at('title'),at('alt')].map(flat).filter(Boolean);return all?[...new Set(parts)].join(' '):parts[0]||''};\
    return [say(text).slice(0,20000),say(own).slice(0,500)]}";

/// Run on the element clicked with (an index, a kind), in a world of our own: the element around it at that place among those
/// that say something of their own, `null` for the other kind and past the last (`WebSession::named_above`). Kind true: it
/// says itself that it takes clicks, and its text is short enough to name what the click does; false: only its label or title
/// counts. The walk goes over shadow roots, and ends at the first element that acts by itself.
pub const NAMED_ABOVE_JS: &str = "function(index,all){\
    const acts='a[href],button,input,select,textarea,summary,label,area,option,[role=button],[role=link],[role=menuitem],[role=menuitemcheckbox],[role=menuitemradio],[role=tab],[role=checkbox],[role=radio],[role=switch],[role=option],[role=treeitem]';\
    const parts='main,nav,header,footer,aside,section,article,form,fieldset,dialog,table,thead,tbody,tr,ul,ol,dl,menu,figure,details,iframe,[role]:not([role=img],[role=image],[role=presentation],[role=none],[role=generic],[role=listitem],[role=cell],[role=gridcell])';\
    const up=n=>{const p=n.assignedSlot||n.parentNode;return p&&p.nodeType===11?p.host:p},hand=n=>getComputedStyle(n).cursor==='pointer';\
    const said=n=>((n.getAttribute('aria-label')||'')+(n.getAttribute('title')||'')).trim();\
    let at=0;for(let n=up(this);n&&n.nodeType===1;n=up(n)){if(n===n.ownerDocument.body||n===n.ownerDocument.documentElement||n.matches(acts))break;\
    const over=up(n),own=n.hasAttribute('onclick')||(hand(n)&&!(over&&over.nodeType===1&&hand(over)));\
    const text=own?(n.innerText??n.textContent??'').trim():'';\
    const kind=own&&text.length<=200&&(text||said(n))?true:said(n)&&(own||!n.matches(parts))?false:null;\
    if(kind===null)continue;if(at===index)return kind===all?n:null;at++}return null}";

/// Run on an element: its own label and title.
pub const OWN_LABEL_JS: &str = "function(){return [...new Set(['aria-label','title'].map(a=>(this.getAttribute(a)||'').replace(/\\s+/g,' ').trim()).filter(Boolean))].join(' ').slice(0,20000)}";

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
        assert_eq!(secret_kind("input", &a(&[("type", "PASSWORD")])), Some(SecretKind::Password));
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
            // An XHTML document: the node names are lower case.
            {"nodeName": "input", "localName": "input", "backendNodeId": 10, "attributes": ["type", "password"]},
        ]}]});
        let mut f = Fields::default();
        f.walk(&doc, Place::default(), false);
        let c = &f.controls;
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
                (10, false, None, Some(SecretKind::Password)),
            ]
        );
    }

    #[test]
    fn finds_editable_elements_and_parts_left_out() {
        let host = |b: i64, attrs: &[&str], children: Value| json!({"nodeName": "DIV", "backendNodeId": b, "attributes": attrs, "children": children});
        let doc = json!({"nodeName": "#document", "backendNodeId": 1, "children": [
            host(2, &["contenteditable", ""], json!([host(3, &["contenteditable", "false"], json!([host(4, &["contentEditable", "TRUE"], json!([]))]))])),
            {"nodeName": "DIV", "backendNodeId": 5, "attributes": ["contenteditable", "plaintext-only"], "childNodeCount": 3},
            {"nodeName": "IFRAME", "backendNodeId": 6, "contentDocument": {"nodeName": "#document", "backendNodeId": 7}},
        ]});
        let mut f = Fields::default();
        f.walk(&doc, Place::default(), false);
        assert_eq!((f.hosts.as_slice(), f.documents.as_slice()), ([2, 4, 5].as_slice(), [1, 7].as_slice()));
        assert_eq!(f.cut, [(5, Place::default())]);
        // The rest of the part left out, without the element itself again.
        f.cut.clear();
        f.walk(&json!({"nodeName": "DIV", "backendNodeId": 5, "attributes": ["contenteditable", ""], "childNodeCount": 1, "children": [input(8, &[])]}), Place::default(), true);
        assert_eq!((f.hosts.len(), f.controls.len(), f.cut.len()), (3, 1, 0));
    }

    #[test]
    fn gone_messages() {
        assert!(is_gone_message("No node found for given backend id"));
        assert!(!is_gone_message("Node does not have a layout object"));
    }
}
