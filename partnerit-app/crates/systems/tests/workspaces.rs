//! Workspaces: the tree, what a person does, the merge with the server's, and the file. All values are visibly fake.

use partnerit_systems::{resolve, DeletedWorkspace, Workspace};
use serde_json::Value;

fn text(v: &Value) -> Option<String> {
    v.as_str().map(str::to_string)
}

/// The cases the server's TypeScript function is tested with too.
#[test]
fn the_tree_is_read_as_the_shared_cases_say() {
    let file: Value = serde_json::from_str(include_str!("fixtures/workspaces.json")).unwrap();
    let cases = file["cases"].as_array().unwrap();
    assert!(cases.len() >= 15);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let workspaces: Vec<Workspace> = case["workspaces"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| Workspace { id: text(&w["id"]).unwrap(), name: String::new(), parent: text(&w["parent"]), created_at: String::new(), created_by: String::new(), name_at: String::new(), parent_at: text(&w["parent_at"]).unwrap() })
            .collect();
        let deleted: Vec<DeletedWorkspace> =
            case["deleted"].as_array().unwrap().iter().map(|d| DeletedWorkspace { id: text(&d["id"]).unwrap(), moved_to: text(&d["moved_to"]), deleted_at: text(&d["deleted_at"]).unwrap(), deleted_by: None }).collect();
        let tree = resolve(&workspaces, &deleted);
        for (id, want) in case["parent"].as_object().unwrap() {
            assert!(tree.is_live(id), "{name}: {id} is live");
            assert_eq!(tree.parent(id), want.as_str(), "{name}: the parent of {id}");
        }
        for (id, want) in case["effective"].as_object().unwrap() {
            assert_eq!(tree.effective(id), want.as_str(), "{name}: {id} is read as");
        }
        for w in case["within"].as_array().unwrap() {
            let (id, scope) = (w["id"].as_str().unwrap(), w["scope"].as_str().unwrap());
            assert_eq!(tree.within(id, scope), w["within"].as_bool().unwrap(), "{name}: {id} within {scope}");
        }
    }
}
