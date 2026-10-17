//! Item/field visibility and source ranges for scripts/verify-authority-split.ts.
//! The Bun caller builds this visitor offline with the normative verifier's syn version.
use std::{env, fs};
use syn::{spanned::Spanned, visit::{self, Visit}, Item, Visibility};

fn quoted(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n").replace('\r', "\\r").replace('\t', "\\t"))
}
fn visibility(vis: &Visibility) -> String {
    match vis {
        Visibility::Inherited => "private".into(),
        Visibility::Public(_) => "pub".into(),
        Visibility::Restricted(v) => format!("pub({}{})", if v.in_token.is_some() { "in " } else { "" }, v.path.segments.iter().map(|s| s.ident.to_string()).collect::<Vec<_>>().join("::")),
    }
}
struct Inventory { scope: Vec<String>, rows: Vec<String>, top: Vec<String>, depth: usize }
impl Inventory {
    fn row(&mut self, name: String, kind: &str, vis: &Visibility, span: proc_macro2::Span) {
        let mut path = self.scope.clone();
        path.push(name);
        self.rows.push(format!("{{\"key\":{},\"kind\":{},\"visibility\":{},\"line\":{},\"endLine\":{},\"column\":{},\"endColumn\":{}}}", quoted(&path.join("::")), quoted(kind), quoted(&visibility(vis)), span.start().line, span.end().line, vis.span().start().column, vis.span().end().column));
    }
}
impl<'ast> Visit<'ast> for Inventory {
    fn visit_item(&mut self, item: &'ast Item) {
        let (kind, name, vis) = match item {
            Item::Const(v) => ("const", v.ident.to_string(), Some(&v.vis)),
            Item::Enum(v) => ("enum", v.ident.to_string(), Some(&v.vis)),
            Item::Fn(v) => ("fn", v.sig.ident.to_string(), Some(&v.vis)),
            Item::Mod(v) => ("mod", v.ident.to_string(), Some(&v.vis)),
            Item::Static(v) => ("static", v.ident.to_string(), Some(&v.vis)),
            Item::Struct(v) => ("struct", v.ident.to_string(), Some(&v.vis)),
            Item::Trait(v) => ("trait", v.ident.to_string(), Some(&v.vis)),
            Item::Type(v) => ("type", v.ident.to_string(), Some(&v.vis)),
            Item::Union(v) => ("union", v.ident.to_string(), Some(&v.vis)),
            Item::Use(_) => ("use", String::new(), None),
            Item::Impl(v) => ("impl", { let t = &v.self_ty; quote::quote!(#t).to_string() }, None),
            Item::Macro(v) => ("macro", v.mac.path.segments.last().map(|s| s.ident.to_string()).unwrap_or_default(), None),
            _ => ("other", String::new(), None),
        };
        if self.depth == 0 {
            self.top.push(format!("{{\"kind\":{},\"name\":{},\"start\":{},\"end\":{}}}", quoted(kind), quoted(&name), item.span().start().line, item.span().end().line));
        }
        if let Some(vis) = vis { self.row(name.clone(), kind, vis, item.span()); }
        let owns_scope = matches!(kind, "mod" | "struct" | "enum" | "union" | "impl" | "fn" | "trait");
        if owns_scope { self.scope.push(name); }
        self.depth += 1;
        visit::visit_item(self, item);
        self.depth -= 1;
        if owns_scope { self.scope.pop(); }
    }
    fn visit_field(&mut self, field: &'ast syn::Field) {
        let name = field.ident.as_ref().map(|s| s.to_string()).unwrap_or_else(|| "#tuple".to_string());
        self.row(name, "field", &field.vis, field.span());
        visit::visit_field(self, field);
    }
    fn visit_impl_item_const(&mut self, item: &'ast syn::ImplItemConst) {
        self.row(item.ident.to_string(), "associated_const", &item.vis, item.span());
        visit::visit_impl_item_const(self, item);
    }
    fn visit_impl_item_fn(&mut self, method: &'ast syn::ImplItemFn) {
        self.row(method.sig.ident.to_string(), "method", &method.vis, method.span());
        self.scope.push(method.sig.ident.to_string());
        visit::visit_impl_item_fn(self, method);
        self.scope.pop();
    }
}
fn main() {
    let source = fs::read_to_string(env::args().nth(1).expect("source path")).expect("read source");
    let file = syn::parse_file(&source).expect("syn parse");
    let mut inventory = Inventory { scope: vec![], rows: vec![], top: vec![], depth: 0 };
    inventory.visit_file(&file);
    println!("{{\"rows\":[{}],\"top\":[{}]}}", inventory.rows.join(","), inventory.top.join(","));
}
