// Read the real production owners, not the test dispatcher. The declaration
// assertion is a positive control: an empty or misrouted include cannot pass.
macro_rules! audited_authority_source {
    (@module $declaration:literal; $path:literal) => {{
        let source = include_str!($path);
        assert_eq!(source.matches($declaration).count(), 1,
            "source audit must see its guarded declaration exactly once: {}", $declaration);
        source
    }};
    ($declaration:literal; $($path:literal),+ $(,)?) => {{
        let facade = include_str!("../../aimock_v3_authority.rs");
        let production_facade = facade.split_once("#[cfg(test)]\nmod tests {")
            .expect("authority facade retains its test dispatcher").0;
        let production = [production_facade, include_str!("../model.rs"), $(if $path.starts_with("../") { include_str!($path) } else { "" }),+].concat();
        assert_eq!(production.matches($declaration).count(), 1,
            "source audit must see its guarded declaration exactly once: {}", $declaration);
        [production_facade, include_str!("../model.rs"), $(include_str!($path)),+].concat()
    }};
}
